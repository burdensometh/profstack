use super::LifecycleIndex;
use crate::model::{
    Anomaly, AnomalyKind, ClosureReason, EventKind, ObjectId, ObjectLifetime, ProcessEpoch,
    ProcessId, ProcessIdentity, TraceEvent,
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayConfig {
    pub cutoff: Option<u64>,
    pub keep_future_events: bool,
}

impl Default for ReplayConfig {
    fn default() -> Self { Self { cutoff: None, keep_future_events: false } }
}

#[derive(Clone, Debug, Default)]
pub struct ReplayStats {
    pub allocations: usize,
    pub frees: usize,
    pub snapshots: usize,
    pub gaps: usize,
    pub future_events: usize,
    pub restart_closures: usize,
    pub process_counts: BTreeMap<ProcessIdentity, usize>,
}

#[derive(Clone, Debug, Default)]
pub struct ReplayResult {
    pub index: LifecycleIndex,
    pub anomalies: Vec<Anomaly>,
    pub snapshots: Vec<(u64, u32, String)>,
    pub stats: ReplayStats,
}

pub fn replay(events: &[TraceEvent], config: ReplayConfig) -> ReplayResult {
    let mut result = ReplayResult::default();
    let mut current_epochs = BTreeMap::<ProcessId, ProcessEpoch>::new();
    for event in events {
        if let Some(cutoff) = config.cutoff {
            if event.timestamp() > cutoff {
                result.stats.future_events += 1;
                if !config.keep_future_events { continue; }
            }
        }
        let process = event.process();
        // An explicit epoch change ends the previous incarnation: its outstanding
        // objects die with the process. Legacy (`Unspecified`) events neither
        // open nor close an incarnation, preserving pre-epoch results.
        if let ProcessEpoch::Specified(epoch) = process.epoch {
            match current_epochs.get(&process.pid).copied() {
                Some(previous) if previous != process.epoch => {
                    result.stats.restart_closures += result.index.release_incarnation(process.pid, previous, event.order);
                }
                _ => {}
            }
            current_epochs.insert(process.pid, ProcessEpoch::Specified(epoch));
        }
        *result.stats.process_counts.entry(process).or_default() += 1;
        match &event.kind {
            EventKind::Allocate(allocation) => {
                result.stats.allocations += 1;
                let process = allocation.process;
                let history = result.index.history_mut(process, allocation.address);
                if let Some(previous) = history.live_mut() {
                    previous.release = Some(event.order);
                    previous.release_tid = Some(allocation.tid);
                    previous.closure = ClosureReason::Overwritten;
                    result.anomalies.push(Anomaly {
                        kind: AnomalyKind::OverwrittenAllocation,
                        order: event.order,
                        process,
                        tid: allocation.tid,
                        address: Some(allocation.address),
                        detail: format!("allocation replaced live object {} before a free", previous.id),
                    });
                }
                let generation = history.next_generation();
                let id = ObjectId { process, address: allocation.address, generation };
                history.generations.push(ObjectLifetime {
                    id,
                    allocation: event.order,
                    allocation_tid: allocation.tid,
                    size: allocation.size,
                    probability: allocation.probability,
                    stack: allocation.stack.clone(),
                    release: None,
                    release_tid: None,
                    closure: ClosureReason::Live,
                });
                if allocation.stack.is_unknown() {
                    result.anomalies.push(Anomaly {
                        kind: AnomalyKind::MissingStack,
                        order: event.order,
                        process,
                        tid: allocation.tid,
                        address: Some(allocation.address),
                        detail: format!("allocation {id} has no stack frames"),
                    });
                }
            }
            EventKind::Free(free) => {
                result.stats.frees += 1;
                let process = free.process;
                match result.index.history_mut(process, free.address).live_mut() {
                    Some(lifetime) => {
                        lifetime.release = Some(event.order);
                        lifetime.release_tid = Some(free.tid);
                        lifetime.closure = ClosureReason::Freed;
                        if lifetime.allocation_tid != free.tid {
                            result.anomalies.push(Anomaly {
                                kind: AnomalyKind::CrossThreadFree,
                                order: event.order,
                                process,
                                tid: free.tid,
                                address: Some(free.address),
                                detail: format!("object {} allocated on tid {} and freed on tid {}", lifetime.id, lifetime.allocation_tid, free.tid),
                            });
                        }
                    }
                    None => result.anomalies.push(Anomaly {
                        kind: AnomalyKind::UnknownFree,
                        order: event.order,
                        process,
                        tid: free.tid,
                        address: Some(free.address),
                        detail: "free has no live allocation in the same process address space".to_owned(),
                    }),
                }
            }
            EventKind::Snapshot { process, label, .. } => {
                result.stats.snapshots += 1;
                result.snapshots.push((event.timestamp(), process.pid, label.clone()));
            }
            EventKind::Gap { process, tid, lost, reason } => {
                result.stats.gaps += 1;
                result.anomalies.push(Anomaly {
                    kind: AnomalyKind::ObservationGap,
                    order: event.order,
                    process: *process,
                    tid: *tid,
                    address: None,
                    detail: format!("lost {lost} events: {reason}"),
                });
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{order_events, parse_str, ReorderConfig};

    pub fn run(trace: &str) -> ReplayResult {
        let parsed = parse_str(trace).unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        replay(&ordered.events, ReplayConfig::default())
    }

    #[test]
    fn same_address_isolated_by_process() {
        let value = run("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|ALLOC|2|2|2|0x10|9|1|1|b\nv2|FREE|1|3|3|0x10");
        assert!(!value.index.history(crate::model::ProcessIdentity::legacy(1), 0x10).unwrap().latest().unwrap().is_live_at(4));
        assert!(value.index.history(crate::model::ProcessIdentity::legacy(2), 0x10).unwrap().latest().unwrap().is_live_at(4));
    }

    #[test]
    fn reuse_closes_old_generation_and_opens_new() {
        let value = run("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|ALLOC|1|1|2|0x10|9|1|1|b");
        let history = value.index.history(crate::model::ProcessIdentity::legacy(1), 0x10).unwrap();
        assert_eq!(history.generations.len(), 2);
        assert_eq!(history.generations[0].closure, ClosureReason::Overwritten);
        assert_eq!(history.generations[1].id.generation, 2);
    }

    #[test]
    fn cross_thread_free_releases_and_records_evidence() {
        let value = run("v2|ALLOC|1|10|1|0x10|8|1|1|a\nv2|FREE|1|11|2|0x10");
        assert_eq!(value.anomalies[0].kind, AnomalyKind::CrossThreadFree);
        assert_eq!(value.index.live_at(3).len(), 0);
    }

    #[test]
    fn process_epoch_separates_restarted_incarnations_with_continuous_numbering() {
        // Two allocations before the restart exercise within-epoch reuse; the
        // later ones belong to a different incarnation of the same pid.
        let value = run(
            "v3|ALLOC|1|1|10|1|0x10|8|1|1|first\n\
             v3|FREE|1|1|11|1|0x10\n\
             v3|ALLOC|1|1|12|1|0x20|8|1|1|kept\n\
             v3|ALLOC|1|2|13|2|0x10|4|1|1|second\n\
             v3|FREE|1|2|14|2|0x10",
        );
        let first = ProcessIdentity::new(1, ProcessEpoch::explicit(1));
        let second = ProcessIdentity::new(1, ProcessEpoch::explicit(2));
        // Address 0x10 is numbered continuously inside epoch 1 and restarts at 1
        // in epoch 2; the epochs never share a history.
        assert_eq!(value.index.history(first, 0x10).unwrap().generations.len(), 1);
        assert_eq!(value.index.history(first, 0x10).unwrap().generations[0].id.generation, 1);
        let second_history = value.index.history(second, 0x10).unwrap();
        assert_eq!(second_history.generations.len(), 1);
        assert_eq!(second_history.generations[0].id.generation, 1);
        // The object kept in epoch 1 is closed by the restart, not left live.
        assert_eq!(value.index.history(first, 0x20).unwrap().generations[0].closure, ClosureReason::Restarted);
        assert_eq!(value.stats.restart_closures, 1);
        assert!(!value.index.history(first, 0x20).unwrap().generations[0].is_live_at(15));
        // The free in epoch 2 matched the epoch-2 object, so nothing is unknown.
        assert_eq!(value.anomalies.iter().filter(|a| a.kind == AnomalyKind::UnknownFree).count(), 0);
    }

    #[test]
    fn epoch_reuse_keeps_numbering_within_one_incarnation() {
        let value = run(
            "v3|ALLOC|1|1|10|1|0x10|8|1|1|a\n\
             v3|FREE|1|1|11|2|0x10\n\
             v3|ALLOC|1|1|12|3|0x10|4|1|1|b",
        );
        let history = value.index.history(ProcessIdentity::new(1, ProcessEpoch::explicit(1)), 0x10).unwrap();
        assert_eq!(history.generations.len(), 2);
        assert_eq!(history.generations[1].id.generation, 2);
    }
}
