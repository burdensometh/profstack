use super::LifecycleIndex;
use crate::epoch::{EpochDeclaration, EpochRegistry};
use crate::model::{
    Anomaly, AnomalyKind, ClosureReason, EventKind, ObjectId, ObjectLifetime, TraceEvent,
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
    pub epochs: usize,
    pub snapshots: usize,
    pub gaps: usize,
    pub future_events: usize,
    pub process_counts: BTreeMap<u32, usize>,
}

#[derive(Clone, Debug, Default)]
pub struct ReplayResult {
    pub index: LifecycleIndex,
    pub anomalies: Vec<Anomaly>,
    pub snapshots: Vec<(u64, u32, String)>,
    pub epochs: EpochRegistry,
    pub stats: ReplayStats,
}

pub fn replay(events: &[TraceEvent], config: ReplayConfig) -> ReplayResult {
    let mut result = ReplayResult::default();
    for event in events {
        if let Some(cutoff) = config.cutoff {
            if event.timestamp() > cutoff {
                result.stats.future_events += 1;
                if !config.keep_future_events { continue; }
            }
        }
        *result.stats.process_counts.entry(event.pid()).or_default() += 1;
        match &event.kind {
            EventKind::Allocate(allocation) => {
                result.stats.allocations += 1;
                // The epoch active at this replay position is pinned onto the
                // object. Epoch events encountered later only move the cursor;
                // they never rewrite the value stored here.
                let epoch = result.epochs.active_id(allocation.pid);
                if let Some(declared) = result.epochs.declared_probability(allocation.pid, epoch) {
                    if declared != allocation.probability {
                        result.anomalies.push(Anomaly {
                            kind: AnomalyKind::SamplingEpochMismatch,
                            order: event.order,
                            pid: allocation.pid,
                            tid: allocation.tid,
                            address: Some(allocation.address),
                            detail: format!(
                                "allocation carries probability {}/{} but epoch {} declares {}/{}; the object keeps its embedded probability",
                                allocation.probability.numerator(), allocation.probability.denominator(),
                                epoch, declared.numerator(), declared.denominator()),
                        });
                    }
                }
                let history = result.index.history_mut(allocation.pid, allocation.address);
                if let Some(previous) = history.live_mut() {
                    previous.release = Some(event.order);
                    previous.release_tid = Some(allocation.tid);
                    previous.closure = ClosureReason::Overwritten;
                    result.anomalies.push(Anomaly {
                        kind: AnomalyKind::OverwrittenAllocation,
                        order: event.order,
                        pid: allocation.pid,
                        tid: allocation.tid,
                        address: Some(allocation.address),
                        detail: format!("allocation replaced live object {} before a free", previous.id),
                    });
                }
                let generation = history.next_generation();
                let id = ObjectId { pid: allocation.pid, address: allocation.address, generation };
                history.generations.push(ObjectLifetime {
                    id,
                    allocation: event.order,
                    allocation_tid: allocation.tid,
                    size: allocation.size,
                    probability: allocation.probability,
                    epoch,
                    stack: allocation.stack.clone(),
                    release: None,
                    release_tid: None,
                    closure: ClosureReason::Live,
                });
                if allocation.stack.is_unknown() {
                    result.anomalies.push(Anomaly {
                        kind: AnomalyKind::MissingStack,
                        order: event.order,
                        pid: allocation.pid,
                        tid: allocation.tid,
                        address: Some(allocation.address),
                        detail: format!("allocation {id} has no stack frames"),
                    });
                }
            }
            EventKind::Free(free) => {
                result.stats.frees += 1;
                match result.index.history_mut(free.pid, free.address).live_mut() {
                    Some(lifetime) => {
                        lifetime.release = Some(event.order);
                        lifetime.release_tid = Some(free.tid);
                        lifetime.closure = ClosureReason::Freed;
                        if lifetime.allocation_tid != free.tid {
                            result.anomalies.push(Anomaly {
                                kind: AnomalyKind::CrossThreadFree,
                                order: event.order,
                                pid: free.pid,
                                tid: free.tid,
                                address: Some(free.address),
                                detail: format!("object {} allocated on tid {} and freed on tid {}", lifetime.id, lifetime.allocation_tid, free.tid),
                            });
                        }
                    }
                    None => result.anomalies.push(Anomaly {
                        kind: AnomalyKind::UnknownFree,
                        order: event.order,
                        pid: free.pid,
                        tid: free.tid,
                        address: Some(free.address),
                        detail: "free has no live allocation in the same process address space".to_owned(),
                    }),
                }
            }
            EventKind::Epoch(epoch) => {
                result.stats.epochs += 1;
                let duplicate = result.epochs.declare(EpochDeclaration {
                    order: event.order,
                    pid: epoch.pid,
                    epoch: epoch.epoch,
                    probability: epoch.probability,
                    reason: epoch.reason.clone(),
                });
                if duplicate {
                    result.anomalies.push(Anomaly {
                        kind: AnomalyKind::DuplicateSamplingEpoch,
                        order: event.order,
                        pid: epoch.pid,
                        tid: epoch.tid,
                        address: None,
                        detail: format!(
                            "epoch {} declared more than once for pid {} with probability {}/{}",
                            epoch.epoch, epoch.pid, epoch.probability.numerator(), epoch.probability.denominator()),
                    });
                }
            }
            EventKind::Snapshot { pid, label, .. } => {
                result.stats.snapshots += 1;
                result.snapshots.push((event.timestamp(), *pid, label.clone()));
            }
            EventKind::Gap { pid, tid, lost, reason } => {
                result.stats.gaps += 1;
                result.anomalies.push(Anomaly {
                    kind: AnomalyKind::ObservationGap,
                    order: event.order,
                    pid: *pid,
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

    fn run(trace: &str) -> ReplayResult {
        let parsed = parse_str(trace).unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        replay(&ordered.events, ReplayConfig::default())
    }

    #[test]
    fn same_address_isolated_by_process() {
        let value = run("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|ALLOC|2|2|2|0x10|9|1|1|b\nv2|FREE|1|3|3|0x10");
        assert!(!value.index.history(1, 0x10).unwrap().latest().unwrap().is_live_at(4));
        assert!(value.index.history(2, 0x10).unwrap().latest().unwrap().is_live_at(4));
    }

    #[test]
    fn reuse_closes_old_generation_and_opens_new() {
        let value = run("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|ALLOC|1|1|2|0x10|9|1|1|b");
        let history = value.index.history(1, 0x10).unwrap();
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
    fn objects_pin_the_epoch_active_at_allocation() {
        let value = run(
            "v2|EPOCH|1|1|5|1|1|4|startup\n\
             v2|ALLOC|1|1|10|0x10|8|1|4|a\n\
             v2|EPOCH|1|1|15|2|1|2|rate-switch\n\
             v2|ALLOC|1|1|20|0x20|8|1|2|b",
        );
        let first = value.index.history(1, 0x10).unwrap().latest().unwrap();
        let second = value.index.history(1, 0x20).unwrap().latest().unwrap();
        assert_eq!(first.epoch, 1);
        assert_eq!(first.probability.denominator(), 4);
        assert_eq!(second.epoch, 2);
        assert_eq!(second.probability.denominator(), 2);
        assert_eq!(value.stats.epochs, 2);
        assert!(value.anomalies.is_empty());
    }

    #[test]
    fn late_epoch_change_never_rewrites_an_existing_object() {
        // The epoch event at t=12 physically arrives after the t=20 event, but
        // deterministic ordering replays it first. The object joins the newly
        // active epoch, yet its embedded probability stays pinned: the epoch
        // declaration must not retroactively reweight the object.
        let trace = "v2|ALLOC|1|1|20|0x10|8|1|4|a\n\
                     v2|EPOCH|1|1|12|1|1|2|late-switch\n\
                     v2|ALLOC|1|1|30|0x20|8|1|2|b";
        let parsed = parse_str(trace).unwrap();
        let ordered = order_events(parsed.events, ReorderConfig { window_ns: 5 });
        assert_eq!(ordered.anomalies.len(), 1, "the out-of-order epoch event is a late event");
        let value = replay(&ordered.events, ReplayConfig::default());
        let first = value.index.history(1, 0x10).unwrap().latest().unwrap();
        let second = value.index.history(1, 0x20).unwrap().latest().unwrap();
        assert_eq!(first.epoch, 1);
        assert_eq!(first.probability.denominator(), 4, "embedded probability is never rewritten");
        assert_eq!(second.epoch, 1);
        assert_eq!(second.probability.denominator(), 2);
        assert_eq!(first.weighted_bytes().unwrap().to_string(), "32");
        assert_eq!(second.weighted_bytes().unwrap().to_string(), "16");
        assert!(value.anomalies.iter().any(|anomaly| anomaly.kind == AnomalyKind::SamplingEpochMismatch));
    }

    #[test]
    fn epoch_replay_depends_on_deterministic_order_not_arrival() {
        // Already in sorted order: the epoch is genuinely active at the
        // allocation, so no mismatch anomaly is raised.
        let value = run(
            "v2|EPOCH|1|1|12|1|1|2|switch\n\
             v2|ALLOC|1|1|20|0x10|8|1|2|a",
        );
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.epoch, 1);
        assert_eq!(lifetime.probability.denominator(), 2);
        assert!(value.anomalies.is_empty());
    }

    #[test]
    fn duplicate_epoch_and_probability_mismatch_are_audited() {
        let value = run(
            "v2|EPOCH|1|1|5|1|1|4|startup\n\
             v2|EPOCH|1|1|6|1|1|4|duplicate\n\
             v2|ALLOC|1|1|10|0x10|8|1|2|a",
        );
        assert!(value.anomalies.iter().any(|anomaly| anomaly.kind == AnomalyKind::DuplicateSamplingEpoch));
        let mismatch = value.anomalies.iter()
            .find(|anomaly| anomaly.kind == AnomalyKind::SamplingEpochMismatch)
            .expect("mismatch anomaly");
        assert_eq!(mismatch.address, Some(0x10));
        // The object keeps the embedded probability even though epoch 1 declares 1/4.
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.epoch, 1);
        assert_eq!(lifetime.probability.denominator(), 2);
    }

    #[test]
    fn epoch_cursor_is_scoped_per_process() {
        let value = run(
            "v2|EPOCH|1|1|5|7|1|4|p1-switch\n\
             v2|ALLOC|1|1|10|0x10|8|1|4|a\n\
             v2|ALLOC|2|2|11|0x10|8|1|1|b",
        );
        assert_eq!(value.index.history(1, 0x10).unwrap().latest().unwrap().epoch, 7);
        assert_eq!(value.index.history(2, 0x10).unwrap().latest().unwrap().epoch, 0);
    }
}
