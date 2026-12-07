use super::LifecycleIndex;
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
    fn default() -> Self {
        Self {
            cutoff: None,
            keep_future_events: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayStats {
    pub allocations: usize,
    pub frees: usize,
    pub snapshots: usize,
    pub gaps: usize,
    pub future_events: usize,
    pub process_counts: BTreeMap<u32, usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayResult {
    pub index: LifecycleIndex,
    pub anomalies: Vec<Anomaly>,
    pub snapshots: Vec<(u64, u32, String)>,
    pub stats: ReplayStats,
}

impl ReplayResult {
    /// Apply exactly one ordered event to this replay state.
    ///
    /// Both the one-shot [`replay`] driver and the resumable chunked driver in
    /// [`crate::checkpoint`] route every event through this single function, so
    /// chunk boundaries and checkpoint restoration cannot diverge from a
    /// straight-line replay.
    pub fn apply_event(&mut self, event: &TraceEvent, config: ReplayConfig) {
        if let Some(cutoff) = config.cutoff {
            if event.timestamp() > cutoff {
                self.stats.future_events += 1;
                if !config.keep_future_events {
                    return;
                }
            }
        }
        *self.stats.process_counts.entry(event.pid()).or_default() += 1;
        match &event.kind {
            EventKind::Allocate(allocation) => {
                self.stats.allocations += 1;
                let history = self.index.history_mut(allocation.pid, allocation.address);
                if let Some(previous) = history.live_mut() {
                    previous.release = Some(event.order);
                    previous.release_tid = Some(allocation.tid);
                    previous.closure = ClosureReason::Overwritten;
                    self.anomalies.push(Anomaly {
                        kind: AnomalyKind::OverwrittenAllocation,
                        order: event.order,
                        pid: allocation.pid,
                        tid: allocation.tid,
                        address: Some(allocation.address),
                        detail: format!(
                            "allocation replaced live object {} before a free",
                            previous.id
                        ),
                    });
                }
                let generation = history.next_generation();
                let id = ObjectId {
                    pid: allocation.pid,
                    address: allocation.address,
                    generation,
                };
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
                    self.anomalies.push(Anomaly {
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
                self.stats.frees += 1;
                match self.index.history_mut(free.pid, free.address).live_mut() {
                    Some(lifetime) => {
                        lifetime.release = Some(event.order);
                        lifetime.release_tid = Some(free.tid);
                        lifetime.closure = ClosureReason::Freed;
                        if lifetime.allocation_tid != free.tid {
                            self.anomalies.push(Anomaly {
                                kind: AnomalyKind::CrossThreadFree,
                                order: event.order,
                                pid: free.pid,
                                tid: free.tid,
                                address: Some(free.address),
                                detail: format!(
                                    "object {} allocated on tid {} and freed on tid {}",
                                    lifetime.id, lifetime.allocation_tid, free.tid
                                ),
                            });
                        }
                    }
                    None => self.anomalies.push(Anomaly {
                        kind: AnomalyKind::UnknownFree,
                        order: event.order,
                        pid: free.pid,
                        tid: free.tid,
                        address: Some(free.address),
                        detail: "free has no live allocation in the same process address space"
                            .to_owned(),
                    }),
                }
            }
            EventKind::Snapshot { pid, label, .. } => {
                self.stats.snapshots += 1;
                self.snapshots
                    .push((event.timestamp(), *pid, label.clone()));
            }
            EventKind::Gap {
                pid,
                tid,
                lost,
                reason,
            } => {
                self.stats.gaps += 1;
                self.anomalies.push(Anomaly {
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
}

pub fn replay(events: &[TraceEvent], config: ReplayConfig) -> ReplayResult {
    let mut result = ReplayResult::default();
    for event in events {
        result.apply_event(event, config);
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
        let value =
            run("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|ALLOC|2|2|2|0x10|9|1|1|b\nv2|FREE|1|3|3|0x10");
        assert!(!value
            .index
            .history(1, 0x10)
            .unwrap()
            .latest()
            .unwrap()
            .is_live_at(4));
        assert!(value
            .index
            .history(2, 0x10)
            .unwrap()
            .latest()
            .unwrap()
            .is_live_at(4));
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
}
