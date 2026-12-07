use super::LifecycleIndex;
use crate::model::{
    Anomaly, AnomalyKind, ClosureReason, EventKind, ObjectId, ObjectLifetime, TraceEvent,
};
use crate::stack::StackTable;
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
    pub process_counts: BTreeMap<u32, usize>,
}

#[derive(Clone, Debug, Default)]
pub struct ReplayResult {
    pub index: LifecycleIndex,
    /// The process-wide stack residency table for this replay. It is shared
    /// across every pid in the trace; equal stacks from different processes
    /// collapse to one resident entry while per-process statistics stay in the
    /// aggregation maps. The table (and the canonical handles it holds) keeps
    /// every interned stack alive for the lifetime of this result, including
    /// stacks of generations that were freed or overwritten and stacks
    /// referenced by snapshots derived from the index.
    pub stack_table: StackTable,
    pub anomalies: Vec<Anomaly>,
    pub snapshots: Vec<(u64, u32, String)>,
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
                // Reside the stack in the replay-wide table and keep the
                // canonical shared handle on the generation. Equal stacks
                // across objects (and pids) share one frame slice; the table
                // retains it for the whole replay result.
                let stack_id = result.stack_table.intern_trace(&allocation.stack);
                let canonical_stack = result
                    .stack_table
                    .trace(stack_id)
                    .expect("interned stack id always resolves")
                    .clone();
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
                    stack: canonical_stack,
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
}
