use super::LifecycleIndex;
use crate::model::{
    Anomaly, AnomalyKind, ClosureReason, EventKind, ObjectId, ObjectLifetime, OwnershipTransfer,
    TraceEvent,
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
    pub handoffs: usize,
    pub applied_handoffs: usize,
    pub stale_handoffs: usize,
    pub unknown_handoffs: usize,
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
                    stack: allocation.stack.clone(),
                    release: None,
                    release_tid: None,
                    closure: ClosureReason::Live,
                    allocation_holder: allocation.holder.clone(),
                    handoffs: Vec::new(),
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
            EventKind::Handoff(handoff) => {
                result.stats.handoffs += 1;
                let history = result.index.history_mut(handoff.pid, handoff.address);
                // Resolve the generation that is live right now, if any.
                let live_generation = history.generations.iter().rev()
                    .find(|life| life.release.is_none()).map(|life| life.id);
                // A generation-qualified handoff must name the live generation.
                // When a newer object is live and the handoff names a different
                // (already closed) generation, the transfer is stale and must never
                // rewire the newer object at the address.
                let stale = match (handoff.generation, live_generation) {
                    (Some(named), Some(live)) => named != live.generation,
                    _ => false,
                };
                if let Some(live) = live_generation {
                    if stale {
                        result.stats.stale_handoffs += 1;
                        result.anomalies.push(Anomaly {
                            kind: AnomalyKind::StaleHandoff,
                            order: event.order,
                            pid: handoff.pid,
                            tid: handoff.tid,
                            address: Some(handoff.address),
                            detail: format!(
                                "handoff names generation {} but address is held by {}",
                                handoff.generation.unwrap_or_default(), live
                            ),
                        });
                    } else {
                        let lifetime = history.generations.iter_mut()
                            .find(|life| life.id == live).expect("live generation present");
                        let from = lifetime.current_holder();
                        lifetime.handoffs.push(OwnershipTransfer {
                            order: event.order,
                            from,
                            to: handoff.holder.clone(),
                            holder_tid: handoff.tid,
                        });
                        result.stats.applied_handoffs += 1;
                    }
                } else {
                    result.stats.unknown_handoffs += 1;
                    result.anomalies.push(Anomaly {
                        kind: AnomalyKind::UnknownHandoff,
                        order: event.order,
                        pid: handoff.pid,
                        tid: handoff.tid,
                        address: Some(handoff.address),
                        detail: "handoff has no live object in the same process address space".to_owned(),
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
    fn handoff_moves_ownership_of_the_current_generation() {
        let value = run(
            "v2|ALLOC|1|1|1|0x10|8|1|1|a|owner-a\n\
             v2|HANDOFF|1|2|3|0x10|owner-b\n",
        );
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.allocation_holder.as_str(), "owner-a");
        assert_eq!(lifetime.holder_at(2).as_str(), "owner-a");
        assert_eq!(lifetime.current_holder().as_str(), "owner-b");
        assert_eq!(value.stats.applied_handoffs, 1);
        assert!(value.anomalies.is_empty());
    }

    #[test]
    fn handoff_without_owner_leaves_ownership_unknown() {
        let value = run("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|FREE|1|2|5|0x10");
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert!(lifetime.current_holder().is_unknown());
    }

    #[test]
    fn late_handoff_of_old_generation_does_not_rewire_new_object() {
        let value = run(
            "v2|ALLOC|1|1|1|0x10|8|1|1|old|owner-old\n\
             v2|FREE|1|2|2|0x10\n\
             v2|ALLOC|1|2|5|0x10|9|1|1|new|owner-new\n\
             v2|HANDOFF|1|3|6|0x10|intruder|1\n",
        );
        let history = value.index.history(1, 0x10).unwrap();
        assert_eq!(history.generations.len(), 2);
        assert_eq!(history.generations[1].current_holder().as_str(), "owner-new");
        assert!(history.generations[1].handoffs.is_empty());
        assert!(value.anomalies.iter().any(|anomaly| anomaly.kind == AnomalyKind::StaleHandoff));
        assert_eq!(value.stats.stale_handoffs, 1);
    }

    #[test]
    fn unqualified_handoff_binds_to_live_generation_at_its_time() {
        let value = run(
            "v2|ALLOC|1|1|1|0x10|8|1|1|old|owner-old\n\
             v2|FREE|1|2|2|0x10\n\
             v2|ALLOC|1|2|5|0x10|9|1|1|new|owner-new\n\
             v2|HANDOFF|1|3|6|0x10|owner-next\n",
        );
        let history = value.index.history(1, 0x10).unwrap();
        assert_eq!(history.generations[1].current_holder().as_str(), "owner-next");
        assert_eq!(history.generations[0].current_holder().as_str(), "owner-old");
        assert_eq!(value.stats.applied_handoffs, 1);
    }

    #[test]
    fn handoff_with_no_live_object_is_unknown() {
        let value = run("v2|HANDOFF|1|1|1|0x10|owner-a");
        assert!(value.anomalies.iter().any(|anomaly| anomaly.kind == AnomalyKind::UnknownHandoff));
        assert_eq!(value.stats.unknown_handoffs, 1);
    }

    #[test]
    fn generation_qualified_handoff_to_live_generation_applies() {
        let value = run(
            "v2|ALLOC|1|1|1|0x10|8|1|1|old|owner-old\n\
             v2|FREE|1|2|2|0x10\n\
             v2|ALLOC|1|2|5|0x10|9|1|1|new|owner-new\n\
             v2|HANDOFF|1|3|6|0x10|owner-next|2\n",
        );
        let newest = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(newest.current_holder().as_str(), "owner-next");
        assert_eq!(value.stats.applied_handoffs, 1);
        assert_eq!(value.stats.stale_handoffs, 0);
    }

    #[test]
    fn handoff_after_free_with_named_generation_is_unknown_not_applied() {
        let value = run(
            "v2|ALLOC|1|1|1|0x10|8|1|1|old|owner-old\n\
             v2|FREE|1|2|2|0x10\n\
             v2|HANDOFF|1|3|3|0x10|intruder|1\n",
        );
        let old = &value.index.history(1, 0x10).unwrap().generations[0];
        assert_eq!(old.current_holder().as_str(), "owner-old");
        assert!(old.handoffs.is_empty());
        assert_eq!(value.stats.unknown_handoffs, 1);
        assert_eq!(value.stats.applied_handoffs, 0);
    }
}
