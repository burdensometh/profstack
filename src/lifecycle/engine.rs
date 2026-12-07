use super::LifecycleIndex;
use crate::model::{
    Anomaly, AnomalyKind, ClosureReason, EventKind, ObjectId, ObjectLifetime,
    ReleaseSizeEvidence, ReleaseSizeOutcome, TraceEvent,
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
                    released_bytes: 0,
                    partial_releases: Vec::new(),
                    release_size: None,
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
                        // Sized releases are matched against the bytes still releasable
                        // on the live generation, which keeps every deduction unique.
                        if let Some(claimed) = free.size {
                            let remaining = lifetime.remaining_size();
                            let outcome = if claimed == remaining {
                                ReleaseSizeOutcome::Exact
                            } else if claimed < remaining {
                                ReleaseSizeOutcome::Partial
                            } else {
                                ReleaseSizeOutcome::Conflict
                            };
                            let evidence = ReleaseSizeEvidence {
                                order: event.order,
                                claimed_size: claimed,
                                remaining_before: remaining,
                                outcome,
                            };
                            match outcome {
                                ReleaseSizeOutcome::Partial => {
                                    // Only the verified bytes leave the heap; the
                                    // generation stays live and keeps its identity.
                                    lifetime.released_bytes = lifetime
                                        .released_bytes
                                        .checked_add(claimed)
                                        .expect("partial release cannot exceed allocation size");
                                    lifetime.partial_releases.push(evidence);
                                    result.anomalies.push(Anomaly {
                                        kind: AnomalyKind::PartialFree,
                                        order: event.order,
                                        pid: free.pid,
                                        tid: free.tid,
                                        address: Some(free.address),
                                        detail: format!(
                                            "object {} partially released {} of {} bytes; {} bytes remain live",
                                            lifetime.id, claimed, lifetime.size, lifetime.remaining_size()
                                        ),
                                    });
                                }
                                ReleaseSizeOutcome::Exact => {
                                    lifetime.released_bytes = lifetime.size;
                                    lifetime.release_size = Some(evidence);
                                    close_freed(lifetime, event, free.tid, &mut result.anomalies);
                                }
                                ReleaseSizeOutcome::Conflict => {
                                    // The claim overshoots the live range. Close the
                                    // generation but deduct only what was still live,
                                    // never the overshoot and never twice.
                                    lifetime.released_bytes = lifetime.size;
                                    lifetime.release_size = Some(evidence);
                                    close_freed(lifetime, event, free.tid, &mut result.anomalies);
                                    result.anomalies.push(Anomaly {
                                        kind: AnomalyKind::FreeSizeConflict,
                                        order: event.order,
                                        pid: free.pid,
                                        tid: free.tid,
                                        address: Some(free.address),
                                        detail: format!(
                                            "object {} free claimed {} bytes but only {} of {} bytes remained live; closing the generation without deducting the overshoot",
                                            lifetime.id, claimed, remaining, lifetime.size
                                        ),
                                    });
                                }
                                ReleaseSizeOutcome::Unspecified => unreachable!("sized free has an outcome"),
                            }
                        } else {
                            // Legacy sizeless free: whole-object semantics, unchanged.
                            lifetime.released_bytes = lifetime.size;
                            close_freed(lifetime, event, free.tid, &mut result.anomalies);
                        }
                    }
                    None => result.anomalies.push(Anomaly {
                        kind: AnomalyKind::UnknownFree,
                        order: event.order,
                        pid: free.pid,
                        tid: free.tid,
                        address: Some(free.address),
                        detail: match free.size {
                            Some(size) => format!(
                                "free of {size} bytes has no live allocation in the same process address space"
                            ),
                            None => "free has no live allocation in the same process address space".to_owned(),
                        },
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

/// Closes a live generation as freed and records cross-thread evidence. Closure is
/// unconditional: a free always releases the address, even across thread boundaries.
fn close_freed(lifetime: &mut ObjectLifetime, event: &TraceEvent, free_tid: u32, anomalies: &mut Vec<Anomaly>) {
    lifetime.release = Some(event.order);
    lifetime.release_tid = Some(free_tid);
    lifetime.closure = ClosureReason::Freed;
    if lifetime.allocation_tid != free_tid {
        anomalies.push(Anomaly {
            kind: AnomalyKind::CrossThreadFree,
            order: event.order,
            pid: lifetime.id.pid,
            tid: free_tid,
            address: Some(lifetime.id.address),
            detail: format!(
                "object {} allocated on tid {} and freed on tid {}",
                lifetime.id, lifetime.allocation_tid, free_tid
            ),
        });
    }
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
    fn exact_sized_free_closes_generation_without_anomaly() {
        let value = run("v2|ALLOC|1|1|1|0x10|64|1|1|a\nv2|FREE|1|1|2|0x10|64");
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.closure, ClosureReason::Freed);
        assert_eq!(lifetime.released_bytes, 64);
        assert_eq!(lifetime.remaining_size(), 0);
        assert_eq!(lifetime.release_size.unwrap().outcome, ReleaseSizeOutcome::Exact);
        assert!(value.anomalies.iter().all(|item| item.kind != AnomalyKind::CrossThreadFree
            && item.kind != AnomalyKind::PartialFree && item.kind != AnomalyKind::FreeSizeConflict));
    }

    #[test]
    fn partial_free_keeps_generation_live_and_deducts_once() {
        let value = run(
            "v2|ALLOC|1|1|1|0x10|100|1|1|a\n\
             v2|FREE|1|1|2|0x10|30\n\
             v2|FREE|1|1|3|0x10|30\n",
        );
        let lifetime = value.index.history(1, 0x10).unwrap().live().unwrap();
        assert_eq!(lifetime.closure, ClosureReason::Live);
        assert_eq!(lifetime.released_bytes, 60);
        assert_eq!(lifetime.remaining_size(), 40);
        assert_eq!(lifetime.partial_releases.len(), 2);
        // Cutoff-aware accounting: before the first release nothing is deducted.
        assert_eq!(lifetime.remaining_size_at(1), 100);
        assert_eq!(lifetime.remaining_size_at(2), 70);
        assert_eq!(lifetime.remaining_size_at(3), 40);
        assert_eq!(value.anomalies.iter().filter(|item| item.kind == AnomalyKind::PartialFree).count(), 2);
    }

    #[test]
    fn partial_then_exact_remainder_closes_cleanly() {
        let value = run(
            "v2|ALLOC|1|1|1|0x10|100|1|1|a\n\
             v2|FREE|1|1|2|0x10|40\n\
             v2|FREE|1|1|3|0x10|60\n",
        );
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.closure, ClosureReason::Freed);
        assert_eq!(lifetime.released_bytes, 100);
        assert_eq!(lifetime.remaining_size(), 0);
        assert_eq!(lifetime.partial_releases.len(), 1);
        assert_eq!(lifetime.release_size.unwrap().outcome, ReleaseSizeOutcome::Exact);
        assert_eq!(value.anomalies.iter().filter(|item| item.kind == AnomalyKind::FreeSizeConflict).count(), 0);
    }

    #[test]
    fn conflict_closes_but_never_charges_overshoot() {
        let value = run("v2|ALLOC|1|1|1|0x10|50|1|1|a\nv2|FREE|1|1|2|0x10|80");
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.closure, ClosureReason::Freed);
        // Only the 50 live bytes are deducted, never the claimed 80.
        assert_eq!(lifetime.released_bytes, 50);
        assert_eq!(lifetime.remaining_size(), 0);
        let evidence = lifetime.release_size.unwrap();
        assert_eq!(evidence.outcome, ReleaseSizeOutcome::Conflict);
        assert_eq!(evidence.claimed_size, 80);
        assert_eq!(evidence.remaining_before, 50);
        assert!(value.anomalies.iter().any(|item| item.kind == AnomalyKind::FreeSizeConflict));
    }

    #[test]
    fn conflict_after_partial_release_uses_remaining_range() {
        let value = run(
            "v2|ALLOC|1|1|1|0x10|100|1|1|a\n\
             v2|FREE|1|1|2|0x10|30\n\
             v2|FREE|1|1|3|0x10|90\n",
        );
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.closure, ClosureReason::Freed);
        // 30 partial + the 70 still live = 100; the 90 claim overshoots by 20.
        assert_eq!(lifetime.released_bytes, 100);
        let evidence = lifetime.release_size.unwrap();
        assert_eq!(evidence.outcome, ReleaseSizeOutcome::Conflict);
        assert_eq!(evidence.remaining_before, 70);
        assert_eq!(evidence.claimed_size, 90);
    }

    #[test]
    fn sized_cross_thread_free_still_closes_and_records_both_facts() {
        let value = run("v2|ALLOC|1|10|1|0x10|64|1|1|a\nv2|FREE|1|11|2|0x10|64");
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.closure, ClosureReason::Freed);
        assert!(value.anomalies.iter().any(|item| item.kind == AnomalyKind::CrossThreadFree));
    }

    #[test]
    fn legacy_sizeless_free_keeps_whole_object_behavior() {
        let value = run("v2|ALLOC|1|1|1|0x10|64|1|1|a\nv2|FREE|1|1|2|0x10");
        let lifetime = value.index.history(1, 0x10).unwrap().latest().unwrap();
        assert_eq!(lifetime.closure, ClosureReason::Freed);
        assert_eq!(lifetime.released_bytes, 64);
        assert_eq!(lifetime.release_size, None);
        assert!(lifetime.partial_releases.is_empty());
    }
}
