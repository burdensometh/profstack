use crate::model::{EventKind, Fraction, ObjectId, StackTrace, TraceEvent};
use crate::{ErrorKind, ProfError, Result};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceObject {
    pub id: ObjectId,
    pub size: u64,
    pub estimated: Fraction,
    pub stack: StackTrace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceSummary {
    pub cutoff: u64,
    pub objects: BTreeMap<ObjectId, ReferenceObject>,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
    pub unknown_frees: usize,
    pub overwritten: usize,
    pub partial_frees: usize,
    pub size_conflicts: usize,
}

#[derive(Clone, Debug)]
struct OpenObject {
    id: ObjectId,
    size: u64,
    released: u64,
    probability_num: u64,
    probability_den: u64,
    stack: StackTrace,
}

/// A deliberately direct oracle. It keeps a flat live map and generation counters;
/// it does not call lifecycle or aggregate code.
pub fn reference_at(events: &[TraceEvent], cutoff: u64) -> Result<ReferenceSummary> {
    let mut sorted: Vec<_> = events.iter().filter(|event| event.timestamp() <= cutoff).collect();
    sorted.sort_by_key(|event| (event.timestamp(), event.order.sequence));
    let mut generations = BTreeMap::<(u32, u64), u64>::new();
    let mut open = BTreeMap::<(u32, u64), OpenObject>::new();
    let mut unknown_frees = 0usize;
    let mut overwritten = 0usize;
    let mut partial_frees = 0usize;
    let mut size_conflicts = 0usize;
    for event in sorted {
        match &event.kind {
            EventKind::Allocate(allocation) => {
                let key = (allocation.pid, allocation.address);
                if open.remove(&key).is_some() { overwritten += 1; }
                let generation = generations.entry(key).or_default();
                *generation = generation.checked_add(1)
                    .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "reference generation overflow"))?;
                open.insert(key, OpenObject {
                    id: ObjectId { pid: allocation.pid, address: allocation.address, generation: *generation },
                    size: allocation.size,
                    released: 0,
                    probability_num: allocation.probability.numerator(),
                    probability_den: allocation.probability.denominator(),
                    stack: allocation.stack.clone(),
                });
            }
            EventKind::Free(free) => {
                let key = (free.pid, free.address);
                let Some(object) = open.get_mut(&key) else {
                    unknown_frees += 1;
                    continue;
                };
                match free.size {
                    None => { open.remove(&key); }
                    Some(claimed) => {
                        let remaining = object.size - object.released;
                        if claimed < remaining {
                            // Partial: deduct the verified bytes once and keep the
                            // generation live with its remaining bytes.
                            object.released += claimed;
                            partial_frees += 1;
                        } else {
                            if claimed > remaining { size_conflicts += 1; }
                            // Exact or conflict: close, charging only what remained.
                            open.remove(&key);
                        }
                    }
                }
            }
            EventKind::Snapshot { .. } | EventKind::Gap { .. } => {}
        }
    }
    let mut objects = BTreeMap::new();
    let mut sampled_bytes = 0u128;
    let mut estimated_bytes = Fraction::ZERO;
    for value in open.into_values() {
        let remaining = value.size - value.released;
        sampled_bytes = sampled_bytes.checked_add(remaining as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "reference sampled byte overflow"))?;
        let estimated = Fraction::new(value.probability_den as u128, value.probability_num as u128)
            .checked_mul_u64(remaining)?;
        estimated_bytes = estimated_bytes.checked_add(estimated)?;
        objects.insert(value.id, ReferenceObject { id: value.id, size: remaining, estimated, stack: value.stack });
    }
    Ok(ReferenceSummary {
        cutoff, objects, sampled_bytes, estimated_bytes,
        unknown_frees, overwritten, partial_frees, size_conflicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::aggregate_live;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};

    #[test]
    fn oracle_matches_production_for_reuse_and_weights() {
        let parsed = parse_str("v2|ALLOC|1|1|1|1|5|2|3|a\nv2|FREE|1|2|2|1\nv2|ALLOC|1|1|3|1|7|1|4|b").unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let replay = replay(&ordered.events, ReplayConfig::default());
        let production = aggregate_live(&replay.index, 4).unwrap();
        let reference = reference_at(&ordered.events, 4).unwrap();
        assert_eq!(production.summary.sampled_bytes, reference.sampled_bytes);
        assert_eq!(production.summary.estimated_bytes, reference.estimated_bytes);
    }
}

