use crate::model::{EventKind, Fraction, Holder, ObjectId, StackTrace, TraceEvent};
use crate::{ErrorKind, ProfError, Result};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceObject {
    pub id: ObjectId,
    pub size: u64,
    pub estimated: Fraction,
    pub stack: StackTrace,
    /// Owner effective at the reference cutoff.
    pub holder: Holder,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceSummary {
    pub cutoff: u64,
    pub objects: BTreeMap<ObjectId, ReferenceObject>,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
    pub unknown_frees: usize,
    pub overwritten: usize,
    pub applied_handoffs: usize,
    pub stale_handoffs: usize,
    pub unknown_handoffs: usize,
    /// Live bytes grouped by the holder effective at the cutoff. This is a second
    /// cut across the same objects, so its total must equal `sampled_bytes`.
    pub sampled_by_holder: BTreeMap<Holder, u128>,
}

#[derive(Clone, Debug)]
struct OpenObject {
    id: ObjectId,
    size: u64,
    probability_num: u64,
    probability_den: u64,
    stack: StackTrace,
    holder: Holder,
}

/// A deliberately direct oracle. It keeps a flat live map and generation counters;
/// it does not call lifecycle or aggregate code. Handoffs are applied only when
/// the named generation (if any) is the one currently live.
pub fn reference_at(events: &[TraceEvent], cutoff: u64) -> Result<ReferenceSummary> {
    let mut sorted: Vec<_> = events.iter().filter(|event| event.timestamp() <= cutoff).collect();
    sorted.sort_by_key(|event| (event.timestamp(), event.order.sequence));
    let mut generations = BTreeMap::<(u32, u64), u64>::new();
    let mut open = BTreeMap::<(u32, u64), OpenObject>::new();
    let mut unknown_frees = 0usize;
    let mut overwritten = 0usize;
    let mut applied_handoffs = 0usize;
    let mut stale_handoffs = 0usize;
    let mut unknown_handoffs = 0usize;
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
                    probability_num: allocation.probability.numerator(),
                    probability_den: allocation.probability.denominator(),
                    stack: allocation.stack.clone(),
                    holder: allocation.holder.clone(),
                });
            }
            EventKind::Free(free) => {
                if open.remove(&(free.pid, free.address)).is_none() { unknown_frees += 1; }
            }
            EventKind::Handoff(handoff) => {
                let key = (handoff.pid, handoff.address);
                match open.get_mut(&key) {
                    Some(object) => {
                        // A generation-qualified handoff only applies to that exact
                        // generation. If the address has been reused, the old
                        // generation is gone and the transfer is stale.
                        if let Some(named) = handoff.generation {
                            if named != object.id.generation { stale_handoffs += 1; continue; }
                        }
                        object.holder = handoff.holder.clone();
                        applied_handoffs += 1;
                    }
                    None => {
                        // No live object at the address: there is nothing to transfer,
                        // whether or not a generation was named.
                        unknown_handoffs += 1;
                    }
                }
            }
            EventKind::Snapshot { .. } | EventKind::Gap { .. } => {}
        }
    }
    let mut objects = BTreeMap::new();
    let mut sampled_bytes = 0u128;
    let mut estimated_bytes = Fraction::ZERO;
    let mut sampled_by_holder = BTreeMap::<Holder, u128>::new();
    for value in open.into_values() {
        sampled_bytes = sampled_bytes.checked_add(value.size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "reference sampled byte overflow"))?;
        *sampled_by_holder.entry(value.holder.clone()).or_default() = sampled_by_holder
            .get(&value.holder).copied().unwrap_or(0).checked_add(value.size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "reference holder byte overflow"))?;
        let estimated = Fraction::new(value.probability_den as u128, value.probability_num as u128)
            .checked_mul_u64(value.size)?;
        estimated_bytes = estimated_bytes.checked_add(estimated)?;
        objects.insert(value.id, ReferenceObject {
            id: value.id, size: value.size, estimated, stack: value.stack, holder: value.holder,
        });
    }
    Ok(ReferenceSummary {
        cutoff, objects, sampled_bytes, estimated_bytes,
        unknown_frees, overwritten, applied_handoffs, stale_handoffs, unknown_handoffs,
        sampled_by_holder,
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

    #[test]
    fn oracle_conserves_bytes_across_holders() {
        let parsed = parse_str(
            "v2|ALLOC|1|1|1|0x10|8|1|1|a|owner-a\n\
             v2|HANDOFF|1|2|3|0x10|owner-b\n\
             v2|ALLOC|1|1|4|0x20|5|1|1|b\n",
        ).unwrap();
        let reference = reference_at(&order_events(parsed.events, ReorderConfig::default()).events, 5).unwrap();
        let holder_total: u128 = reference.sampled_by_holder.values().sum();
        assert_eq!(holder_total, reference.sampled_bytes);
        assert_eq!(reference.sampled_by_holder[&Holder::parse("owner-b")], 8);
        assert_eq!(reference.sampled_by_holder[&Holder::parse("unknown")], 5);
        assert_eq!(reference.applied_handoffs, 1);
    }
}
