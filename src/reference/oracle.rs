use crate::model::{EpochId, EventKind, Fraction, ObjectId, StackTrace, TraceEvent, IMPLICIT_EPOCH_ID};
use crate::{ErrorKind, ProfError, Result};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceObject {
    pub id: ObjectId,
    pub size: u64,
    pub estimated: Fraction,
    pub stack: StackTrace,
    pub epoch: EpochId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceSummary {
    pub cutoff: u64,
    pub objects: BTreeMap<ObjectId, ReferenceObject>,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
    pub unknown_frees: usize,
    pub overwritten: usize,
    pub epoch_declarations: usize,
}

#[derive(Clone, Debug)]
struct OpenObject {
    id: ObjectId,
    size: u64,
    probability_num: u64,
    probability_den: u64,
    stack: StackTrace,
    epoch: EpochId,
}

/// A deliberately direct oracle. It keeps a flat live map and generation counters;
/// it does not call lifecycle or aggregate code. The epoch cursor is likewise
/// maintained independently of the production registry.
pub fn reference_at(events: &[TraceEvent], cutoff: u64) -> Result<ReferenceSummary> {
    let mut sorted: Vec<_> = events.iter().filter(|event| event.timestamp() <= cutoff).collect();
    sorted.sort_by_key(|event| (event.timestamp(), event.order.sequence));
    let mut generations = BTreeMap::<(u32, u64), u64>::new();
    let mut open = BTreeMap::<(u32, u64), OpenObject>::new();
    let mut active_epoch = BTreeMap::<u32, EpochId>::new();
    let mut unknown_frees = 0usize;
    let mut overwritten = 0usize;
    let mut epoch_declarations = 0usize;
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
                    epoch: active_epoch.get(&allocation.pid).copied().unwrap_or(IMPLICIT_EPOCH_ID),
                });
            }
            EventKind::Free(free) => {
                if open.remove(&(free.pid, free.address)).is_none() { unknown_frees += 1; }
            }
            EventKind::Epoch(epoch) => {
                epoch_declarations += 1;
                active_epoch.insert(epoch.pid, epoch.epoch);
            }
            EventKind::Snapshot { .. } | EventKind::Gap { .. } => {}
        }
    }
    let mut objects = BTreeMap::new();
    let mut sampled_bytes = 0u128;
    let mut estimated_bytes = Fraction::ZERO;
    for value in open.into_values() {
        sampled_bytes = sampled_bytes.checked_add(value.size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "reference sampled byte overflow"))?;
        let estimated = Fraction::new(value.probability_den as u128, value.probability_num as u128)
            .checked_mul_u64(value.size)?;
        estimated_bytes = estimated_bytes.checked_add(estimated)?;
        objects.insert(value.id, ReferenceObject {
            id: value.id, size: value.size, estimated, stack: value.stack, epoch: value.epoch,
        });
    }
    Ok(ReferenceSummary { cutoff, objects, sampled_bytes, estimated_bytes, unknown_frees, overwritten, epoch_declarations })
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
    fn oracle_pins_epochs_independently_of_late_declarations() {
        // The epoch event arrives late but deterministic ordering replays it at
        // t=12, before the t=20 allocation. Both implementations must resolve
        // the same epoch from replay position while keeping each object's own
        // embedded probability immutable.
        let parsed = parse_str(
            "v2|ALLOC|1|1|20|1|8|1|4|a\n\
             v2|EPOCH|1|1|12|3|1|2|late\n\
             v2|ALLOC|1|1|30|2|8|1|2|b",
        ).unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let reference = reference_at(&ordered.events, 40).unwrap();
        let epochs: Vec<_> = reference.objects.values().map(|object| (object.id.address, object.epoch)).collect();
        assert_eq!(epochs, vec![(1u64, 3u64), (2, 3)]);
        assert_eq!(reference.epoch_declarations, 1);
        // The earlier object keeps its own 1/4 weight despite the epoch switch.
        let first = &reference.objects[&ObjectId { pid: 1, address: 1, generation: 1 }];
        assert_eq!(first.estimated.to_string(), "32");
    }
}

