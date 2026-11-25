use super::HeapSnapshot;
use crate::model::{Fraction, SignedFraction, StackTrace};
use crate::{ErrorKind, ProfError, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackDelta {
    pub stack: StackTrace,
    pub before_objects: usize,
    pub after_objects: usize,
    pub object_delta: i128,
    pub before_sampled_bytes: u128,
    pub after_sampled_bytes: u128,
    pub sampled_delta: i128,
    pub before_estimated_bytes: Fraction,
    pub after_estimated_bytes: Fraction,
    pub estimated_delta: SignedFraction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackDiff {
    pub from: u64,
    pub to: u64,
    pub entries: Vec<StackDelta>,
    pub growing_stacks: usize,
    pub shrinking_stacks: usize,
    pub unchanged_stacks: usize,
}

#[derive(Clone, Debug)]
struct StackValue {
    objects: usize,
    sampled_bytes: u128,
    estimated_bytes: Fraction,
}

impl Default for StackValue {
    fn default() -> Self { Self { objects: 0, sampled_bytes: 0, estimated_bytes: Fraction::ZERO } }
}

pub fn diff_stacks(before: &HeapSnapshot, after: &HeapSnapshot) -> Result<StackDiff> {
    if before.cutoff > after.cutoff {
        return Err(ProfError::new(ErrorKind::Query, "stack diff start must not exceed end"));
    }
    let left = summarize(before)?;
    let right = summarize(after)?;
    let stacks: BTreeSet<_> = left.keys().chain(right.keys()).cloned().collect();
    let mut entries = Vec::with_capacity(stacks.len());
    let mut growing_stacks = 0;
    let mut shrinking_stacks = 0;
    let mut unchanged_stacks = 0;
    for stack in stacks {
        let before_value = left.get(&stack).cloned().unwrap_or_default();
        let after_value = right.get(&stack).cloned().unwrap_or_default();
        let estimated_delta = after_value.estimated_bytes.checked_sub(before_value.estimated_bytes)?;
        if estimated_delta.magnitude().is_zero() { unchanged_stacks += 1; }
        else if estimated_delta.negative() { shrinking_stacks += 1; }
        else { growing_stacks += 1; }
        entries.push(StackDelta {
            stack,
            before_objects: before_value.objects,
            after_objects: after_value.objects,
            object_delta: signed_usize(before_value.objects, after_value.objects)?,
            before_sampled_bytes: before_value.sampled_bytes,
            after_sampled_bytes: after_value.sampled_bytes,
            sampled_delta: signed_u128(before_value.sampled_bytes, after_value.sampled_bytes)?,
            before_estimated_bytes: before_value.estimated_bytes,
            after_estimated_bytes: after_value.estimated_bytes,
            estimated_delta,
        });
    }
    entries.sort_by(|left, right| {
        right.estimated_delta.magnitude().cmp(&left.estimated_delta.magnitude())
            .then_with(|| left.stack.cmp(&right.stack))
    });
    Ok(StackDiff { from: before.cutoff, to: after.cutoff, entries, growing_stacks, shrinking_stacks, unchanged_stacks })
}

fn summarize(snapshot: &HeapSnapshot) -> Result<BTreeMap<StackTrace, StackValue>> {
    let mut values = BTreeMap::<StackTrace, StackValue>::new();
    for object in snapshot.objects.values() {
        let value = values.entry(object.stack.clone()).or_default();
        value.objects += 1;
        value.sampled_bytes = value.sampled_bytes.checked_add(object.size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "stack diff sampled bytes overflow"))?;
        value.estimated_bytes = value.estimated_bytes.checked_add(object.estimated_bytes)?;
    }
    Ok(values)
}

fn signed_usize(before: usize, after: usize) -> Result<i128> {
    signed_u128(before as u128, after as u128)
}

fn signed_u128(before: u128, after: u128) -> Result<i128> {
    let magnitude = if after >= before { after - before } else { before - after };
    let magnitude = i128::try_from(magnitude)
        .map_err(|_| ProfError::new(ErrorKind::Arithmetic, "stack diff signed value overflow"))?;
    Ok(if after >= before { magnitude } else { -magnitude })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::capture_snapshot;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};

    #[test]
    fn stack_diff_sorts_by_absolute_estimated_change() {
        let parsed = parse_str("v2|ALLOC|1|1|1|1|4|1|1|a\nv2|ALLOC|1|1|2|2|10|1|2|b\nv2|FREE|1|1|3|1").unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let replayed = replay(&ordered.events, ReplayConfig::default());
        let value = diff_stacks(&capture_snapshot(&replayed.index, 2).unwrap(), &capture_snapshot(&replayed.index, 3).unwrap()).unwrap();
        assert_eq!(value.entries[0].stack.folded(), "a");
        assert_eq!(value.shrinking_stacks, 1);
    }
}
