use super::HeapSnapshot;
use crate::model::{Address, ObjectId, ProcessId, SignedFraction, StackTrace};
use crate::{ErrorKind, ProfError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffKind { Retained, Allocated, Freed, Reused }

impl fmt::Display for DiffKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self { Self::Retained => "retained", Self::Allocated => "allocated", Self::Freed => "freed", Self::Reused => "reused" })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub before: Option<ObjectId>,
    pub after: Option<ObjectId>,
    pub pid: ProcessId,
    pub address: Address,
    /// Live (remaining) bytes at each cutoff, so partial releases show up on
    /// retained objects instead of being hidden behind a zero delta.
    pub before_size: Option<u64>,
    pub after_size: Option<u64>,
    pub sampled_delta: i128,
    pub estimated_delta: SignedFraction,
    pub before_stack: Option<StackTrace>,
    pub after_stack: Option<StackTrace>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub from: u64,
    pub to: u64,
    pub entries: Vec<DiffEntry>,
    pub retained: usize,
    pub allocated: usize,
    pub freed: usize,
    pub reused: usize,
    pub sampled_delta: i128,
    pub estimated_delta: SignedFraction,
}

pub fn diff_snapshots(before: &HeapSnapshot, after: &HeapSnapshot) -> Result<SnapshotDiff> {
    if before.cutoff > after.cutoff {
        return Err(ProfError::new(ErrorKind::Query, "diff start must not be after diff end"));
    }
    let mut entries = Vec::new();
    let mut retained = 0;
    let mut allocated = 0;
    let mut freed = 0;
    let mut reused = 0;

    let before_by_address = address_map(before);
    let after_by_address = address_map(after);
    let addresses: BTreeSet<_> = before_by_address.keys().chain(after_by_address.keys()).copied().collect();
    for key @ (pid, address) in addresses {
        match (before_by_address.get(&key), after_by_address.get(&key)) {
            (Some(left_id), Some(right_id)) if left_id == right_id => {
                let object = &before.objects[left_id];
                let after_object = &after.objects[right_id];
                retained += 1;
                entries.push(DiffEntry {
                    kind: DiffKind::Retained, before: Some(*left_id), after: Some(*right_id), pid, address,
                    before_size: Some(object.size), after_size: Some(after_object.size),
                    sampled_delta: signed_delta(object.size as u128, after_object.size as u128)?,
                    estimated_delta: after_object.estimated_bytes.checked_sub(object.estimated_bytes)?,
                    before_stack: Some(object.stack.clone()), after_stack: Some(object.stack.clone()),
                });
            }
            (Some(left_id), Some(right_id)) => {
                let left = &before.objects[left_id];
                let right = &after.objects[right_id];
                reused += 1;
                entries.push(DiffEntry {
                    kind: DiffKind::Reused, before: Some(*left_id), after: Some(*right_id), pid, address,
                    before_size: Some(left.size), after_size: Some(right.size),
                    sampled_delta: signed_delta(left.size as u128, right.size as u128)?,
                    estimated_delta: right.estimated_bytes.checked_sub(left.estimated_bytes)?,
                    before_stack: Some(left.stack.clone()), after_stack: Some(right.stack.clone()),
                });
            }
            (None, Some(right_id)) => {
                let right = &after.objects[right_id];
                allocated += 1;
                entries.push(DiffEntry {
                    kind: DiffKind::Allocated, before: None, after: Some(*right_id), pid, address,
                    before_size: None, after_size: Some(right.size),
                    sampled_delta: to_i128(right.size as u128)?,
                    estimated_delta: SignedFraction::new(false, right.estimated_bytes.numerator(), right.estimated_bytes.denominator()),
                    before_stack: None, after_stack: Some(right.stack.clone()),
                });
            }
            (Some(left_id), None) => {
                let left = &before.objects[left_id];
                freed += 1;
                entries.push(DiffEntry {
                    kind: DiffKind::Freed, before: Some(*left_id), after: None, pid, address,
                    before_size: Some(left.size), after_size: None,
                    sampled_delta: -to_i128(left.size as u128)?,
                    estimated_delta: SignedFraction::new(true, left.estimated_bytes.numerator(), left.estimated_bytes.denominator()),
                    before_stack: Some(left.stack.clone()), after_stack: None,
                });
            }
            (None, None) => unreachable!(),
        }
    }
    let sampled_delta = signed_delta(before.summary.sampled_bytes, after.summary.sampled_bytes)?;
    let estimated_delta = after.summary.estimated_bytes.checked_sub(before.summary.estimated_bytes)?;
    entries.sort_by_key(|entry| (entry.pid, entry.address, entry.kind));
    Ok(SnapshotDiff { from: before.cutoff, to: after.cutoff, entries, retained, allocated, freed, reused, sampled_delta, estimated_delta })
}

fn address_map(snapshot: &HeapSnapshot) -> BTreeMap<(ProcessId, Address), ObjectId> {
    snapshot.objects.keys().map(|id| ((id.pid, id.address), *id)).collect()
}

fn signed_delta(before: u128, after: u128) -> Result<i128> {
    if after >= before { to_i128(after - before) } else { Ok(-to_i128(before - after)?) }
}

fn to_i128(value: u128) -> Result<i128> {
    i128::try_from(value).map_err(|_| ProfError::new(ErrorKind::Arithmetic, "signed byte delta overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::capture_snapshot;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};

    #[test]
    fn reuse_is_not_reported_as_retained() {
        let parsed = parse_str("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|FREE|1|1|2|0x10\nv2|ALLOC|1|1|3|0x10|4|1|1|b").unwrap();
        let replay = replay(&order_events(parsed.events, ReorderConfig::default()).events, ReplayConfig::default());
        let before = capture_snapshot(&replay.index, 1).unwrap();
        let after = capture_snapshot(&replay.index, 3).unwrap();
        let value = diff_snapshots(&before, &after).unwrap();
        assert_eq!(value.reused, 1);
        assert_eq!(value.retained, 0);
        assert_eq!(value.entries[0].before.unwrap().generation, 1);
        assert_eq!(value.entries[0].after.unwrap().generation, 2);
    }
}
