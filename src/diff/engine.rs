use super::HeapSnapshot;
use crate::epoch::{diff_contributions, EpochDelta};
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
    /// Signed change per `(pid, epoch)`. Folding these rows reproduces
    /// `sampled_delta` and `estimated_delta` exactly.
    pub epoch_deltas: Vec<EpochDelta>,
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
                retained += 1;
                entries.push(DiffEntry {
                    kind: DiffKind::Retained, before: Some(*left_id), after: Some(*right_id), pid, address,
                    sampled_delta: 0, estimated_delta: SignedFraction::new(false, 0, 1),
                    before_stack: Some(object.stack.clone()), after_stack: Some(object.stack.clone()),
                });
            }
            (Some(left_id), Some(right_id)) => {
                let left = &before.objects[left_id];
                let right = &after.objects[right_id];
                reused += 1;
                entries.push(DiffEntry {
                    kind: DiffKind::Reused, before: Some(*left_id), after: Some(*right_id), pid, address,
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
    let epoch_deltas = diff_contributions(
        &before.summary.epoch_contributions,
        &after.summary.epoch_contributions,
    )?;
    entries.sort_by_key(|entry| (entry.pid, entry.address, entry.kind));

    // Conservation: the per-epoch breakdown must sum back to the headline deltas.
    debug_assert_eq!(
        epoch_deltas.iter().map(|row| row.sampled_delta).sum::<i128>(),
        sampled_delta,
        "epoch sampled deltas must conserve the snapshot sampled delta",
    );
    let epoch_estimated_sum = epoch_deltas.iter()
        .try_fold(SignedFraction::new(false, 0, 1), |acc, row| acc.checked_add(row.estimated_delta))?;
    debug_assert_eq!(
        epoch_estimated_sum, estimated_delta,
        "epoch estimated deltas must conserve the snapshot estimated delta",
    );

    Ok(SnapshotDiff {
        from: before.cutoff, to: after.cutoff, entries, retained, allocated, freed, reused,
        sampled_delta, estimated_delta, epoch_deltas,
    })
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

    #[test]
    fn epoch_deltas_partition_the_headline_delta() {
        let parsed = parse_str(
            "v2|EPOCH|1|1|1|1|1|2|startup\n\
             v2|ALLOC|1|1|2|0x10|10|1|2|a\n\
             v2|EPOCH|1|1|5|2|1|1|switch\n\
             v2|ALLOC|1|1|6|0x20|10|1|1|b\n\
             v2|FREE|1|1|8|0x10",
        ).unwrap();
        let replay = replay(&order_events(parsed.events, ReorderConfig::default()).events, ReplayConfig::default());
        let before = capture_snapshot(&replay.index, 6).unwrap();
        let after = capture_snapshot(&replay.index, 8).unwrap();
        let value = diff_snapshots(&before, &after).unwrap();
        // Epoch 1 loses a 10-byte object weighted at 20; epoch 2 keeps its 10/1 object.
        let epoch1 = value.epoch_deltas.iter().find(|row| row.epoch == 1).unwrap();
        assert_eq!(epoch1.sampled_delta, -10);
        assert_eq!(epoch1.estimated_delta.to_string(), "-20");
        let epoch2 = value.epoch_deltas.iter().find(|row| row.epoch == 2).unwrap();
        assert_eq!(epoch2.sampled_delta, 0);
        assert_eq!(value.sampled_delta, -10);
        assert_eq!(value.estimated_delta.to_string(), "-20");
        let folded_sampled: i128 = value.epoch_deltas.iter().map(|row| row.sampled_delta).sum();
        assert_eq!(folded_sampled, value.sampled_delta);
    }
}
