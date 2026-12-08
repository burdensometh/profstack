use super::HeapSnapshot;
use crate::model::{Address, Fraction, Holder, ObjectId, ProcessId, SignedFraction, StackTrace};
use crate::{ErrorKind, ProfError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// How an address (or object) differs between two cutoffs. Growth (`Allocated`
/// and `Reused`), release (`Freed` and `Released`), and the same object changing
/// hands (`HandedOff`) are kept in separate classes. `Retained` describes an
/// object carried over unchanged, including one that merely changed holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffKind { Retained, Allocated, Freed, Reused, HandedOff, Released }

impl DiffKind {
    /// Growth of the live set: a new object at a freed address, or a new
    /// generation replacing an old one. A handoff is not growth.
    pub fn grows(self) -> bool {
        matches!(self, Self::Allocated | Self::Reused)
    }
    /// Removal of bytes present at the earlier cutoff.
    pub fn releases(self) -> bool {
        matches!(self, Self::Freed | Self::Released)
    }
}

impl fmt::Display for DiffKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Retained => "retained",
            Self::Allocated => "allocated",
            Self::Freed => "freed",
            Self::Reused => "reused",
            Self::HandedOff => "handed_off",
            Self::Released => "released",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub before: Option<ObjectId>,
    pub after: Option<ObjectId>,
    pub pid: ProcessId,
    pub address: Address,
    /// Sampled bytes of the surviving object this entry describes, if any.
    pub sampled_bytes: u128,
    pub sampled_delta: i128,
    pub estimated_delta: SignedFraction,
    pub before_stack: Option<StackTrace>,
    pub after_stack: Option<StackTrace>,
    pub before_holder: Option<Holder>,
    pub after_holder: Option<Holder>,
}

impl DiffEntry {
    /// True for the dedicated entry reporting that the same object id changed
    /// holder between the two cutoffs. The retained entry for that object stays
    /// `Retained`; this entry is the separate handoff listing.
    pub fn is_transfer(&self) -> bool {
        self.kind == DiffKind::HandedOff
    }
}

/// Per-holder net change between two cutoffs. Growth and release only count
/// distinct object ids; transfers move bytes between holders without changing
/// the process total.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderDelta {
    pub holder: Holder,
    pub live_before_bytes: u128,
    pub live_after_bytes: u128,
    pub sampled_delta: i128,
    pub estimated_delta: SignedFraction,
    pub gained_objects: usize,
    pub lost_objects: usize,
    pub received_objects: usize,
    pub transferred_out_objects: usize,
}

/// Per-process net change. This is the cross-process summary that must reconcile
/// with the object-level entries: the sum of its deltas equals `sampled_delta`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessDelta {
    pub pid: ProcessId,
    pub live_before_bytes: u128,
    pub live_after_bytes: u128,
    pub sampled_delta: i128,
    pub estimated_delta: SignedFraction,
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
    /// Objects carried over from `from` that were closed by `to`.
    pub released: usize,
    /// Objects carried over from `from` that changed holder without changing id.
    pub handed_off: usize,
    pub sampled_delta: i128,
    pub estimated_delta: SignedFraction,
    /// Holder-level explanation of the change, sorted by descending magnitude.
    pub holders: Vec<HolderDelta>,
    /// Per-process reconciliation across the whole trace, sorted by pid.
    pub processes: Vec<ProcessDelta>,
}

impl SnapshotDiff {
    /// Sampled bytes removed from the earlier live set, whether by free or by
    /// address reuse that closed the earlier generation.
    pub fn grown_sampled_bytes(&self) -> i128 {
        self.entries.iter().filter(|entry| entry.kind.grows()).map(|entry| entry.sampled_delta).sum()
    }

    pub fn released_sampled_bytes(&self) -> i128 {
        self.entries.iter().filter(|entry| entry.kind.releases()).map(|entry| entry.sampled_delta).sum()
    }

    /// Sampled bytes that changed holder while staying live for the same id.
    pub fn transferred_sampled_bytes(&self) -> u128 {
        self.entries.iter().filter(|entry| entry.kind == DiffKind::HandedOff)
            .map(|entry| entry.sampled_bytes)
            .sum()
    }

    /// The per-process sampled deltas must sum to the object-level delta. The
    /// per-holder deltas are a second cut across the same conserved total.
    pub fn process_sampled_total(&self) -> i128 {
        let mut by_pid = BTreeMap::<ProcessId, i128>::new();
        for entry in &self.entries {
            *by_pid.entry(entry.pid).or_default() += entry.sampled_delta;
        }
        by_pid.values().sum()
    }

    pub fn holder_sampled_total(&self) -> i128 {
        self.holders.iter().map(|delta| delta.sampled_delta).sum()
    }

    /// Sum of the per-process sampled deltas. Must equal `sampled_delta` so the
    /// cross-process summary reconciles with the object-level detail.
    pub fn process_sampled_sum(&self) -> i128 {
        self.processes.iter().map(|delta| delta.sampled_delta).sum()
    }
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
    let mut released = 0;
    let mut handed_off = 0;

    let before_by_address = address_map(before);
    let after_by_address = address_map(after);
    let addresses: BTreeSet<_> = before_by_address.keys().chain(after_by_address.keys()).copied().collect();
    for key @ (pid, address) in addresses {
        match (before_by_address.get(&key), after_by_address.get(&key)) {
            (Some(left_id), Some(right_id)) if left_id == right_id => {
                let left = &before.objects[left_id];
                let right = &after.objects[right_id];
                retained += 1;
                let holder_changed = left.holder != right.holder;
                if holder_changed { handed_off += 1; }
                entries.push(DiffEntry {
                    kind: DiffKind::Retained, before: Some(*left_id), after: Some(*right_id), pid, address,
                    sampled_bytes: right.size as u128, sampled_delta: 0, estimated_delta: SignedFraction::new(false, 0, 1),
                    before_stack: Some(left.stack.clone()), after_stack: Some(right.stack.clone()),
                    before_holder: Some(left.holder.clone()), after_holder: Some(right.holder.clone()),
                });
                if holder_changed {
                    entries.push(DiffEntry {
                        kind: DiffKind::HandedOff, before: Some(*left_id), after: Some(*right_id), pid, address,
                        sampled_bytes: right.size as u128, sampled_delta: 0, estimated_delta: SignedFraction::new(false, 0, 1),
                        before_stack: Some(left.stack.clone()), after_stack: Some(right.stack.clone()),
                        before_holder: Some(left.holder.clone()), after_holder: Some(right.holder.clone()),
                    });
                }
            }
            (Some(left_id), Some(right_id)) => {
                let left = &before.objects[left_id];
                let right = &after.objects[right_id];
                reused += 1;
                released += 1;
                // Address reuse closes the earlier generation and opens a new one.
                // Growth of the replacement and release of the old object are listed
                // separately; together their deltas equal the net change at the address.
                entries.push(DiffEntry {
                    kind: DiffKind::Reused, before: Some(*left_id), after: Some(*right_id), pid, address,
                    sampled_bytes: right.size as u128, sampled_delta: to_i128(right.size as u128)?,
                    estimated_delta: SignedFraction::new(false, right.estimated_bytes.numerator(), right.estimated_bytes.denominator()),
                    before_stack: Some(left.stack.clone()), after_stack: Some(right.stack.clone()),
                    before_holder: Some(left.holder.clone()), after_holder: Some(right.holder.clone()),
                });
                entries.push(DiffEntry {
                    kind: DiffKind::Released, before: Some(*left_id), after: None, pid, address,
                    sampled_bytes: left.size as u128, sampled_delta: -to_i128(left.size as u128)?,
                    estimated_delta: SignedFraction::new(true, left.estimated_bytes.numerator(), left.estimated_bytes.denominator()),
                    before_stack: Some(left.stack.clone()), after_stack: None,
                    before_holder: Some(left.holder.clone()), after_holder: None,
                });
            }
            (None, Some(right_id)) => {
                let right = &after.objects[right_id];
                allocated += 1;
                entries.push(DiffEntry {
                    kind: DiffKind::Allocated, before: None, after: Some(*right_id), pid, address,
                    sampled_bytes: right.size as u128, sampled_delta: to_i128(right.size as u128)?,
                    estimated_delta: SignedFraction::new(false, right.estimated_bytes.numerator(), right.estimated_bytes.denominator()),
                    before_stack: None, after_stack: Some(right.stack.clone()),
                    before_holder: None, after_holder: Some(right.holder.clone()),
                });
            }
            (Some(left_id), None) => {
                let left = &before.objects[left_id];
                freed += 1;
                entries.push(DiffEntry {
                    kind: DiffKind::Freed, before: Some(*left_id), after: None, pid, address,
                    sampled_bytes: left.size as u128, sampled_delta: -to_i128(left.size as u128)?,
                    estimated_delta: SignedFraction::new(true, left.estimated_bytes.numerator(), left.estimated_bytes.denominator()),
                    before_stack: Some(left.stack.clone()), after_stack: None,
                    before_holder: Some(left.holder.clone()), after_holder: None,
                });
            }
            (None, None) => unreachable!(),
        }
    }

    let sampled_delta = signed_delta(before.summary.sampled_bytes, after.summary.sampled_bytes)?;
    let estimated_delta = after.summary.estimated_bytes.checked_sub(before.summary.estimated_bytes)?;
    let holders = holder_deltas(before, after)?;
    let processes = process_deltas(before, after)?;
    entries.sort_by_key(|entry| (entry.pid, entry.address, entry.kind));
    Ok(SnapshotDiff {
        from: before.cutoff, to: after.cutoff, entries,
        retained, allocated, freed, reused, released, handed_off,
        sampled_delta, estimated_delta, holders, processes,
    })
}

fn address_map(snapshot: &HeapSnapshot) -> BTreeMap<(ProcessId, Address), ObjectId> {
    snapshot.objects.keys().map(|id| ((id.pid, id.address), *id)).collect()
}

/// Groups live bytes by process on each side and reconciles their net deltas.
/// Nothing here needs object identity: summing all live sizes at each cutoff
/// reproduces the same total the object-level entries account for.
fn process_deltas(before: &HeapSnapshot, after: &HeapSnapshot) -> Result<Vec<ProcessDelta>> {
    let mut before_by_pid = BTreeMap::<ProcessId, u128>::new();
    let mut after_by_pid = BTreeMap::<ProcessId, u128>::new();
    let mut estimated_before = BTreeMap::<ProcessId, Fraction>::new();
    let mut estimated_after = BTreeMap::<ProcessId, Fraction>::new();
    for object in before.objects.values() {
        let slot = before_by_pid.entry(object.id.pid).or_default();
        *slot = slot.checked_add(object.size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "process before byte overflow"))?;
        let total = estimated_before.entry(object.id.pid).or_insert(Fraction::ZERO);
        *total = total.checked_add(object.estimated_bytes)?;
    }
    for object in after.objects.values() {
        let slot = after_by_pid.entry(object.id.pid).or_default();
        *slot = slot.checked_add(object.size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "process after byte overflow"))?;
        let total = estimated_after.entry(object.id.pid).or_insert(Fraction::ZERO);
        *total = total.checked_add(object.estimated_bytes)?;
    }
    let pids: BTreeSet<ProcessId> = before_by_pid.keys().chain(after_by_pid.keys()).copied().collect();
    let mut values = Vec::with_capacity(pids.len());
    for pid in pids {
        let live_before_bytes = before_by_pid.get(&pid).copied().unwrap_or(0);
        let live_after_bytes = after_by_pid.get(&pid).copied().unwrap_or(0);
        let start = estimated_before.get(&pid).cloned().unwrap_or(Fraction::ZERO);
        let end = estimated_after.get(&pid).cloned().unwrap_or(Fraction::ZERO);
        values.push(ProcessDelta {
            pid,
            live_before_bytes,
            live_after_bytes,
            sampled_delta: signed_u128(live_before_bytes, live_after_bytes)?,
            estimated_delta: end.checked_sub(start)?,
        });
    }
    Ok(values)
}

fn holder_deltas(before: &HeapSnapshot, after: &HeapSnapshot) -> Result<Vec<HolderDelta>> {
    let mut holders = BTreeMap::<Holder, HolderDelta>::new();
    let mut estimated_before = BTreeMap::<Holder, Fraction>::new();
    let mut estimated_after = BTreeMap::<Holder, Fraction>::new();
    for object in before.objects.values() {
        let delta = holders.entry(object.holder.clone()).or_insert_with(|| HolderDelta::new(object.holder.clone()));
        delta.live_before_bytes = delta.live_before_bytes.checked_add(object.size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "holder before byte overflow"))?;
        let total = estimated_before.entry(object.holder.clone()).or_insert(Fraction::ZERO);
        *total = total.checked_add(object.estimated_bytes)?;
    }
    for object in after.objects.values() {
        let delta = holders.entry(object.holder.clone()).or_insert_with(|| HolderDelta::new(object.holder.clone()));
        delta.live_after_bytes = delta.live_after_bytes.checked_add(object.size as u128)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "holder after byte overflow"))?;
        let total = estimated_after.entry(object.holder.clone()).or_insert(Fraction::ZERO);
        *total = total.checked_add(object.estimated_bytes)?;
    }
    for (id, object) in &before.objects {
        let delta = holders.get_mut(&object.holder).expect("holder inserted");
        match after.objects.get(id) {
            None => delta.lost_objects += 1,
            Some(next) if next.holder != object.holder => delta.transferred_out_objects += 1,
            Some(_) => {}
        }
    }
    for (id, object) in &after.objects {
        let delta = holders.get_mut(&object.holder).expect("holder inserted");
        match before.objects.get(id) {
            None => delta.gained_objects += 1,
            Some(previous) if previous.holder != object.holder => delta.received_objects += 1,
            Some(_) => {}
        }
    }
    let mut values: Vec<HolderDelta> = holders.into_values().collect();
    for value in &mut values {
        value.sampled_delta = signed_u128(value.live_before_bytes, value.live_after_bytes)?;
        let start = estimated_before.get(&value.holder).cloned().unwrap_or(Fraction::ZERO);
        let end = estimated_after.get(&value.holder).cloned().unwrap_or(Fraction::ZERO);
        value.estimated_delta = end.checked_sub(start)?;
    }
    values.sort_by(|left, right| {
        right.sampled_delta.abs().cmp(&left.sampled_delta.abs())
            .then_with(|| left.holder.cmp(&right.holder))
    });
    Ok(values)
}

fn signed_delta(before: u128, after: u128) -> Result<i128> {
    signed_u128(before, after)
}

fn signed_u128(before: u128, after: u128) -> Result<i128> {
    let magnitude = if after >= before { after - before } else { before - after };
    let magnitude = i128::try_from(magnitude)
        .map_err(|_| ProfError::new(ErrorKind::Arithmetic, "signed byte delta overflow"))?;
    Ok(if after >= before { magnitude } else { -magnitude })
}

fn to_i128(value: u128) -> Result<i128> {
    i128::try_from(value).map_err(|_| ProfError::new(ErrorKind::Arithmetic, "signed byte delta overflow"))
}

impl HolderDelta {
    fn new(holder: Holder) -> Self {
        Self {
            holder,
            live_before_bytes: 0,
            live_after_bytes: 0,
            sampled_delta: 0,
            estimated_delta: SignedFraction::new(false, 0, 1),
            gained_objects: 0,
            lost_objects: 0,
            received_objects: 0,
            transferred_out_objects: 0,
        }
    }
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
        assert_eq!(value.released, 1);
        assert_eq!(value.retained, 0);
        assert_eq!(value.entries.iter().find(|entry| entry.kind == DiffKind::Reused).unwrap().before.unwrap().generation, 1);
        assert_eq!(value.entries.iter().find(|entry| entry.kind == DiffKind::Reused).unwrap().after.unwrap().generation, 2);
    }

    #[test]
    fn handoff_is_listed_separately_from_growth_and_free() {
        let parsed = parse_str(
            "v2|ALLOC|1|1|0|0x50|3|1|1|f|owner-z\n\
             v2|ALLOC|1|1|1|0x10|8|1|1|a|owner-a\n\
             v2|HANDOFF|1|2|3|0x10|owner-b\n\
             v2|FREE|1|3|4|0x50\n\
             v2|ALLOC|1|3|5|0x20|6|1|1|b|owner-c\n",
        ).unwrap();
        let replay = replay(&order_events(parsed.events, ReorderConfig::default()).events, ReplayConfig::default());
        let before = capture_snapshot(&replay.index, 2).unwrap();
        let after = capture_snapshot(&replay.index, 6).unwrap();
        let value = diff_snapshots(&before, &after).unwrap();
        assert_eq!(value.handed_off, 1);
        assert_eq!(value.allocated, 1);
        assert_eq!(value.freed, 1);
        assert_eq!(value.retained, 1);
        assert_eq!(value.transferred_sampled_bytes(), 8);
        // Conservation: holder deltas and process totals agree with the net delta.
        assert_eq!(value.holder_sampled_total(), value.sampled_delta);
        assert_eq!(value.process_sampled_total(), value.sampled_delta);
        assert_eq!(value.process_sampled_sum(), value.sampled_delta);
        assert_eq!(value.grown_sampled_bytes(), 6);
        assert_eq!(value.released_sampled_bytes(), -3);
        assert_eq!(value.sampled_delta, 3);
    }
}
