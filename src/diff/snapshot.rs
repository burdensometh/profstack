use crate::aggregate::{aggregate_live, RetentionSummary};
use crate::lifecycle::LifecycleIndex;
use crate::model::{Fraction, ObjectId, StackTrace};
use crate::Result;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotObject {
    pub id: ObjectId,
    /// Bytes still live at the cutoff after verified partial releases.
    pub size: u64,
    /// Original allocation size; retained as release evidence.
    pub allocation_size: u64,
    pub released_bytes: u64,
    pub estimated_bytes: Fraction,
    pub stack: StackTrace,
    pub allocation_timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeapSnapshot {
    pub cutoff: u64,
    pub objects: BTreeMap<ObjectId, SnapshotObject>,
    pub summary: RetentionSummary,
}

pub fn capture_snapshot(index: &LifecycleIndex, cutoff: u64) -> Result<HeapSnapshot> {
    let retention = aggregate_live(index, cutoff)?;
    let mut objects = BTreeMap::new();
    for lifetime in index.iter().filter(|value| value.is_live_at(cutoff)) {
        objects.insert(lifetime.id, SnapshotObject {
            id: lifetime.id,
            size: lifetime.remaining_size_at(cutoff),
            allocation_size: lifetime.size,
            released_bytes: lifetime.released_bytes_at(cutoff),
            estimated_bytes: lifetime.weighted_bytes_at(cutoff)?,
            stack: lifetime.stack.clone(),
            allocation_timestamp: lifetime.allocation.timestamp,
        });
    }
    Ok(HeapSnapshot { cutoff, objects, summary: retention.summary })
}

