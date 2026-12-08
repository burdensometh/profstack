use crate::aggregate::{aggregate_live, RetentionSummary};
use crate::lifecycle::LifecycleIndex;
use crate::model::{EventOrigin, Fraction, ObjectId, StackTrace};
use crate::Result;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotObject {
    pub id: ObjectId,
    pub size: u64,
    pub estimated_bytes: Fraction,
    pub stack: StackTrace,
    pub allocation_timestamp: u64,
    /// Adopted collection fact for the object's allocation, including the
    /// provenance of every byte-identical duplicate merged into it.
    pub origin: EventOrigin,
    pub duplicate_origins: Vec<EventOrigin>,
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
            size: lifetime.size,
            estimated_bytes: lifetime.weighted_bytes()?,
            stack: lifetime.stack.clone(),
            allocation_timestamp: lifetime.allocation.timestamp,
            origin: lifetime.origin.clone(),
            duplicate_origins: lifetime.duplicate_origins.clone(),
        });
    }
    Ok(HeapSnapshot { cutoff, objects, summary: retention.summary })
}

