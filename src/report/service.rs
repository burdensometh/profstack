use crate::lifecycle::LifecycleIndex;
use crate::model::{Address, ClosureReason, ProcessId, ReleaseSizeEvidence, StackTrace};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainGeneration {
    pub generation: u64,
    pub allocated_at: u64,
    pub allocation_tid: u32,
    pub released_at: Option<u64>,
    pub release_tid: Option<u32>,
    pub size: u64,
    pub remaining_size: u64,
    pub released_bytes: u64,
    pub partial_releases: Vec<ReleaseSizeEvidence>,
    pub release_size: Option<ReleaseSizeEvidence>,
    pub stack: StackTrace,
    pub closure: ClosureReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressExplanation {
    pub pid: ProcessId,
    pub address: Address,
    pub generations: Vec<ExplainGeneration>,
}

pub fn explain_address(index: &LifecycleIndex, pid: ProcessId, address: Address) -> AddressExplanation {
    let generations = index.history(pid, address).map(|history| {
        history.generations.iter().map(|value| ExplainGeneration {
            generation: value.id.generation,
            allocated_at: value.allocation.timestamp,
            allocation_tid: value.allocation_tid,
            released_at: value.release.map(|order| order.timestamp),
            release_tid: value.release_tid,
            size: value.size,
            remaining_size: value.remaining_size(),
            released_bytes: value.released_bytes,
            partial_releases: value.partial_releases.clone(),
            release_size: value.release_size,
            stack: value.stack.clone(),
            closure: value.closure,
        }).collect()
    }).unwrap_or_default();
    AddressExplanation { pid, address, generations }
}

