use crate::lifecycle::LifecycleIndex;
use crate::model::{Address, ClosureReason, EpochId, ProcessId, StackTrace};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainGeneration {
    pub generation: u64,
    pub allocated_at: u64,
    pub allocation_tid: u32,
    pub released_at: Option<u64>,
    pub release_tid: Option<u32>,
    pub size: u64,
    pub epoch: EpochId,
    pub probability_numerator: u64,
    pub probability_denominator: u64,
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
            epoch: value.epoch,
            probability_numerator: value.probability.numerator(),
            probability_denominator: value.probability.denominator(),
            stack: value.stack.clone(),
            closure: value.closure,
        }).collect()
    }).unwrap_or_default();
    AddressExplanation { pid, address, generations }
}

