use crate::lifecycle::LifecycleIndex;
use crate::model::{Address, ClosureReason, ProcessId, ProcessIdentity, StackTrace};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainGeneration {
    pub generation: u64,
    pub process: ProcessIdentity,
    pub allocated_at: u64,
    pub allocation_tid: u32,
    pub released_at: Option<u64>,
    pub release_tid: Option<u32>,
    pub size: u64,
    pub stack: StackTrace,
    pub closure: ClosureReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressExplanation {
    pub pid: ProcessId,
    pub address: Address,
    pub generations: Vec<ExplainGeneration>,
}

impl AddressExplanation {
    /// Number of distinct process incarnations that used this address.
    pub fn process_incarnations(&self) -> usize {
        self.generations.iter().map(|value| value.process.epoch).collect::<std::collections::BTreeSet<_>>().len()
    }
}

/// Explains an address across every incarnation recorded for a pid. Legacy
/// traces contribute a single implicit incarnation. Passing `epoch` restricts
/// the explanation to that one incarnation.
pub fn explain_address(
    index: &LifecycleIndex,
    pid: ProcessId,
    address: Address,
    epoch: Option<crate::model::ProcessEpoch>,
) -> AddressExplanation {
    let mut generations = Vec::new();
    for ((process, candidate), history) in index.histories() {
        if process.pid != pid || *candidate != address { continue; }
        if let Some(only) = epoch {
            if process.epoch != only { continue; }
        }
        generations.extend(history.generations.iter().map(|value| ExplainGeneration {
            generation: value.id.generation,
            process: value.id.process,
            allocated_at: value.allocation.timestamp,
            allocation_tid: value.allocation_tid,
            released_at: value.release.map(|order| order.timestamp),
            release_tid: value.release_tid,
            size: value.size,
            stack: value.stack.clone(),
            closure: value.closure,
        }));
    }
    generations.sort_by_key(|value| (value.process, value.allocated_at));
    AddressExplanation { pid, address, generations }
}
