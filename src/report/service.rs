use crate::lifecycle::LifecycleIndex;
use crate::model::{Address, ClosureReason, Holder, OwnershipTransfer, ProcessId, StackTrace, Timestamp};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainGeneration {
    pub generation: u64,
    pub allocated_at: u64,
    pub allocation_tid: u32,
    pub released_at: Option<u64>,
    pub release_tid: Option<u32>,
    pub size: u64,
    pub stack: StackTrace,
    pub closure: ClosureReason,
    pub allocation_holder: Holder,
    /// Whether this generation was live at the query cutoff: allocated at or
    /// before it and not released at or before it.
    pub live_at_cutoff: bool,
    /// The owner at the query cutoff, which may differ from the allocation holder
    /// and from later owners depending on when the query is asked.
    pub holder_at_cutoff: Holder,
    pub current_holder: Holder,
    pub transfers: Vec<ExplainTransfer>,
    /// Ordered ownership chain as `(timestamp, holder)` from allocation onward.
    pub chain: Vec<(Timestamp, Holder)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainTransfer {
    pub timestamp: u64,
    pub from: Holder,
    pub to: Holder,
    pub tid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressExplanation {
    pub pid: ProcessId,
    pub address: Address,
    /// The cutoff used to resolve `holder_at_cutoff`; `None` means "as newest".
    pub cutoff: Option<Timestamp>,
    pub generations: Vec<ExplainGeneration>,
}

pub fn explain_address(index: &LifecycleIndex, pid: ProcessId, address: Address) -> AddressExplanation {
    explain_address_at(index, pid, address, None)
}

/// Explains generations at a cutoff. Historical queries resolve `holder_at_cutoff`
/// using only transfers that had happened by then, so a later handoff never
/// rewrites the answer for an earlier point in time.
pub fn explain_address_at(
    index: &LifecycleIndex,
    pid: ProcessId,
    address: Address,
    cutoff: Option<Timestamp>,
) -> AddressExplanation {
    let resolved = cutoff.unwrap_or(u64::MAX);
    let generations = index.history(pid, address).map(|history| {
        history.generations.iter().map(|value| ExplainGeneration {
            generation: value.id.generation,
            allocated_at: value.allocation.timestamp,
            allocation_tid: value.allocation_tid,
            released_at: value.release.map(|order| order.timestamp),
            release_tid: value.release_tid,
            size: value.size,
            stack: value.stack.clone(),
            closure: value.closure,
            allocation_holder: value.allocation_holder.clone(),
            live_at_cutoff: value.is_live_at(resolved),
            holder_at_cutoff: value.holder_at(resolved),
            current_holder: value.current_holder(),
            transfers: value.handoffs.iter().map(|transfer: &OwnershipTransfer| ExplainTransfer {
                timestamp: transfer.order.timestamp,
                from: transfer.from.clone(),
                to: transfer.to.clone(),
                tid: transfer.holder_tid,
            }).collect(),
            chain: value.ownership_chain(),
        }).collect()
    }).unwrap_or_default();
    AddressExplanation { pid, address, cutoff, generations }
}

