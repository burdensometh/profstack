use crate::model::{
    Address, ClosureReason, EventOrder, ObjectId, ObjectLifetime, ProcessEpoch, ProcessId,
    ProcessIdentity,
};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default)]
pub struct AddressHistory {
    pub generations: Vec<ObjectLifetime>,
}

impl AddressHistory {
    pub fn latest(&self) -> Option<&ObjectLifetime> { self.generations.last() }
    pub fn latest_mut(&mut self) -> Option<&mut ObjectLifetime> { self.generations.last_mut() }
    pub fn next_generation(&self) -> u64 { self.generations.last().map_or(1, |value| value.id.generation + 1) }
    pub fn live(&self) -> Option<&ObjectLifetime> { self.generations.iter().rev().find(|value| value.release.is_none()) }
    pub fn live_mut(&mut self) -> Option<&mut ObjectLifetime> { self.generations.iter_mut().rev().find(|value| value.release.is_none()) }
}

/// Address histories are keyed by the full process identity, so two incarnations
/// of the same pid never share an address space. Legacy (`Unspecified`) epochs
/// keep the old pid-only keying and therefore the old numbering.
#[derive(Clone, Debug, Default)]
pub struct LifecycleIndex {
    by_address: BTreeMap<(ProcessIdentity, Address), AddressHistory>,
}

impl LifecycleIndex {
    pub fn history(&self, process: ProcessIdentity, address: Address) -> Option<&AddressHistory> {
        self.by_address.get(&(process, address))
    }

    pub fn history_mut(&mut self, process: ProcessIdentity, address: Address) -> &mut AddressHistory {
        self.by_address.entry((process, address)).or_default()
    }

    pub fn object(&self, id: ObjectId) -> Option<&ObjectLifetime> {
        self.history(id.process, id.address)?.generations.iter().find(|value| value.id == id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &ObjectLifetime> {
        self.by_address.values().flat_map(|history| history.generations.iter())
    }

    pub fn histories(&self) -> impl Iterator<Item = (&(ProcessIdentity, Address), &AddressHistory)> {
        self.by_address.iter()
    }

    pub fn live_at(&self, cutoff: u64) -> Vec<&ObjectLifetime> {
        self.iter().filter(|value| value.is_live_at(cutoff)).collect()
    }

    pub fn len(&self) -> usize { self.iter().count() }
    pub fn is_empty(&self) -> bool { self.by_address.is_empty() }

    /// Marks every still-live object of one process incarnation as released at
    /// the epoch boundary. A restart is not a free: no thread is credited and
    /// the closure reason is `Restarted`, so a later free in the new incarnation
    /// can never be confused with the old one.
    pub fn release_incarnation(
        &mut self,
        pid: ProcessId,
        epoch: ProcessEpoch,
        order: EventOrder,
    ) -> usize {
        let mut released = 0usize;
        for ((process, _), history) in self.by_address.iter_mut() {
            if process.pid != pid || process.epoch != epoch { continue; }
            for lifetime in history.generations.iter_mut() {
                if lifetime.release.is_none() {
                    lifetime.release = Some(order);
                    lifetime.release_tid = None;
                    lifetime.closure = ClosureReason::Restarted;
                    released += 1;
                }
            }
        }
        released
    }
}
