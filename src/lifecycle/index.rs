use crate::model::{Address, ObjectId, ObjectLifetime, ProcessId};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default)]
pub struct AddressHistory {
    pub generations: Vec<ObjectLifetime>,
}

impl AddressHistory {
    pub fn latest(&self) -> Option<&ObjectLifetime> { self.generations.last() }
    pub fn latest_mut(&mut self) -> Option<&mut ObjectLifetime> { self.generations.last_mut() }
    pub fn next_generation(&self) -> u64 { self.generations.last().map_or(1, |value| value.id.generation + 1) }
    /// Quarantined generations are stopped objects: they stay in the index as
    /// conflict evidence but never count as live and never absorb later frees.
    pub fn live(&self) -> Option<&ObjectLifetime> {
        self.generations.iter().rev().find(|value| value.release.is_none() && !value.quarantined)
    }
    pub fn live_mut(&mut self) -> Option<&mut ObjectLifetime> {
        self.generations.iter_mut().rev().find(|value| value.release.is_none() && !value.quarantined)
    }
}

#[derive(Clone, Debug, Default)]
pub struct LifecycleIndex {
    by_address: BTreeMap<(ProcessId, Address), AddressHistory>,
}

impl LifecycleIndex {
    pub fn history(&self, pid: ProcessId, address: Address) -> Option<&AddressHistory> {
        self.by_address.get(&(pid, address))
    }

    pub fn history_mut(&mut self, pid: ProcessId, address: Address) -> &mut AddressHistory {
        self.by_address.entry((pid, address)).or_default()
    }

    pub fn object(&self, id: ObjectId) -> Option<&ObjectLifetime> {
        self.history(id.pid, id.address)?.generations.iter().find(|value| value.id == id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &ObjectLifetime> {
        self.by_address.values().flat_map(|history| history.generations.iter())
    }

    pub fn histories(&self) -> impl Iterator<Item = (&(ProcessId, Address), &AddressHistory)> {
        self.by_address.iter()
    }

    pub fn live_at(&self, cutoff: u64) -> Vec<&ObjectLifetime> {
        self.iter().filter(|value| value.is_live_at(cutoff)).collect()
    }

    pub fn len(&self) -> usize { self.iter().count() }
    pub fn is_empty(&self) -> bool { self.by_address.is_empty() }
}

