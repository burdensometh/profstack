use crate::model::{Fraction, ProcessId};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessRetention {
    pub pid: ProcessId,
    pub live_objects: usize,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
    pub unknown_stack_sampled_bytes: u128,
    pub unknown_stack_estimated_bytes: Fraction,
}

impl ProcessRetention {
    pub fn new(pid: ProcessId) -> Self {
        Self {
            pid,
            live_objects: 0,
            sampled_bytes: 0,
            estimated_bytes: Fraction::ZERO,
            unknown_stack_sampled_bytes: 0,
            unknown_stack_estimated_bytes: Fraction::ZERO,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionSummary {
    pub cutoff: u64,
    pub live_objects: usize,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
    pub processes: BTreeMap<ProcessId, ProcessRetention>,
    pub stack_count: usize,
}

impl RetentionSummary {
    pub fn estimated_floor(&self) -> u128 { self.estimated_bytes.floor() }
    pub fn residual(&self) -> Fraction { self.estimated_bytes.remainder() }

    pub fn process_sampled_sum(&self) -> u128 {
        self.processes.values().map(|value| value.sampled_bytes).sum()
    }
}

