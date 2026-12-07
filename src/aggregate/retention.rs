use super::{ProcessRetention, RetentionSummary};
use crate::lifecycle::LifecycleIndex;
use crate::model::{Fraction, StackTrace};
use crate::{ErrorKind, ProfError, Result};
use std::cmp::Ordering;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackRetention {
    pub stack: StackTrace,
    pub live_objects: usize,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
    pub processes: BTreeMap<u32, usize>,
}

impl StackRetention {
    fn new(stack: StackTrace) -> Self {
        Self { stack, live_objects: 0, sampled_bytes: 0, estimated_bytes: Fraction::ZERO, processes: BTreeMap::new() }
    }
}

#[derive(Clone, Debug)]
pub struct AggregatedRetention {
    pub summary: RetentionSummary,
    pub stacks: Vec<StackRetention>,
}

impl AggregatedRetention {
    pub fn top_stacks(&self, limit: usize) -> &[StackRetention] {
        &self.stacks[..limit.min(self.stacks.len())]
    }
}

pub fn aggregate_live(index: &LifecycleIndex, cutoff: u64) -> Result<AggregatedRetention> {
    let mut live_objects = 0usize;
    let mut sampled_bytes = 0u128;
    let mut estimated_bytes = Fraction::ZERO;
    let mut processes = BTreeMap::<u32, ProcessRetention>::new();
    let mut stacks = BTreeMap::<StackTrace, StackRetention>::new();

    for lifetime in index.iter().filter(|value| value.is_live_at(cutoff)) {
        let sampled = lifetime.remaining_size_at(cutoff) as u128;
        let estimated = lifetime.weighted_bytes_at(cutoff)?;
        live_objects = live_objects.checked_add(1)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "live object count overflow"))?;
        sampled_bytes = sampled_bytes.checked_add(sampled)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "sampled byte count overflow"))?;
        estimated_bytes = estimated_bytes.checked_add(estimated)?;

        let process = processes.entry(lifetime.id.pid).or_insert_with(|| ProcessRetention::new(lifetime.id.pid));
        process.live_objects += 1;
        process.sampled_bytes = process.sampled_bytes.checked_add(sampled)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "process sampled byte count overflow"))?;
        process.estimated_bytes = process.estimated_bytes.checked_add(estimated)?;
        if lifetime.stack.is_unknown() {
            process.unknown_stack_sampled_bytes += sampled;
            process.unknown_stack_estimated_bytes = process.unknown_stack_estimated_bytes.checked_add(estimated)?;
        }

        let stack = stacks.entry(lifetime.stack.clone()).or_insert_with(|| StackRetention::new(lifetime.stack.clone()));
        stack.live_objects += 1;
        stack.sampled_bytes = stack.sampled_bytes.checked_add(sampled)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "stack sampled byte count overflow"))?;
        stack.estimated_bytes = stack.estimated_bytes.checked_add(estimated)?;
        *stack.processes.entry(lifetime.id.pid).or_default() += 1;
    }

    let mut stacks: Vec<_> = stacks.into_values().collect();
    stacks.sort_by(|left, right| {
        right.estimated_bytes.cmp(&left.estimated_bytes)
            .then_with(|| right.sampled_bytes.cmp(&left.sampled_bytes))
            .then_with(|| left.stack.cmp(&right.stack))
    });
    let stack_count = stacks.len();

    let summary = RetentionSummary { cutoff, live_objects, sampled_bytes, estimated_bytes, processes, stack_count };
    debug_assert_eq!(summary.sampled_bytes, summary.process_sampled_sum());
    Ok(AggregatedRetention { summary, stacks })
}

pub fn compare_stack_retention(left: &StackRetention, right: &StackRetention) -> Ordering {
    left.estimated_bytes.cmp(&right.estimated_bytes)
        .then_with(|| left.sampled_bytes.cmp(&right.sampled_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};

    #[test]
    fn aggregation_keeps_fractional_residual_and_unknown_stack() {
        let input = "v2|ALLOC|1|1|1|0x10|5|2|3|-\nv2|ALLOC|1|1|2|0x20|5|2|3|a";
        let parsed = parse_str(input).unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let replay = replay(&ordered.events, ReplayConfig::default());
        let value = aggregate_live(&replay.index, 5).unwrap();
        assert_eq!(value.summary.estimated_bytes.to_string(), "15");
        assert_eq!(value.summary.processes[&1].unknown_stack_estimated_bytes.to_string(), "15/2");
    }

    #[test]
    fn top_stack_order_is_stable() {
        let input = "v2|ALLOC|1|1|1|1|8|1|1|b\nv2|ALLOC|1|1|2|2|8|1|1|a";
        let parsed = parse_str(input).unwrap();
        let replay = replay(&order_events(parsed.events, ReorderConfig::default()).events, ReplayConfig::default());
        let value = aggregate_live(&replay.index, 5).unwrap();
        assert_eq!(value.stacks[0].stack.folded(), "a");
    }
}
