use super::LifecycleIndex;
use crate::model::{Fraction, ProcessId};
use crate::{ErrorKind, ProfError, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessPoint {
    pub pid: ProcessId,
    pub live_objects: usize,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelinePoint {
    pub timestamp: u64,
    pub live_objects: usize,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
    pub processes: BTreeMap<ProcessId, ProcessPoint>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timeline {
    pub points: Vec<TimelinePoint>,
    pub peak_sampled_bytes: u128,
    pub peak_estimated_bytes: Fraction,
    pub peak_sampled_at: Option<u64>,
    pub peak_estimated_at: Option<u64>,
}

impl Timeline {
    pub fn at_or_before(&self, timestamp: u64) -> Option<&TimelinePoint> {
        match self.points.binary_search_by_key(&timestamp, |point| point.timestamp) {
            Ok(index) => self.points.get(index),
            Err(0) => None,
            Err(index) => self.points.get(index - 1),
        }
    }

    pub fn process_peak(&self, pid: ProcessId) -> Option<ProcessPoint> {
        self.points.iter()
            .filter_map(|point| point.processes.get(&pid))
            .cloned()
            .max_by(|left, right| left.estimated_bytes.cmp(&right.estimated_bytes)
                .then_with(|| left.sampled_bytes.cmp(&right.sampled_bytes)))
    }
}

pub fn build_timeline(index: &LifecycleIndex) -> Result<Timeline> {
    let timestamps: BTreeSet<u64> = index.iter().flat_map(|lifetime| {
        std::iter::once(lifetime.allocation.timestamp)
            .chain(lifetime.release.map(|order| order.timestamp))
    }).collect();
    let mut points = Vec::with_capacity(timestamps.len());
    let mut peak_sampled_bytes = 0u128;
    let mut peak_estimated_bytes = Fraction::ZERO;
    let mut peak_sampled_at = None;
    let mut peak_estimated_at = None;

    for timestamp in timestamps {
        let mut live_objects = 0usize;
        let mut sampled_bytes = 0u128;
        let mut estimated_bytes = Fraction::ZERO;
        let mut processes = BTreeMap::<ProcessId, ProcessPoint>::new();
        for lifetime in index.iter().filter(|value| value.is_live_at(timestamp)) {
            live_objects = live_objects.checked_add(1)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "timeline live count overflow"))?;
            let remaining = lifetime.remaining_size_at(timestamp) as u128;
            sampled_bytes = sampled_bytes.checked_add(remaining)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "timeline sampled bytes overflow"))?;
            let estimated = lifetime.weighted_bytes_at(timestamp)?;
            estimated_bytes = estimated_bytes.checked_add(estimated)?;
            let process = processes.entry(lifetime.id.pid).or_insert(ProcessPoint {
                pid: lifetime.id.pid,
                live_objects: 0,
                sampled_bytes: 0,
                estimated_bytes: Fraction::ZERO,
            });
            process.live_objects += 1;
            process.sampled_bytes = process.sampled_bytes.checked_add(remaining)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "timeline process bytes overflow"))?;
            process.estimated_bytes = process.estimated_bytes.checked_add(estimated)?;
        }
        if sampled_bytes > peak_sampled_bytes {
            peak_sampled_bytes = sampled_bytes;
            peak_sampled_at = Some(timestamp);
        }
        if estimated_bytes > peak_estimated_bytes {
            peak_estimated_bytes = estimated_bytes;
            peak_estimated_at = Some(timestamp);
        }
        points.push(TimelinePoint { timestamp, live_objects, sampled_bytes, estimated_bytes, processes });
    }
    Ok(Timeline { points, peak_sampled_bytes, peak_estimated_bytes, peak_sampled_at, peak_estimated_at })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};

    #[test]
    fn timeline_uses_release_exclusive_boundary() {
        let parsed = parse_str("v2|ALLOC|1|1|10|1|5|1|2|a\nv2|ALLOC|1|1|15|2|3|1|1|b\nv2|FREE|1|2|20|1").unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let replayed = replay(&ordered.events, ReplayConfig::default());
        let timeline = build_timeline(&replayed.index).unwrap();
        assert_eq!(timeline.at_or_before(15).unwrap().sampled_bytes, 8);
        assert_eq!(timeline.at_or_before(20).unwrap().sampled_bytes, 3);
        assert_eq!(timeline.peak_sampled_at, Some(15));
    }
}
