use crate::model::{EventKind, ProtocolVersion, TraceEvent};
use crate::{ErrorKind, ProfError, Result};
use std::collections::BTreeMap;

pub fn parse_address(raw: &str) -> Result<u64> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|_| ProfError::new(ErrorKind::Parse, format!("invalid hexadecimal address {raw:?}")))
    } else {
        raw.parse::<u64>()
            .map_err(|_| ProfError::new(ErrorKind::Parse, format!("invalid address {raw:?}")))
    }
}

/// Canonical output preserves each event's own dialect: events without an
/// explicit process epoch render as v2 exactly as before, while events carrying
/// an epoch render as v3 so the epoch survives a round trip. Mixed traces
/// therefore canonicalize to a mix that still replays identically.
pub fn canonical_line(event: &TraceEvent) -> String {
    let ts = event.order.timestamp;
    let epoch = event.process().epoch;
    let version = if epoch.is_specified() { "v3" } else { "v2" };
    match &event.kind {
        EventKind::Allocate(alloc) if epoch.is_specified() => format!(
            "{version}|ALLOC|{}|{}|{}|{}|0x{:x}|{}|{}|{}|{}",
            alloc.process.pid, alloc.process.epoch, alloc.tid, ts, alloc.address, alloc.size,
            alloc.probability.numerator(), alloc.probability.denominator(), alloc.stack.folded()
        ),
        EventKind::Allocate(alloc) => format!(
            "v2|ALLOC|{}|{}|{}|0x{:x}|{}|{}|{}|{}",
            alloc.process.pid, alloc.tid, ts, alloc.address, alloc.size,
            alloc.probability.numerator(), alloc.probability.denominator(), alloc.stack.folded()
        ),
        EventKind::Free(free) if epoch.is_specified() => format!(
            "{version}|FREE|{}|{}|{}|{}|0x{:x}",
            free.process.pid, free.process.epoch, free.tid, ts, free.address
        ),
        EventKind::Free(free) => format!("v2|FREE|{}|{}|{}|0x{:x}",
            free.process.pid, free.tid, ts, free.address),
        EventKind::Snapshot { process, tid, label } if epoch.is_specified() => format!(
            "{version}|SNAPSHOT|{}|{}|{}|{}|{}",
            process.pid, process.epoch, tid, ts, label
        ),
        EventKind::Snapshot { process, tid, label } => format!("v2|SNAPSHOT|{pid}|{tid}|{ts}|{label}",
            pid = process.pid),
        EventKind::Gap { process, tid, lost, reason } if epoch.is_specified() => format!(
            "{version}|GAP|{}|{}|{}|{}|{}|{}",
            process.pid, process.epoch, tid, ts, lost, reason
        ),
        EventKind::Gap { process, tid, lost, reason } => format!(
            "v2|GAP|{pid}|{tid}|{ts}|{lost}|{reason}", pid = process.pid),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidationSummary {
    pub event_count: usize,
    pub process_count: usize,
    pub process_incarnation_count: usize,
    pub allocation_count: usize,
    pub free_count: usize,
    pub snapshot_count: usize,
    pub gap_count: usize,
    pub v1_count: usize,
    pub v2_count: usize,
    pub v3_count: usize,
    pub timestamp_regressions: BTreeMap<u32, usize>,
}

pub fn validate_trace(events: &[TraceEvent]) -> ValidationSummary {
    let mut summary = ValidationSummary::default();
    let mut latest = BTreeMap::<u32, u64>::new();
    let mut processes = BTreeMap::<u32, ()>::new();
    let mut incarnations = BTreeMap::<(u32, crate::model::ProcessEpoch), ()>::new();
    summary.event_count = events.len();
    for event in events {
        let process = event.process();
        let pid = process.pid;
        processes.insert(pid, ());
        incarnations.insert((process.pid, process.epoch), ());
        if let Some(previous) = latest.insert(pid, event.timestamp()) {
            if event.timestamp() < previous {
                *summary.timestamp_regressions.entry(pid).or_default() += 1;
            }
        }
        match event.protocol {
            ProtocolVersion::V1 => summary.v1_count += 1,
            ProtocolVersion::V2 => summary.v2_count += 1,
            ProtocolVersion::V3 => summary.v3_count += 1,
        }
        match event.kind {
            EventKind::Allocate(_) => summary.allocation_count += 1,
            EventKind::Free(_) => summary.free_count += 1,
            EventKind::Snapshot { .. } => summary.snapshot_count += 1,
            EventKind::Gap { .. } => summary.gap_count += 1,
        }
    }
    summary.process_count = processes.len();
    summary.process_incarnation_count = incarnations.len();
    summary
}

