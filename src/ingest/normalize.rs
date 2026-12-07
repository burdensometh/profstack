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

pub fn canonical_line(event: &TraceEvent) -> String {
    let ts = event.order.timestamp;
    match &event.kind {
        EventKind::Allocate(alloc) => format!(
            "v2|ALLOC|{}|{}|{}|0x{:x}|{}|{}|{}|{}",
            alloc.pid, alloc.tid, ts, alloc.address, alloc.size,
            alloc.probability.numerator(), alloc.probability.denominator(), alloc.stack.folded()
        ),
        EventKind::Free(free) => format!("v2|FREE|{}|{}|{}|0x{:x}", free.pid, free.tid, ts, free.address),
        EventKind::Snapshot { pid, tid, label } => format!("v2|SNAPSHOT|{pid}|{tid}|{ts}|{label}"),
        EventKind::Gap { pid, tid, lost, reason } => format!("v2|GAP|{pid}|{tid}|{ts}|{lost}|{reason}"),
    }
}

/// Canonical v3 line preserving the collector source. Used when a merged trace
/// carries explicit clock domains; timestamps are the (possibly calibrated)
/// coordinates stored on the event.
pub fn canonical_line_sourced(event: &TraceEvent) -> String {
    if event.source.as_str() == crate::model::SourceId::LOCAL {
        return canonical_line(event);
    }
    let source = event.source.as_str();
    let ts = event.order.timestamp;
    match &event.kind {
        EventKind::Allocate(alloc) => format!(
            "v3|ALLOC|{source}|{}|{}|{}|0x{:x}|{}|{}|{}|{}",
            alloc.pid, alloc.tid, ts, alloc.address, alloc.size,
            alloc.probability.numerator(), alloc.probability.denominator(), alloc.stack.folded()
        ),
        EventKind::Free(free) => format!("v3|FREE|{source}|{}|{}|{}|0x{:x}", free.pid, free.tid, ts, free.address),
        EventKind::Snapshot { pid, tid, label } => {
            format!("v3|SNAPSHOT|{source}|{pid}|{tid}|{ts}|{label}")
        }
        EventKind::Gap { pid, tid, lost, reason } => {
            format!("v3|GAP|{source}|{pid}|{tid}|{ts}|{lost}|{reason}")
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidationSummary {
    pub event_count: usize,
    pub process_count: usize,
    pub allocation_count: usize,
    pub free_count: usize,
    pub snapshot_count: usize,
    pub gap_count: usize,
    pub v1_count: usize,
    pub v2_count: usize,
    pub v3_count: usize,
    pub source_count: usize,
    pub timestamp_regressions: BTreeMap<u32, usize>,
}

pub fn validate_trace(events: &[TraceEvent]) -> ValidationSummary {
    let mut summary = ValidationSummary::default();
    let mut latest = BTreeMap::<u32, u64>::new();
    let mut processes = BTreeMap::<u32, ()>::new();
    let mut sources = BTreeMap::<crate::model::SourceId, ()>::new();
    summary.event_count = events.len();
    for event in events {
        let pid = event.pid();
        processes.insert(pid, ());
        sources.insert(event.source.clone(), ());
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
    summary.source_count = sources.len();
    summary
}

