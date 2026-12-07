use super::AddressExplanation;
use crate::aggregate::AggregatedRetention;
use crate::diff::SnapshotDiff;
use crate::ingest::ValidationSummary;
use crate::model::ClosureReason;
use std::fmt::Write;

pub fn render_retention(value: &AggregatedRetention, anomaly_count: usize, top: usize) -> String {
    let mut out = String::new();
    let summary = &value.summary;
    writeln!(out, "RETENTION cutoff={} live_objects={} sampled_bytes={} estimated_bytes={} estimated_floor={} residual={} stacks={} anomalies={}",
        summary.cutoff, summary.live_objects, summary.sampled_bytes, summary.estimated_bytes,
        summary.estimated_floor(), summary.residual(), summary.stack_count, anomaly_count).unwrap();
    for process in summary.processes.values() {
        writeln!(out, "PROCESS pid={} live_objects={} sampled_bytes={} estimated_bytes={} unknown_stack_sampled={} unknown_stack_estimated={}",
            process.pid, process.live_objects, process.sampled_bytes, process.estimated_bytes,
            process.unknown_stack_sampled_bytes, process.unknown_stack_estimated_bytes).unwrap();
    }
    for (rank, stack) in value.top_stacks(top).iter().enumerate() {
        writeln!(out, "STACK rank={} live_objects={} sampled_bytes={} estimated_bytes={} processes={} frames={}",
            rank + 1, stack.live_objects, stack.sampled_bytes, stack.estimated_bytes,
            stack.processes.len(), escape(&stack.stack.folded())).unwrap();
    }
    out
}

pub fn render_diff(value: &SnapshotDiff) -> String {
    let mut out = String::new();
    writeln!(out, "DIFF from={} to={} retained={} allocated={} freed={} reused={} sampled_delta={} estimated_delta={}",
        value.from, value.to, value.retained, value.allocated, value.freed, value.reused,
        value.sampled_delta, value.estimated_delta).unwrap();
    for entry in &value.entries {
        // Only name the epoch when a trace actually carries one, so legacy
        // output stays byte-for-byte identical.
        let epoch = if entry.process.epoch.is_specified() { format!(" epoch={}", entry.process.epoch) } else { String::new() };
        writeln!(out, "OBJECT kind={} pid={}{} address=0x{:x} before={} after={} sampled_delta={} estimated_delta={} before_stack={} after_stack={}",
            entry.kind, entry.process.pid, epoch, entry.address,
            entry.before.map(|id| id.to_string()).unwrap_or_else(|| "-".to_owned()),
            entry.after.map(|id| id.to_string()).unwrap_or_else(|| "-".to_owned()),
            entry.sampled_delta, entry.estimated_delta,
            entry.before_stack.as_ref().map(|stack| escape(&stack.folded())).unwrap_or_else(|| "-".to_owned()),
            entry.after_stack.as_ref().map(|stack| escape(&stack.folded())).unwrap_or_else(|| "-".to_owned())).unwrap();
    }
    out
}

pub fn render_explanation(value: &AddressExplanation) -> String {
    let mut out = String::new();
    let incarnations = value.process_incarnations();
    let suffix = if incarnations > 1 { format!(" incarnations={incarnations}") } else { String::new() };
    writeln!(out, "ADDRESS pid={} address=0x{:x} generations={}{}",
        value.pid, value.address, value.generations.len(), suffix).unwrap();
    for generation in &value.generations {
        let closure = match generation.closure { ClosureReason::Live => "live", ClosureReason::Freed => "freed", ClosureReason::Overwritten => "overwritten", ClosureReason::Restarted => "restarted" };
        let epoch = if generation.process.epoch.is_specified() { format!(" epoch={}", generation.process.epoch) } else { String::new() };
        writeln!(out, "GENERATION id={}{} allocated_at={} allocation_tid={} released_at={} release_tid={} size={} closure={} stack={}",
            generation.generation, epoch, generation.allocated_at, generation.allocation_tid,
            generation.released_at.map(|value| value.to_string()).unwrap_or_else(|| "-".to_owned()),
            generation.release_tid.map(|value| value.to_string()).unwrap_or_else(|| "-".to_owned()),
            generation.size, closure, escape(&generation.stack.folded())).unwrap();
    }
    out
}

pub fn render_validation(value: &ValidationSummary) -> String {
    let regressions = value.timestamp_regressions.iter()
        .map(|(pid, count)| format!("{pid}:{count}"))
        .collect::<Vec<_>>().join(",");
    let incarnations = if value.process_incarnation_count > value.process_count {
        format!(" incarnations={}", value.process_incarnation_count)
    } else { String::new() };
    let v3 = if value.v3_count > 0 { format!(" v3={}", value.v3_count) } else { String::new() };
    format!("VALIDATION events={} processes={}{} allocations={} frees={} snapshots={} gaps={} v1={} v2={}{} timestamp_regressions={}\n",
        value.event_count, value.process_count, incarnations,
        value.allocation_count, value.free_count,
        value.snapshot_count, value.gap_count, value.v1_count, value.v2_count, v3,
        if regressions.is_empty() { "-" } else { &regressions })
}

fn escape(value: &str) -> String { value.replace(' ', "\\s").replace('|', "\\p") }

