use super::AddressExplanation;
use crate::aggregate::AggregatedRetention;
use crate::calibration::MergedOrdering;
use crate::diff::SnapshotDiff;
use crate::ingest::ValidationSummary;
use crate::model::{Anomaly, ClosureReason};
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
        writeln!(out, "OBJECT kind={} pid={} address=0x{:x} before={} after={} sampled_delta={} estimated_delta={} before_stack={} after_stack={}",
            entry.kind, entry.pid, entry.address,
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
    writeln!(out, "ADDRESS pid={} address=0x{:x} generations={}", value.pid, value.address, value.generations.len()).unwrap();
    for generation in &value.generations {
        let closure = match generation.closure { ClosureReason::Live => "live", ClosureReason::Freed => "freed", ClosureReason::Overwritten => "overwritten" };
        writeln!(out, "GENERATION id={} allocated_at={} allocation_tid={} released_at={} release_tid={} size={} closure={} stack={}",
            generation.generation, generation.allocated_at, generation.allocation_tid,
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
    format!("VALIDATION events={} processes={} sources={} allocations={} frees={} snapshots={} gaps={} v1={} v2={} v3={} timestamp_regressions={}\n",
        value.event_count, value.process_count, value.source_count, value.allocation_count, value.free_count,
        value.snapshot_count, value.gap_count, value.v1_count, value.v2_count, value.v3_count,
        if regressions.is_empty() { "-" } else { &regressions })
}

fn escape(value: &str) -> String { value.replace(' ', "\\s").replace('|', "\\p") }

/// One machine-greppable ANOMALY line, with spaces in the detail escaped as
/// `\s` so the line stays single-token friendly (matching the CLI convention).
pub fn render_anomaly_line(anomaly: &Anomaly) -> String {
    format!(
        "ANOMALY kind={} pid={} tid={} timestamp={} address={} detail={}",
        anomaly.kind,
        anomaly.pid,
        anomaly.tid,
        anomaly.order.timestamp,
        anomaly.address.map(|value| format!("0x{value:x}")).unwrap_or_else(|| "-".to_owned()),
        anomaly.detail.replace(' ', "\\s")
    )
}

/// Renders the versioned calibration merge report: version header, the frozen
/// calibration table, coverage warnings, every undecidable verdict (with both
/// counterfactual states), harmless overlap notes, the optional full order and
/// the lifecycle anomalies produced while replaying the provisional order.
pub fn render_merge_report(
    merged: &MergedOrdering,
    lifecycle_anomalies: &[Anomaly],
    show_order: bool,
) -> String {
    let mut out = String::new();
    writeln!(
        out,
        "MERGE version={} label={} events={} sources={} adjacent_pairs={} resolved_same_source={} resolved_by_interval={} undecidable={} notes={} warnings={} uncertain_events={} order=candidate-center",
        merged.version.0,
        merged.version_label.as_deref().unwrap_or("-"),
        merged.events.len(),
        merged.sources().len(),
        merged.adjacent_pairs,
        merged.resolved_same_source,
        merged.resolved_by_interval,
        merged.undecidable.len(),
        merged.notes.len(),
        merged.warnings.len(),
        merged.uncertain_event_count(),
    )
    .unwrap();
    for calibration in &merged.calibrations {
        writeln!(
            out,
            "CALIBRATION version={} source={} revision={} local_range=[{},{}] canonical_range=[{},{}] error_ns={}",
            merged.version.0,
            calibration.source,
            calibration.revision.as_deref().unwrap_or("-"),
            calibration.local_lo,
            calibration.local_hi,
            calibration.canonical_lo,
            calibration.canonical_hi,
            calibration.error_ns,
        )
        .unwrap();
    }
    for warning in &merged.warnings {
        writeln!(out, "WARNING {warning}").unwrap();
    }
    for verdict in &merged.undecidable {
        writeln!(
            out,
            "UNDECIDABLE id={} version={} pid={} address=0x{:x} impact={} \
             earlier=[{} local={} center={} interval=[{},{}]] \
             later=[{} local={} center={} interval=[{},{}]] \
             overlap=[{},{}] candidate_state=[{}] swapped_state=[{}]",
            verdict.id,
            verdict.version.0,
            verdict.pid,
            verdict.address,
            verdict.impact,
            verdict.earlier,
            verdict.earlier_local,
            verdict.earlier_center,
            verdict.earlier_interval.low,
            verdict.earlier_interval.high,
            verdict.later,
            verdict.later_local,
            verdict.later_center,
            verdict.later_interval.low,
            verdict.later_interval.high,
            verdict.overlap.low,
            verdict.overlap.high,
            verdict.candidate_state,
            verdict.swapped_state,
        )
        .unwrap();
    }
    for note in &merged.notes {
        writeln!(
            out,
            "NOTE kind=overlap_state_preserving pid={} address=0x{:x} earlier={} later={} earlier_interval=[{},{}] later_interval=[{},{}] detail={}",
            note.pid,
            note.address,
            note.earlier,
            note.later,
            note.earlier_interval.low,
            note.earlier_interval.high,
            note.later_interval.low,
            note.later_interval.high,
            note.detail.replace(' ', "\\s"),
        )
        .unwrap();
    }
    if show_order {
        for (position, &input_index) in merged.ordered_indices.iter().enumerate() {
            let event = &merged.events[position];
            let entry = &merged.entries[input_index];
            let operation = match &event.kind {
                crate::model::EventKind::Allocate(_) => "ALLOC",
                crate::model::EventKind::Free(_) => "FREE",
                crate::model::EventKind::Snapshot { .. } => "SNAPSHOT",
                crate::model::EventKind::Gap { .. } => "GAP",
            };
            let address = match &event.kind {
                crate::model::EventKind::Allocate(value) => Some(value.address),
                crate::model::EventKind::Free(value) => Some(value.address),
                _ => None,
            };
            writeln!(
                out,
                "ORDER position={} source={} sequence={} line={} op={} pid={} address={} local_ts={} canonical_ts={} center={} interval=[{},{}] coverage={}",
                position,
                event.source,
                event.order.sequence,
                event.source_line,
                operation,
                event.pid(),
                address.map(|value| format!("0x{value:x}")).unwrap_or_else(|| "-".to_owned()),
                entry.local_timestamp,
                entry.canonical_timestamp,
                entry.center,
                entry.interval.low,
                entry.interval.high,
                entry.coverage,
            )
            .unwrap();
        }
    }
    for anomaly in lifecycle_anomalies {
        writeln!(out, "{}", render_anomaly_line(anomaly)).unwrap();
    }
    out
}

