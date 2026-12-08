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
    writeln!(out, "DIFF from={} to={} retained={} allocated={} freed={} reused={} released={} handed_off={} grown_sampled={} released_sampled={} transferred_sampled={} sampled_delta={} estimated_delta={}",
        value.from, value.to, value.retained, value.allocated, value.freed, value.reused,
        value.released, value.handed_off, value.grown_sampled_bytes(), value.released_sampled_bytes(),
        value.transferred_sampled_bytes(), value.sampled_delta, value.estimated_delta).unwrap();
    for entry in &value.entries {
        writeln!(out, "OBJECT kind={} pid={} address=0x{:x} before={} after={} sampled_delta={} estimated_delta={} before_holder={} after_holder={} before_stack={} after_stack={}",
            entry.kind, entry.pid, entry.address,
            entry.before.map(|id| id.to_string()).unwrap_or_else(|| "-".to_owned()),
            entry.after.map(|id| id.to_string()).unwrap_or_else(|| "-".to_owned()),
            entry.sampled_delta, entry.estimated_delta,
            entry.before_holder.as_ref().map(|holder| escape(holder.as_str())).unwrap_or_else(|| "-".to_owned()),
            entry.after_holder.as_ref().map(|holder| escape(holder.as_str())).unwrap_or_else(|| "-".to_owned()),
            entry.before_stack.as_ref().map(|stack| escape(&stack.folded())).unwrap_or_else(|| "-".to_owned()),
            entry.after_stack.as_ref().map(|stack| escape(&stack.folded())).unwrap_or_else(|| "-".to_owned())).unwrap();
    }
    out
}

pub fn render_explanation(value: &AddressExplanation) -> String {
    let mut out = String::new();
    writeln!(out, "ADDRESS pid={} address=0x{:x} cutoff={} generations={}", value.pid, value.address,
        value.cutoff.map(|cutoff| cutoff.to_string()).unwrap_or_else(|| "now".to_owned()), value.generations.len()).unwrap();
    for generation in &value.generations {
        let closure = match generation.closure { ClosureReason::Live => "live", ClosureReason::Freed => "freed", ClosureReason::Overwritten => "overwritten" };
        writeln!(out, "GENERATION id={} allocated_at={} allocation_tid={} released_at={} release_tid={} size={} closure={} live_at_cutoff={} allocation_holder={} holder_at_cutoff={} current_holder={} stack={}",
            generation.generation, generation.allocated_at, generation.allocation_tid,
            generation.released_at.map(|value| value.to_string()).unwrap_or_else(|| "-".to_owned()),
            generation.release_tid.map(|value| value.to_string()).unwrap_or_else(|| "-".to_owned()),
            generation.size, closure, generation.live_at_cutoff, escape(generation.allocation_holder.as_str()),
            escape(generation.holder_at_cutoff.as_str()), escape(generation.current_holder.as_str()),
            escape(&generation.stack.folded())).unwrap();
        for transfer in &generation.transfers {
            writeln!(out, "TRANSFER generation={} timestamp={} from={} to={} tid={}",
                generation.generation, transfer.timestamp, escape(transfer.from.as_str()),
                escape(transfer.to.as_str()), transfer.tid).unwrap();
        }
        let chain = generation.chain.iter()
            .map(|(timestamp, holder)| format!("{timestamp}:{}", escape(holder.as_str())))
            .collect::<Vec<_>>().join(",");
        writeln!(out, "CHAIN generation={} links={}", generation.generation, chain).unwrap();
    }
    out
}

pub fn render_ownership(value: &SnapshotDiff) -> String {
    let mut out = String::new();
    writeln!(out, "OWNERSHIP from={} to={} handed_off={} transferred_sampled={} holder_delta_total={} sampled_delta={}",
        value.from, value.to, value.handed_off, value.transferred_sampled_bytes(),
        value.holder_sampled_total(), value.sampled_delta).unwrap();
    for delta in &value.holders {
        writeln!(out, "HOLDER holder={} live_before_bytes={} live_after_bytes={} sampled_delta={} estimated_delta={} gained_objects={} lost_objects={} received_objects={} transferred_out_objects={}",
            escape(delta.holder.as_str()), delta.live_before_bytes, delta.live_after_bytes,
            delta.sampled_delta, delta.estimated_delta, delta.gained_objects, delta.lost_objects,
            delta.received_objects, delta.transferred_out_objects).unwrap();
    }
    for entry in value.entries.iter().filter(|entry| entry.is_transfer()) {
        writeln!(out, "TRANSFER kind={} pid={} address=0x{:x} id={} from={} to={} sampled_bytes={}",
            entry.kind, entry.pid, entry.address,
            entry.after.map(|id| id.to_string()).unwrap_or_else(|| "-".to_owned()),
            entry.before_holder.as_ref().map(|holder| escape(holder.as_str())).unwrap_or_else(|| "-".to_owned()),
            entry.after_holder.as_ref().map(|holder| escape(holder.as_str())).unwrap_or_else(|| "-".to_owned()),
            entry.sampled_bytes).unwrap();
    }
    for process in &value.processes {
        writeln!(out, "PROCESS pid={} live_before_bytes={} live_after_bytes={} sampled_delta={} estimated_delta={}",
            process.pid, process.live_before_bytes, process.live_after_bytes,
            process.sampled_delta, process.estimated_delta).unwrap();
    }
    out
}

pub fn render_validation(value: &ValidationSummary) -> String {
    let regressions = value.timestamp_regressions.iter()
        .map(|(pid, count)| format!("{pid}:{count}"))
        .collect::<Vec<_>>().join(",");
    format!("VALIDATION events={} processes={} allocations={} frees={} handoffs={} snapshots={} gaps={} v1={} v2={} timestamp_regressions={}\n",
        value.event_count, value.process_count, value.allocation_count, value.free_count,
        value.handoff_count, value.snapshot_count, value.gap_count, value.v1_count, value.v2_count,
        if regressions.is_empty() { "-" } else { &regressions })
}

fn escape(value: &str) -> String { value.replace(' ', "\\s").replace('|', "\\p") }

