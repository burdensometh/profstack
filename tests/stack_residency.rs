//! Behavioral guarantees for the stack residency table (栈驻留表):
//! deduplication identity, preserved lexicographic ordering, cross-process
//! sharing with per-process accounting, retention through snapshots/handles,
//! and item-by-item agreement with the independent reference on a deep
//! repeated workload.

use profstack::aggregate::aggregate_live;
use profstack::diff::capture_snapshot;
use profstack::ingest::{order_events, parse_reader_with_table, parse_str, ReorderConfig};
use profstack::lifecycle::{replay, ReplayConfig};
use profstack::model::{AnomalyKind, ClosureReason, StackTrace};
use profstack::reference::audit_trace;
use profstack::stack::StackTable;
use std::io::Cursor;
use std::process::Command;

fn replay_text(text: &str) -> profstack::lifecycle::ReplayResult {
    let parsed = parse_str(text).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    replay(&ordered.events, ReplayConfig::default())
}

/// Build a deterministic deep-stack trace with many objects repeating a small
/// set of very deep stacks, spread across `processes` processes.
fn deep_trace(allocations: usize, depth: usize, distinct_stacks: usize, processes: u32) -> String {
    let mut out = String::new();
    let mut ts = 1u64;
    for i in 0..allocations {
        let pid = 10_000 + (i as u32 % processes);
        let tid = pid * 10 + (i as u32 % 4);
        let slot = i % 4096;
        let address = 0x1000 + slot as u64 * 0x40;
        let shape = i % distinct_stacks;
        let frames: Vec<String> = (0..depth)
            .map(|d| format!("com.example.layer{d:02}.component{}.handle", (shape + d) % 5))
            .collect();
        let stack = frames.join(";");
        out.push_str(&format!(
            "v2|ALLOC|{pid}|{tid}|{ts}|0x{address:x}|{}|1|16|{stack}\n",
            64 + (i as u64 % 4000)
        ));
        ts += 1;
        if i % 3 != 0 {
            out.push_str(&format!(
                "v2|FREE|{pid}|{}|{ts}|0x{address:x}\n",
                pid * 10 + ((i + 1) as u32 % 4)
            ));
            ts += 1;
        }
    }
    out
}

#[test]
fn repeated_deep_stacks_collapse_to_one_resident_entry_per_distinct_stack() {
    let depth = 16;
    let stack = (0..depth)
        .map(|d| format!("frame{d:02}"))
        .collect::<Vec<_>>()
        .join(";");
    let mut text = String::new();
    for i in 0..120 {
        let pid = 1 + (i % 3);
        text.push_str(&format!(
            "v2|ALLOC|{pid}|{pid}0|{i}|0x{:x}|8|1|1|{stack}\n",
            0x1000 + (i % 64) * 0x40
        ));
    }
    let state = replay_text(&text);
    assert_eq!(state.stack_table.stack_count(), 1, "one distinct stack must reside once");
    assert_eq!(state.stack_table.frame_count(), depth);
    assert!(state.stack_table.stats().stack_hits > 0);
    // Every generation keeps the same canonical content and table identity.
    assert_eq!(state.index.len(), 120);
    let resident_id = state.stack_table.stack_id_for(&StackTrace::parse(&stack)).unwrap();
    assert_eq!(resident_id, profstack::stack::StackId(0));
    for lifetime in state.index.iter() {
        assert_eq!(lifetime.stack.folded(), stack);
        assert_eq!(&lifetime.stack, state.stack_table.trace(resident_id).unwrap());
    }
}

#[test]
fn cross_process_same_stack_is_shared_but_process_stats_stay_separate() {
    let text = "v2|ALLOC|1|10|10|0x1000|8|1|1|shared;deep;chain\n\
                v2|ALLOC|2|20|11|0x1000|9|1|1|shared;deep;chain\n\
                v2|ALLOC|1|11|12|0x2000|7|1|1|other;stack\n";
    let state = replay_text(text);
    // One replay-wide table: the identical stack in pid 1 and pid 2 shares one entry.
    assert_eq!(state.stack_table.stack_count(), 2);
    let shared_id = state.stack_table.stack_id_for(&StackTrace::parse("shared;deep;chain")).unwrap();
    assert_eq!(state.stack_table.stacks()[shared_id.0 as usize].frame_ids.len(), 3);

    let retention = aggregate_live(&state.index, u64::MAX).unwrap();
    let shared = retention
        .stacks
        .iter()
        .find(|entry| entry.stack.folded() == "shared;deep;chain")
        .expect("shared stack aggregated");
    assert_eq!(shared.live_objects, 2);
    assert_eq!(shared.processes.get(&1), Some(&1));
    assert_eq!(shared.processes.get(&2), Some(&1));
    // Per-process summaries remain independent.
    assert_eq!(retention.summary.processes[&1].live_objects, 2);
    assert_eq!(retention.summary.processes[&2].live_objects, 1);
    assert_eq!(retention.summary.live_objects, 3);
}

#[test]
fn deterministic_lexicographic_order_is_unchanged_by_intern_ids() {
    // First-seen (timestamp) order is z then a; ids therefore order z < a in
    // assignment, but aggregation tie-breaks on stack content, so "a;first"
    // must rank before "z;last" exactly as before interning.
    let text = "v2|ALLOC|1|1|1|0x10|8|1|1|z;last\n\
                v2|ALLOC|1|1|2|0x20|8|1|1|a;first\n";
    let state = replay_text(text);
    let id_z = state.stack_table.stack_id_for(&StackTrace::parse("z;last")).unwrap();
    let id_a = state.stack_table.stack_id_for(&StackTrace::parse("a;first")).unwrap();
    assert!(id_z < id_a, "ids follow first-seen order");

    let retention = aggregate_live(&state.index, u64::MAX).unwrap();
    assert_eq!(retention.stacks[0].stack.folded(), "a;first");
    assert_eq!(retention.stacks[1].stack.folded(), "z;last");

    // Stack-diff ordering is by absolute estimated delta (a appears at the
    // cutoff and grows; z is unchanged), with lexicographic stack as the
    // tie-break; the content-derived order stays deterministic.
    let before = capture_snapshot(&state.index, 1).unwrap();
    let after = capture_snapshot(&state.index, 2).unwrap();
    let diff = profstack::diff::diff_stacks(&before, &after).unwrap();
    assert_eq!(diff.entries[0].stack.folded(), "a;first");
    assert_eq!(diff.entries[1].stack.folded(), "z;last");
}

#[test]
fn snapshot_handles_keep_stacks_alive_after_replay_result_is_dropped() {
    let text = "v2|ALLOC|1|1|10|0x1000|8|1|1|retained;stack;frames\n\
                v2|FREE|1|1|20|0x1000\n";
    let parsed = parse_str(text).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    let state = replay(&ordered.events, ReplayConfig::default());
    let snapshot = capture_snapshot(&state.index, 10).unwrap();
    assert_eq!(snapshot.objects.len(), 1);
    let object_id = *snapshot.objects.keys().next().unwrap();
    assert_eq!(
        snapshot.objects[&object_id].stack,
        StackTrace::parse("retained;stack;frames")
    );

    // Release the whole replay result (table + index) and the event vector.
    drop(state);
    drop(ordered);

    // The snapshot's strong stack handles keep the canonical frame slices
    // alive and fully usable.
    let object = &snapshot.objects[&object_id];
    assert_eq!(object.stack.folded(), "retained;stack;frames");
    assert_eq!(object.stack.frames(), &["retained".to_owned(), "stack".to_owned(), "frames".to_owned()]);
    let cloned = object.stack.clone();
    assert_eq!(cloned, object.stack);
}

#[test]
fn anomaly_generations_keep_their_stacks_resident() {
    let text = "v2|ALLOC|1|1|10|0x1000|8|1|1|old;deep;chain\n\
                v2|ALLOC|1|2|20|0x1000|9|1|1|new;deep;chain\n";
    let state = replay_text(text);
    assert!(state
        .anomalies
        .iter()
        .any(|anomaly| anomaly.kind == AnomalyKind::OverwrittenAllocation));
    // Both the overwritten and the new stack are resident in the replay table.
    assert_eq!(state.stack_table.stack_count(), 2);
    let folded: Vec<String> =
        state.stack_table.stacks().iter().map(|record| record.trace.folded()).collect();
    assert!(folded.contains(&"old;deep;chain".to_owned()));
    assert!(folded.contains(&"new;deep;chain".to_owned()));

    let history = state.index.history(1, 0x1000).unwrap();
    assert_eq!(history.generations.len(), 2);
    assert_eq!(history.generations[0].stack.folded(), "old;deep;chain");
    assert_eq!(history.generations[0].closure, ClosureReason::Overwritten);
    assert_eq!(history.generations[1].stack.folded(), "new;deep;chain");
    assert_eq!(history.generations[1].closure, ClosureReason::Live);
}

#[test]
fn parse_with_caller_owned_table_interns_during_read() {
    let text = "v2|ALLOC|1|1|1|0x10|8|1|1|a;b\n\
                v2|ALLOC|1|1|2|0x20|8|1|1|a;b\n\
                v2|ALLOC|2|2|3|0x30|8|1|1|a;b\n";
    let mut table = StackTable::new();
    let parsed = parse_reader_with_table(Cursor::new(text.as_bytes()), &mut table).unwrap();
    assert_eq!(parsed.events.len(), 3);
    assert_eq!(table.stack_count(), 1);
    assert_eq!(table.frame_count(), 2);
    assert_eq!(table.stats().stack_lookups, 3);
    assert_eq!(table.stats().stack_hits, 2);
    assert_eq!(table.stats().frame_hits, 4);
    // Events share the table's canonical handle.
    for event in &parsed.events {
        if let profstack::model::EventKind::Allocate(alloc) = &event.kind {
            assert_eq!(alloc.stack.folded(), "a;b");
        }
    }
}

#[test]
fn deep_repeated_workload_agrees_with_independent_reference_at_every_cutoff() {
    let text = deep_trace(600, 12, 8, 4);
    let parsed = parse_str(&text).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    let report = audit_trace(&ordered.events, true).unwrap();
    assert!(report.is_match(), "mismatches: {:?}", report.mismatches);
    assert!(report.checked_cutoffs > 100);
}

#[test]
fn cli_benchmark_reports_reference_match_on_sample() {
    let exe = env!("CARGO_BIN_EXE_profstack");
    let output = Command::new(exe)
        .args(["benchmark", "samples/v2-interleaved.trace", "--iterations", "1"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run profstack benchmark");
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("reference=match"), "stdout: {stdout}");
}
