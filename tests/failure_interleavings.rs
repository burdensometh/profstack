use profstack::aggregate::{age_distribution, build_call_tree};
use profstack::diff::{capture_snapshot, diff_stacks};
use profstack::ingest::{order_events, parse_str, ReorderConfig};
use profstack::lifecycle::{build_timeline, replay, ReplayConfig};
use profstack::reference::{audit_trace, generate_workload, WorkloadConfig};
use profstack::report::anomaly_summary;

fn replay_text(text: &str) -> (Vec<profstack::model::TraceEvent>, profstack::lifecycle::ReplayResult) {
    let parsed = parse_str(text).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig { window_ns: 5 });
    let state = replay(&ordered.events, ReplayConfig::default());
    (ordered.events, state)
}

#[test]
fn unknown_free_does_not_close_another_process() {
    let (_, state) = replay_text(
        "v2|ALLOC|2|21|10|0x10|8|1|1|p2\n\
         v2|FREE|1|11|11|0x10\n",
    );
    assert!(state.index.history(2, 0x10).unwrap().live().is_some());
    assert_eq!(state.index.history(1, 0x10).unwrap().generations.len(), 0);
}

#[test]
fn overwrite_and_later_free_close_only_the_new_generation() {
    let (_, state) = replay_text(
        "v2|ALLOC|1|1|10|0x10|8|1|1|old\n\
         v2|ALLOC|1|2|20|0x10|9|1|1|new\n\
         v2|FREE|1|3|30|0x10\n",
    );
    let history = state.index.history(1, 0x10).unwrap();
    assert_eq!(history.generations.len(), 2);
    assert_eq!(history.generations[0].release.unwrap().timestamp, 20);
    assert_eq!(history.generations[1].release.unwrap().timestamp, 30);
}

#[test]
fn call_tree_age_timeline_and_stack_diff_conserve_results() {
    let (_, state) = replay_text(
        "v2|ALLOC|1|1|10|0x10|5|1|2|api;decode\n\
         v2|ALLOC|1|2|12|0x20|7|1|1|api;cache\n\
         v2|FREE|1|9|20|0x10\n",
    );
    let tree = build_call_tree(&state.index, 15).unwrap();
    let ages = age_distribution(&state.index, 15, &[0, 2, 5]).unwrap();
    let timeline = build_timeline(&state.index).unwrap();
    let stack_diff = diff_stacks(&capture_snapshot(&state.index, 15).unwrap(), &capture_snapshot(&state.index, 20).unwrap()).unwrap();
    assert_eq!(tree.root.inclusive_sampled_bytes, ages.total_sampled_bytes);
    assert_eq!(timeline.at_or_before(15).unwrap().sampled_bytes, ages.total_sampled_bytes);
    assert_eq!(stack_diff.shrinking_stacks, 1);
}

#[test]
fn anomaly_summary_is_bounded_without_losing_count() {
    let (_, state) = replay_text(
        "v2|FREE|1|1|10|0x10\n\
         v2|FREE|1|1|11|0x20\n\
         v2|FREE|1|1|12|0x30\n\
         v2|GAP|1|1|13|4|overrun\n",
    );
    let summary = anomaly_summary(&state.anomalies, 1);
    assert_eq!(summary.total, 4);
    assert!(summary.truncated_addresses >= 2);
}

#[test]
fn deterministic_workload_audits_at_every_timestamp() {
    let text = generate_workload(WorkloadConfig {
        processes: 2,
        objects_per_process: 30,
        reuse_every: 5,
        handoff_every: 0,
        sampling_denominator: 8,
        seed: 99,
    });
    let (events, _) = replay_text(&text);
    let report = audit_trace(&events, true).unwrap();
    assert!(report.is_match(), "{:?}", report.mismatches);
    assert!(report.checked_cutoffs > 50);
}

#[test]
fn workload_with_handoffs_audits_ownership_and_conserves() {
    let text = generate_workload(WorkloadConfig {
        processes: 3,
        objects_per_process: 40,
        reuse_every: 6,
        handoff_every: 2,
        sampling_denominator: 8,
        seed: 7,
    });
    let (events, state) = replay_text(&text);
    // Production and the independent reference must agree on holder-grouped bytes.
    let report = audit_trace(&events, true).unwrap();
    assert!(report.is_match(), "{:?}", report.mismatches);
    assert!(state.stats.applied_handoffs > 0);
    // Every window's ownership summary reconciles object detail with per-process totals.
    let cutoffs: Vec<u64> = events.iter().map(|event| event.timestamp()).collect();
    for window in cutoffs.windows(2).step_by(7) {
        let before = profstack::diff::capture_snapshot(&state.index, window[0]).unwrap();
        let after = profstack::diff::capture_snapshot(&state.index, window[1]).unwrap();
        let diff = profstack::diff::diff_snapshots(&before, &after).unwrap();
        assert_eq!(diff.process_sampled_sum(), diff.sampled_delta);
        assert_eq!(diff.holder_sampled_total(), diff.sampled_delta);
    }
}
