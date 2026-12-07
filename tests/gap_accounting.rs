//! End-to-end coverage for gap-aware bounds, residual attribution, and
//! interval propagation through `diff`.

use profstack::aggregate::aggregate_live;
use profstack::gap::{cutoff_bounds, interval_diff, CountRange};
use profstack::ingest::{order_events, parse_str, ReorderConfig};
use profstack::lifecycle::{replay, ReplayConfig};
use std::process::Command;

const SAMPLE: &str = include_str!("../samples/v2-interleaved.trace");

fn analyze(text: &str) -> (Vec<profstack::model::TraceEvent>, profstack::lifecycle::ReplayResult) {
    let parsed = parse_str(text).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    let state = replay(&ordered.events, ReplayConfig::default());
    (ordered.events, state)
}

fn sample_bounds(cutoff: u64) -> profstack::gap::CutoffBounds {
    let (events, state) = analyze(SAMPLE);
    cutoff_bounds(&events, &state.index, &state.anomalies, cutoff).unwrap()
}

#[test]
fn sample_gap_is_reconciled_into_tight_range_and_residual() {
    let bounds = sample_bounds(u64::MAX);

    // Known reconstruction at end: only pid 100's 0x2000 (size 24) is live;
    // the gap's 2 lost events are reconciled as one forced allocation
    // (0xdead, released by the known t=180 free) plus one residual event.
    assert_eq!(bounds.known_objects, 1);
    assert_eq!(bounds.objects, CountRange::new(0, 2).unwrap());
    assert!(!bounds.exact());
    assert_eq!(bounds.residual_events, 1);

    let process_100 = &bounds.per_process[&100];
    assert_eq!(process_100.known_objects, 1);
    assert_eq!(process_100.objects, CountRange::new(0, 2).unwrap());
    assert_eq!(process_100.residual_events, 1);

    // pid 101 has no gap and its last object was freed at 160.
    let process_101 = &bounds.per_process[&101];
    assert_eq!(process_101.known_objects, 0);
    assert_eq!(process_101.objects, CountRange::exact(0));

    assert_eq!(bounds.accounts.len(), 1);
    let account = &bounds.accounts[0];
    assert_eq!(account.marker.pid, 100);
    assert_eq!(account.marker.timestamp, 150);
    assert_eq!(account.marker.lost, 2);
    assert_eq!(account.known_live_before, 2); // 0x1000 gen2 + 0x2000
    assert_eq!(account.attributed_events, 1);
    assert_eq!(account.residual_events, 1);
    // At the gap boundary the forced 0xdead allocation is still live, so the
    // range is [2 + 1 - 1, 2 + 1 + 1] = [2, 4].
    assert_eq!(account.at_gap, CountRange::new(2, 4).unwrap());
    assert!(!account.at_gap.is_exact());
    assert!(!account.inconsistent);

    assert_eq!(account.anchors.len(), 1);
    assert_eq!(account.anchors[0].address, 0xdead);
    assert_eq!(account.anchors[0].timestamp, 180);
    assert_eq!(account.anchors[0].forced_lost_events, 1);
}

#[test]
fn sample_diff_propagates_intervals_from_both_endpoints() {
    let (events, state) = analyze(SAMPLE);
    let diff = interval_diff(&events, &state.index, &state.anomalies, 120, 220).unwrap();

    // t=120 is before the t=150 gap: three known live objects, exact.
    assert_eq!(diff.before.cutoff, 120);
    assert_eq!(diff.before.objects, CountRange::exact(3));
    assert_eq!(diff.before.residual_events, 0);

    // t=220 is after the gap: [0, 2].
    assert_eq!(diff.after.objects, CountRange::new(0, 2).unwrap());
    assert_eq!(diff.after.residual_events, 1);

    // [0-3, 2-3] = [-3, -1]: the heap provably shrank by 1..=3 objects,
    // but no single net change is provable.
    assert_eq!(diff.object_delta.lower, -3);
    assert_eq!(diff.object_delta.upper, -1);
    assert!(!diff.exact);
    assert_eq!(diff.definite_object_delta, None);

    let process_deltas = diff.process_deltas();
    let by_pid: std::collections::BTreeMap<_, _> =
        process_deltas.into_iter().map(|(pid, delta, exact)| (pid, (delta, exact))).collect();
    assert_eq!(by_pid[&100].0, profstack::gap::DeltaRange::new(-2, 0).unwrap());
    assert!(!by_pid[&100].1);
    assert_eq!(by_pid[&101].0, profstack::gap::DeltaRange::exact(-1));
    assert!(by_pid[&101].1);
}

#[test]
fn cutoff_before_gap_is_exact_and_does_not_list_account() {
    let bounds = sample_bounds(149);
    assert_eq!(bounds.objects, CountRange::exact(3));
    assert!(bounds.accounts.is_empty());
    assert_eq!(bounds.residual_events, 0);
}

#[test]
fn fully_attributed_gap_yields_definite_net_change() {
    let text = "\
v2|ALLOC|1|1|10|0x10|8|1|1|a
v2|GAP|1|1|20|2|overrun
v2|FREE|1|1|30|0x20
v2|FREE|1|1|40|0x30
";
    let (events, state) = analyze(text);
    let bounds = cutoff_bounds(&events, &state.index, &state.anomalies, u64::MAX).unwrap();
    assert_eq!(bounds.accounts[0].attributed_events, 2);
    assert_eq!(bounds.accounts[0].residual_events, 0);
    assert_eq!(bounds.objects, CountRange::exact(1));

    let diff = interval_diff(&events, &state.index, &state.anomalies, 10, 40).unwrap();
    assert!(diff.exact);
    assert_eq!(diff.definite_object_delta, Some(0));
    assert_eq!(diff.object_delta, profstack::gap::DeltaRange::exact(0));
}

#[test]
fn unattributed_gap_keeps_full_budget_as_residual() {
    let text = "\
v2|ALLOC|1|1|10|0x10|8|1|1|a
v2|GAP|1|1|20|3|overrun
";
    let (events, state) = analyze(text);
    let bounds = cutoff_bounds(&events, &state.index, &state.anomalies, u64::MAX).unwrap();
    assert_eq!(bounds.residual_events, 3);
    // K=1 known object; up to 3 lost frees can remove it and up to 3 lost
    // allocs can add survivors -> [max(0,1-3), 1+3] = [0, 4].
    assert_eq!(bounds.objects, CountRange::new(0, 4).unwrap());
    assert_eq!(bounds.accounts[0].at_gap, CountRange::new(0, 4).unwrap());
}

#[test]
fn post_gap_new_objects_still_stack_in_normal_aggregation() {
    let text = "\
v2|GAP|1|1|10|1|overrun
v2|ALLOC|1|1|20|0x10|7|1|1|after;gap
v2|ALLOC|1|1|21|0x20|5|1|1|after;other
";
    let (events, state) = analyze(text);

    // The production aggregation is untouched by gap accounting: both objects
    // allocated after the gap are live and stacked under their real frames.
    let retention = aggregate_live(&state.index, u64::MAX).unwrap();
    assert_eq!(retention.summary.live_objects, 2);
    assert_eq!(retention.summary.sampled_bytes, 12);
    assert!(retention.top_stacks(10).iter().any(|stack| stack.stack.folded() == "after;gap"));
    assert!(retention.top_stacks(10).iter().any(|stack| stack.stack.folded() == "after;other"));

    // The interval envelope still covers the single residual lost event while
    // the known baseline counts the post-gap objects exactly.
    let bounds = cutoff_bounds(&events, &state.index, &state.anomalies, u64::MAX).unwrap();
    assert_eq!(bounds.known_objects, 2);
    assert_eq!(bounds.objects, CountRange::new(1, 3).unwrap());
}

#[test]
fn contradictory_evidence_is_not_turned_into_a_fake_precision() {
    // One reported lost event but two unmatched known frees after the gap.
    let text = "\
v2|GAP|1|1|10|1|overrun
v2|FREE|1|1|20|0x20
v2|FREE|1|1|30|0x30
";
    let (events, state) = analyze(text);
    let bounds = cutoff_bounds(&events, &state.index, &state.anomalies, u64::MAX).unwrap();
    let account = &bounds.accounts[0];
    assert!(account.inconsistent);
    assert_eq!(account.attributed_events, 2);
    assert_eq!(account.residual_events, 1);
    assert!(account.notes.iter().any(|note| note.contains("inconsistent") || note.contains("attribution")));
    // Conservative full-budget range: K=0, R=1 -> [0, 1].
    assert_eq!(bounds.objects, CountRange::new(0, 1).unwrap());
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_profstack")
}

fn sample_path() -> String {
    format!("{}/samples/v2-interleaved.trace", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn gaps_cli_reports_bounds_anchors_and_residual() {
    let output = Command::new(bin_path())
        .arg("gaps")
        .arg(sample_path())
        .output()
        .expect("run profstack gaps");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GAP_REPORT cutoff=18446744073709551615 gaps=1 known_objects=1 objects=[0,2] exact=false residual_events=1"));
    assert!(stdout.contains("GAP pid=100 timestamp=150 lost=2 reason=ring-overrun "));
    assert!(stdout.contains("known_live_before=2 attributed_events=1 residual_events=1 at_gap=[2,4]"));
    assert!(stdout.contains("GAP_ANCHOR pid=100 timestamp=180 address=0xdead kind=missing_allocation forces=1"));
    assert!(stdout.contains("GAP_RESIDUAL pid=100 timestamp=150 events=1"));
}

#[test]
fn diff_cli_keeps_exact_report_and_appends_interval_propagation() {
    let output = Command::new(bin_path())
        .arg("diff")
        .arg(sample_path())
        .arg("120")
        .arg("220")
        .output()
        .expect("run profstack diff");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Original exact report is preserved.
    assert!(stdout.starts_with("DIFF from=120 to=220 retained=1 allocated=0 freed=2 reused=0 "));
    assert!(!stdout.contains("OBJECT kind=reused")); // no address-generation swap inside 120..220
    // New interval section propagates both endpoint ranges.
    assert!(stdout.contains(
        "INTERVAL_DIFF from=120 to=220 objects_before=[3,3] objects_after=[0,2] object_delta=[-3,-1] \
         net_change=indeterminate exact=false residual_events_before=0 residual_events_after=1"
    ));
    assert!(stdout.contains("INTERVAL_PROCESS pid=100 before=[2,2] after=[0,2] delta=[-2,0] net_change=indeterminate exact=false"));
    assert!(stdout.contains("INTERVAL_PROCESS pid=101 before=[1,1] after=[0,0] delta=[-1,-1] net_change=-1 exact=true"));
}
