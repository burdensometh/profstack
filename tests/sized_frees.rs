use profstack::aggregate::aggregate_live;
use profstack::diff::{capture_snapshot, diff_snapshots};
use profstack::ingest::{canonical_line, order_events, parse_str, ReorderConfig};
use profstack::lifecycle::{replay, ReplayConfig};
use profstack::model::AnomalyKind;
use profstack::reference::{audit_trace, reference_at};

fn replay_text(text: &str) -> (Vec<profstack::model::TraceEvent>, profstack::lifecycle::ReplayResult) {
    let parsed = parse_str(text).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    let state = replay(&ordered.events, ReplayConfig::default());
    (ordered.events, state)
}

const TRACE: &str = "\
v2|ALLOC|1|1|10|0x10|100|1|1|a;b\n\
v2|ALLOC|1|1|11|0x20|50|1|1|c\n\
v2|FREE|1|2|20|0x10|30\n\
v2|FREE|1|2|21|0x10|30\n\
v2|FREE|1|2|22|0x20|80\n";

#[test]
fn partial_releases_charge_only_verified_bytes_at_each_cutoff() {
    let (events, state) = replay_text(TRACE);
    // Before any release the full allocation is live.
    assert_eq!(aggregate_live(&state.index, 15).unwrap().summary.sampled_bytes, 150);
    // After one 30-byte partial release: 70 + 50.
    assert_eq!(aggregate_live(&state.index, 20).unwrap().summary.sampled_bytes, 120);
    // After two partial releases: 40 + 50.
    assert_eq!(aggregate_live(&state.index, 21).unwrap().summary.sampled_bytes, 90);
    // Conflict closes 0x20 charging its real 50 bytes, not the claimed 80: 40 + 0.
    assert_eq!(aggregate_live(&state.index, 22).unwrap().summary.sampled_bytes, 40);

    // The independent oracle must reach the same byte totals and classifications.
    let reference = reference_at(&events, 22).unwrap();
    assert_eq!(reference.sampled_bytes, 40);
    assert_eq!(reference.partial_frees, 2);
    assert_eq!(reference.size_conflicts, 1);

    let report = audit_trace(&events, true).unwrap();
    assert!(report.is_match(), "{:?}", report.mismatches);
}

#[test]
fn retained_diff_exposes_partial_release_remaining_bytes() {
    let (_, state) = replay_text(TRACE);
    let before = capture_snapshot(&state.index, 15).unwrap();
    let after = capture_snapshot(&state.index, 21).unwrap();
    let diff = diff_snapshots(&before, &after).unwrap();
    let entry = diff.entries.iter().find(|item| item.address == 0x10).unwrap();
    // Same generation retained, but its live bytes shrank by the two partial claims.
    assert_eq!(entry.before, entry.after);
    assert_eq!(entry.before_size, Some(100));
    assert_eq!(entry.after_size, Some(40));
    assert_eq!(entry.sampled_delta, -60);
    // Total delta conserves bytes: -60 partial on 0x10 and 0x20 unchanged here.
    assert_eq!(diff.sampled_delta, -60);
}

#[test]
fn conflict_is_evidence_but_not_double_deducted() {
    let (_, state) = replay_text(TRACE);
    let lifetime = state.index.history(1, 0x20).unwrap().latest().unwrap();
    assert_eq!(lifetime.size, 50);
    assert_eq!(lifetime.released_bytes, 50);
    assert_eq!(lifetime.remaining_size(), 0);
    let evidence = lifetime.release_size.unwrap();
    assert_eq!(evidence.claimed_size, 80);
    assert_eq!(evidence.remaining_before, 50);
    assert!(state.anomalies.iter().any(|item| item.kind == AnomalyKind::FreeSizeConflict));
}

#[test]
fn sized_free_round_trips_through_canonical_form() {
    let (events, _) = replay_text(TRACE);
    let canonical = events.iter().map(canonical_line).collect::<Vec<_>>().join("\n");
    assert!(canonical.contains("v2|FREE|1|2|20|0x10|30"));
    let reparsed = parse_str(&canonical).unwrap();
    let reordered = order_events(reparsed.events, ReorderConfig::default());
    assert_eq!(
        reference_at(&events, u64::MAX).unwrap(),
        reference_at(&reordered.events, u64::MAX).unwrap(),
    );
}

#[test]
fn legacy_sizeless_and_cross_thread_paths_still_close() {
    let text = "\
v2|ALLOC|1|10|1|0x10|64|1|1|a\n\
v2|FREE|1|11|2|0x10\n\
v2|ALLOC|1|10|3|0x20|16|1|1|b\n\
v2|FREE|1|11|4|0x20|16\n";
    let (events, state) = replay_text(text);
    assert_eq!(state.index.live_at(5).len(), 0);
    // Both releases crossed threads and both still closed their generations.
    assert_eq!(
        state.anomalies.iter().filter(|item| item.kind == AnomalyKind::CrossThreadFree).count(),
        2
    );
    assert!(audit_trace(&events, true).unwrap().is_match());
}
