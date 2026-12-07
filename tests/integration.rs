use profstack::aggregate::aggregate_live;
use profstack::diff::{capture_snapshot, diff_snapshots};
use profstack::ingest::{canonical_line, order_events, order_str_bounded, parse_str, BoundedOrderConfig, ReorderConfig};
use profstack::lifecycle::{replay, ReplayConfig};
use profstack::model::AnomalyKind;
use profstack::reference::reference_at;

const TRACE: &str = include_str!("../samples/v2-interleaved.trace");

fn state() -> (Vec<profstack::model::TraceEvent>, profstack::lifecycle::ReplayResult) {
    let parsed = parse_str(TRACE).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig { window_ns: 0 });
    let replayed = replay(&ordered.events, ReplayConfig::default());
    (ordered.events, replayed)
}

#[test]
fn bounded_sort_matches_in_memory_summary_across_budgets() {
    for budget in [64usize, 200, 4_000] {
        let sorted = order_str_bounded(TRACE, BoundedOrderConfig::new(0).with_budget(budget)).unwrap();
        let events = sorted.into_events().unwrap();
        let replayed = replay(&events, ReplayConfig::default());
        for cutoff in [99, 120, 200, 220, u64::MAX] {
            let production = aggregate_live(&replayed.index, cutoff).unwrap();
            let reference = reference_at(&events, cutoff).unwrap();
            assert_eq!(production.summary.sampled_bytes, reference.sampled_bytes, "budget {budget} cutoff {cutoff}");
            assert_eq!(production.summary.estimated_bytes, reference.estimated_bytes, "budget {budget} cutoff {cutoff}");
            assert_eq!(production.summary.live_objects, reference.objects.len(), "budget {budget} cutoff {cutoff}");
        }
    }
}

#[test]
fn production_and_reference_match_at_multiple_cutoffs() {
    let (events, replayed) = state();
    for cutoff in [99, 100, 120, 130, 140, 200, 220, u64::MAX] {
        let production = aggregate_live(&replayed.index, cutoff).unwrap();
        let reference = reference_at(&events, cutoff).unwrap();
        assert_eq!(production.summary.sampled_bytes, reference.sampled_bytes, "cutoff {cutoff}");
        assert_eq!(production.summary.estimated_bytes, reference.estimated_bytes, "cutoff {cutoff}");
    }
}

#[test]
fn address_reuse_is_visible_in_diff() {
    let (_, replayed) = state();
    let before = capture_snapshot(&replayed.index, 120).unwrap();
    let after = capture_snapshot(&replayed.index, 200).unwrap();
    let diff = diff_snapshots(&before, &after).unwrap();
    assert_eq!(diff.reused, 1);
    assert!(diff.entries.iter().any(|entry| entry.address == 0x1000 && entry.before.unwrap().generation == 1 && entry.after.unwrap().generation == 2));
}

#[test]
fn process_identity_prevents_cross_process_release() {
    let (_, replayed) = state();
    let process_100 = replayed.index.history(100, 0x1000).unwrap();
    let process_101 = replayed.index.history(101, 0x1000).unwrap();
    assert_eq!(process_100.generations.len(), 2);
    assert_eq!(process_101.generations.len(), 1);
    assert!(process_100.generations[1].is_live_at(200));
    assert!(!process_101.generations[0].is_live_at(200));
}

#[test]
fn anomaly_classes_are_distinct() {
    let (_, replayed) = state();
    assert!(replayed.anomalies.iter().any(|value| value.kind == AnomalyKind::CrossThreadFree));
    assert!(replayed.anomalies.iter().any(|value| value.kind == AnomalyKind::UnknownFree));
    assert!(replayed.anomalies.iter().any(|value| value.kind == AnomalyKind::ObservationGap));
}

#[test]
fn canonical_v2_round_trip_preserves_result() {
    let (events, _) = state();
    let canonical = events.iter().map(canonical_line).collect::<Vec<_>>().join("\n");
    let second = parse_str(&canonical).unwrap();
    let ordered = order_events(second.events, ReorderConfig::default());
    let original = reference_at(&events, u64::MAX).unwrap();
    let round_trip = reference_at(&ordered.events, u64::MAX).unwrap();
    assert_eq!(original, round_trip);
}
