use profstack::aggregate::aggregate_live;
use profstack::diff::{capture_snapshot, diff_snapshots};
use profstack::ingest::{canonical_line, order_events, parse_str, ReorderConfig};
use profstack::lifecycle::{replay, ReplayConfig};
use profstack::model::AnomalyKind;
use profstack::reference::reference_at;

const TRACE: &str = include_str!("../samples/v2-interleaved.trace");
const EPOCH_TRACE: &str = include_str!("../samples/v2-epochs.trace");

fn epoch_state() -> (Vec<profstack::model::TraceEvent>, profstack::lifecycle::ReplayResult) {
    let parsed = parse_str(EPOCH_TRACE).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig { window_ns: 5 });
    let replayed = replay(&ordered.events, ReplayConfig::default());
    (ordered.events, replayed)
}

fn state() -> (Vec<profstack::model::TraceEvent>, profstack::lifecycle::ReplayResult) {
    let parsed = parse_str(TRACE).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig { window_ns: 0 });
    let replayed = replay(&ordered.events, ReplayConfig::default());
    (ordered.events, replayed)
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

#[test]
fn epoch_breakdown_conserves_the_retention_total() {
    let (_, replayed) = epoch_state();
    let retention = aggregate_live(&replayed.index, 200).unwrap();
    let folded_sampled: u128 = retention.summary.epoch_contributions.iter()
        .map(|row| row.sampled_bytes).sum();
    let folded_objects: usize = retention.summary.epoch_contributions.iter()
        .map(|row| row.live_objects).sum();
    let folded_estimated = retention.summary.epoch_contributions.iter()
        .try_fold(profstack::model::Fraction::ZERO, |acc, row| {
            acc.checked_add(row.estimated_bytes)
        }).unwrap();
    assert_eq!(folded_sampled, retention.summary.sampled_bytes);
    assert_eq!(folded_objects, retention.summary.live_objects);
    assert_eq!(folded_estimated, retention.summary.estimated_bytes);
}

#[test]
fn epoch_deltas_conserved_between_cutoffs() {
    let (_, replayed) = epoch_state();
    let before = capture_snapshot(&replayed.index, 120).unwrap();
    let after = capture_snapshot(&replayed.index, 200).unwrap();
    let diff = diff_snapshots(&before, &after).unwrap();
    let folded_sampled: i128 = diff.epoch_deltas.iter().map(|row| row.sampled_delta).sum();
    assert_eq!(folded_sampled, diff.sampled_delta);
    let folded_estimated = diff.epoch_deltas.iter()
        .try_fold(profstack::model::SignedFraction::new(false, 0, 1), |acc, row| {
            acc.checked_add(row.estimated_delta)
        }).unwrap();
    assert_eq!(folded_estimated, diff.estimated_delta);
}

#[test]
fn late_epoch_is_flagged_and_never_reweights_old_objects() {
    let (_, replayed) = epoch_state();
    let registry = &replayed.epochs;
    assert_eq!(registry.declarations().len(), 4);
    assert!(registry.declarations().iter().any(|d| d.pid == 100 && d.epoch == 3));
    // The t=140 allocation joined epoch 3 by deterministic order but kept 1/2.
    let generation = replayed.index.history(100, 0x1000).unwrap();
    let reused = &generation.generations[1];
    assert_eq!(reused.epoch, 3);
    assert_eq!(reused.probability.denominator(), 2);
    assert!(replayed.anomalies.iter()
        .any(|anomaly| anomaly.kind == AnomalyKind::SamplingEpochMismatch));
}

#[test]
fn production_and_reference_agree_on_epoch_assignment() {
    let (events, replayed) = epoch_state();
    for cutoff in [115, 120, 150, 200, u64::MAX] {
        let reference = reference_at(&events, cutoff).unwrap();
        for lifetime in replayed.index.iter().filter(|value| value.is_live_at(cutoff)) {
            assert_eq!(lifetime.epoch, reference.objects[&lifetime.id].epoch, "cutoff {cutoff}");
        }
    }
}

#[test]
fn epoch_canonical_round_trip_preserves_everything() {
    let (events, _) = epoch_state();
    let canonical = events.iter().map(canonical_line).collect::<Vec<_>>().join("\n");
    let reparsed = parse_str(&canonical).unwrap();
    assert_eq!(reparsed.events.len(), events.len());
    let ordered = order_events(reparsed.events, ReorderConfig::default());
    let original = reference_at(&events, u64::MAX).unwrap();
    let round_trip = reference_at(&ordered.events, u64::MAX).unwrap();
    assert_eq!(original, round_trip);
}
