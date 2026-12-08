use profstack::aggregate::aggregate_live;
use profstack::diff::{capture_snapshot, diff_snapshots};
use profstack::ingest::{canonical_line, order_events, parse_str, ReorderConfig};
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

const OWNERSHIP_TRACE: &str = include_str!("../samples/v3-ownership.trace");

fn ownership_state() -> profstack::lifecycle::ReplayResult {
    let parsed = parse_str(OWNERSHIP_TRACE).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    replay(&ordered.events, ReplayConfig::default())
}

#[test]
fn ownership_chain_is_reported_and_time_scoped() {
    let replayed = ownership_state();
    let at_late = profstack::report::explain_address_at(&replayed.index, 200, 0x3000, Some(130));
    let at_early = profstack::report::explain_address_at(&replayed.index, 200, 0x3000, Some(110));
    let generation_one = |explanation: &profstack::report::AddressExplanation| explanation.generations[0].clone();
    let late = generation_one(&at_late);
    let early = generation_one(&at_early);
    assert_eq!(late.allocation_holder.as_str(), "owner-a");
    assert_eq!(late.holder_at_cutoff.as_str(), "owner-b");
    assert_eq!(late.current_holder.as_str(), "owner-b");
    // A query before the handoff must still report the original holder.
    assert_eq!(early.holder_at_cutoff.as_str(), "owner-a");
    assert_eq!(
        late.chain,
        vec![(100, profstack::model::Holder::parse("owner-a")), (120, profstack::model::Holder::parse("owner-b"))],
    );
}

#[test]
fn late_handoff_of_closed_generation_is_rejected() {
    let replayed = ownership_state();
    let history = replayed.index.history(200, 0x3000).unwrap();
    let newest = history.generations.last().unwrap();
    assert_eq!(newest.id.generation, 2);
    assert_eq!(newest.current_holder().as_str(), "owner-c");
    assert!(newest.handoffs.is_empty());
    assert!(replayed.anomalies.iter().any(|a| a.kind == AnomalyKind::StaleHandoff && a.order.timestamp == 160));
}

#[test]
fn absent_owner_stays_unknown() {
    let replayed = ownership_state();
    let cache = replayed.index.history(200, 0x4000).unwrap().latest().unwrap();
    assert!(cache.current_holder().is_unknown());
}

#[test]
fn handoff_growth_and_release_are_listed_separately_and_conserve() {
    let replayed = ownership_state();
    let before = capture_snapshot(&replayed.index, 110).unwrap();
    let after = capture_snapshot(&replayed.index, 130).unwrap();
    let diff = diff_snapshots(&before, &after).unwrap();
    assert_eq!(diff.handed_off, 1);
    assert_eq!(diff.allocated, 1);
    assert_eq!(diff.freed, 0);
    assert_eq!(diff.retained, 2);
    assert_eq!(diff.grown_sampled_bytes(), 40);
    assert_eq!(diff.released_sampled_bytes(), 0);
    assert_eq!(diff.transferred_sampled_bytes(), 64);
    // Cross-process summary and holder explanation reconcile with object detail.
    assert_eq!(diff.process_sampled_sum(), diff.sampled_delta);
    assert_eq!(diff.holder_sampled_total(), diff.sampled_delta);
    assert_eq!(diff.process_sampled_total(), diff.sampled_delta);
}

#[test]
fn handoff_does_not_change_retention_or_reference_sums() {
    let replayed = ownership_state();
    // Ownership is orthogonal to sampled bytes, so production & reference agree.
    let reference = reference_at(&{
        let parsed = parse_str(OWNERSHIP_TRACE).unwrap();
        order_events(parsed.events, ReorderConfig::default()).events
    }, 180).unwrap();
    let production = aggregate_live(&replayed.index, 180).unwrap();
    assert_eq!(production.summary.sampled_bytes, reference.sampled_bytes);
    assert_eq!(production.summary.estimated_bytes, reference.estimated_bytes);
}
