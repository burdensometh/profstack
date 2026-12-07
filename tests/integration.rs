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
    let process_100 = replayed.index.history(profstack::model::ProcessIdentity::legacy(100), 0x1000).unwrap();
    let process_101 = replayed.index.history(profstack::model::ProcessIdentity::legacy(101), 0x1000).unwrap();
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

const RESTART_TRACE: &str = include_str!("../samples/v3-restart.trace");

fn replay_text(text: &str) -> profstack::lifecycle::ReplayResult {
    let parsed = parse_str(text).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    replay(&ordered.events, ReplayConfig::default())
}

#[test]
fn restart_production_and_reference_match_at_multiple_cutoffs() {
    let parsed = parse_str(RESTART_TRACE).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    let replayed = replay(&ordered.events, ReplayConfig::default());
    for cutoff in [100, 130, 200, 210, 211, 220, 230, 240, u64::MAX] {
        let production = aggregate_live(&replayed.index, cutoff).unwrap();
        let reference = reference_at(&ordered.events, cutoff).unwrap();
        assert_eq!(production.summary.sampled_bytes, reference.sampled_bytes, "sampled at {cutoff}");
        assert_eq!(production.summary.estimated_bytes, reference.estimated_bytes, "estimated at {cutoff}");
        let production_ids: std::collections::BTreeSet<_> =
            replayed.index.iter().filter(|value| value.is_live_at(cutoff)).map(|value| value.id).collect();
        assert_eq!(production_ids, reference.objects.keys().copied().collect::<std::collections::BTreeSet<_>>(), "ids at {cutoff}");
    }
}

#[test]
fn restart_keeps_epochs_isolated_but_numbers_addresses_per_epoch() {
    let state = replay_text(RESTART_TRACE);
    let first = profstack::model::ProcessIdentity::new(100, profstack::model::ProcessEpoch::explicit(1));
    let second = profstack::model::ProcessIdentity::new(100, profstack::model::ProcessEpoch::explicit(2));
    let first_history = state.index.history(first, 0x1000).unwrap();
    let second_history = state.index.history(second, 0x1000).unwrap();
    // Same pid, same address, but separate histories and per-epoch numbering.
    assert_eq!(first_history.generations.len(), 2);
    assert_eq!(first_history.generations[1].id.generation, 2);
    assert_eq!(second_history.generations.len(), 2);
    assert_eq!(second_history.generations[0].id.generation, 1);
    // The restart closes the first incarnation's live object, not the second's.
    assert_eq!(first_history.generations[1].closure, profstack::model::ClosureReason::Restarted);
    assert_eq!(second_history.generations[1].closure, profstack::model::ClosureReason::Freed);
    // All first-epoch objects are gone at the second-epoch boundary.
    assert!(state.index.iter().all(|value| !(value.id.process == first && value.is_live_at(210))));
}

#[test]
fn reference_does_not_release_previous_incarnation_into_next() {
    // A free in epoch 2 must never match epoch 1's live object.
    let text = "v3|ALLOC|1|1|10|1|0x10|8|1|1|epoch1\n\
                v3|ALLOC|1|2|20|2|0x10|4|1|1|epoch2\n\
                v3|FREE|1|2|30|2|0x10";
    let parsed = parse_str(text).unwrap();
    let ordered = order_events(parsed.events, ReorderConfig::default());
    let reference = reference_at(&ordered.events, u64::MAX).unwrap();
    assert_eq!(reference.unknown_frees, 0);
    assert_eq!(reference.objects.len(), 0);
    let replayed = replay(&ordered.events, ReplayConfig::default());
    let first = profstack::model::ProcessIdentity::new(1, profstack::model::ProcessEpoch::explicit(1));
    let epoch1 = state_generation(&replayed, first, 0x10, 1);
    assert_eq!(epoch1.closure, profstack::model::ClosureReason::Restarted);
    assert_eq!(epoch1.release_tid, None);
}

#[test]
fn mixed_legacy_and_epoch_records_replay_stably() {
    // Legacy v2 records for pid 7 share one implicit address space; the v3
    // records for pid 7 carry epoch 5 and must not be merged into it.
    let text = "v2|ALLOC|7|1|10|0x10|8|1|1|legacy\n\
                v3|ALLOC|7|5|1|20|0x10|4|1|1|incarnation\n\
                v2|FREE|7|2|30|0x10\n\
                v3|FREE|7|5|2|40|0x10";
    let first = replay_text(text);
    let canonical: Vec<_> = parse_str(text).unwrap().events.iter().map(canonical_line).collect();
    assert!(canonical.iter().any(|line| line.starts_with("v2|")));
    assert!(canonical.iter().any(|line| line.starts_with("v3|")));
    let second = replay_text(&canonical.join("\n"));
    assert_eq!(first.index.len(), second.index.len());
    assert_eq!(first.anomalies.len(), second.anomalies.len());
    let legacy = profstack::model::ProcessIdentity::legacy(7);
    let epoch = profstack::model::ProcessIdentity::new(7, profstack::model::ProcessEpoch::explicit(5));
    assert!(!first.index.history(legacy, 0x10).unwrap().generations[0].is_live_at(41));
    assert!(!first.index.history(epoch, 0x10).unwrap().generations[0].is_live_at(41));
    assert_eq!(first.index.history(legacy, 0x10).unwrap().generations.len(), 1);
    assert_eq!(first.index.history(epoch, 0x10).unwrap().generations.len(), 1);
}

fn state_generation<'a>(
    replayed: &'a profstack::lifecycle::ReplayResult,
    process: profstack::model::ProcessIdentity,
    address: u64,
    generation: u64,
) -> &'a profstack::model::ObjectLifetime {
    replayed.index.history(process, address).unwrap().generations
        .iter().find(|value| value.id.generation == generation).unwrap()
}

#[test]
fn legacy_traces_have_no_incarnation_split() {
    let parsed = parse_str(include_str!("../samples/v1-legacy.trace")).unwrap();
    assert!(parsed.events.iter().all(|event| event.process().epoch == profstack::model::ProcessEpoch::Unspecified));
}
