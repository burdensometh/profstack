//! Specification tests for multi-collector clock calibration, versioned
//! ordering and non-silent undecidable adjudication.

use profstack::calibration::{
    CalibrationBatch, CalibrationBook, MergedOrdering, OrderingVersionId,
};
use profstack::ingest::{order_events, parse_str, ReorderConfig};
use profstack::lifecycle::{replay, ReplayConfig};
use profstack::model::{AnomalyKind, ProtocolVersion, SourceId};

const V3_SAMPLE: &str = include_str!("../samples/v3-multi-collector.trace");
const SUPPLEMENT: &str = include_str!("../samples/v3-calibration-supplement.cal");

fn book_with_embedded(text: &str) -> (CalibrationBook, profstack::ingest::ParsedTrace) {
    let parsed = parse_str(text).unwrap();
    let mut book = CalibrationBook::new();
    book.push(CalibrationBatch::new(parsed.calibrations.clone()));
    (book, parsed)
}

fn merge_v1(text: &str) -> (CalibrationBook, Vec<profstack::model::TraceEvent>, MergedOrdering) {
    let (book, parsed) = book_with_embedded(text);
    let merged = book.merge(&parsed.events, OrderingVersionId(1)).unwrap();
    (book, parsed.events, merged)
}

#[test]
fn v3_protocol_parses_sources_and_independent_calibration_ranges() {
    let parsed = parse_str(V3_SAMPLE).unwrap();
    assert_eq!(parsed.calibrations.len(), 4);
    assert_eq!(parsed.metadata.calibration_records, 4);
    assert_eq!(parsed.events.len(), 10);
    assert!(parsed.events.iter().all(|event| event.protocol == ProtocolVersion::V3));
    let sources: std::collections::BTreeSet<_> =
        parsed.events.iter().map(|event| event.source.clone()).collect();
    assert_eq!(sources, [SourceId::new("collector-a"), SourceId::new("collector-b")].into_iter().collect());
    // Each source declares its own ranges and error bounds.
    let a: Vec<_> = parsed.calibrations.iter().filter(|c| c.source.as_str() == "collector-a").collect();
    let b: Vec<_> = parsed.calibrations.iter().filter(|c| c.source.as_str() == "collector-b").collect();
    assert_eq!(a.len(), 2);
    assert_eq!(b.len(), 2);
    assert!(a.iter().all(|c| c.local_hi > c.local_lo && c.canonical_hi > c.canonical_lo));
}

#[test]
fn calibration_places_determinable_alloc_free_despite_raw_clock_offset() {
    let trace = "\
v3|CAL|collector-a|tight|580|620|80|120|2
v3|CAL|collector-b|tight|90|120|90|120|2
v3|ALLOC|collector-a|200|2001|600|0x1000|64|1|1|alloc;determined
v3|FREE|collector-b|200|2002|105|0x1000
";
    let (_book, events, merged) = merge_v1(trace);

    // Calibration guarantees ALLOC canonical [98,102] before FREE [103,107].
    assert!(merged.undecidable.is_empty(), "disjoint intervals must be adjudicated");
    assert_eq!(merged.resolved_by_interval, 1);
    assert_eq!(merged.events.len(), 2);
    assert!(matches!(merged.events[0].kind, profstack::model::EventKind::Allocate(_)));
    assert!(matches!(merged.events[1].kind, profstack::model::EventKind::Free(_)));
    assert_eq!(merged.events[0].order.timestamp, 100);
    assert_eq!(merged.events[1].order.timestamp, 105);

    // The production lifecycle reconstructs the free as closing generation 1.
    let state = replay(&merged.events, ReplayConfig::default());
    let history = state.index.history(200, 0x1000).unwrap();
    assert_eq!(history.generations.len(), 1);
    assert_eq!(history.generations[0].closure, profstack::model::ClosureReason::Freed);
    assert_eq!(history.generations[0].release.unwrap().sequence, 1);
    assert!(!state.anomalies.iter().any(|a| a.kind == AnomalyKind::UnknownFree));

    // Without calibration, raw timestamp sorting is fooled by the offset clock:
    // the collector-b FREE (local 105) sorts before collector-a ALLOC (local 600).
    let raw = order_events(events, ReorderConfig::default());
    assert!(matches!(raw.events[0].kind, profstack::model::EventKind::Free(_)));
    let raw_state = replay(&raw.events, ReplayConfig::default());
    assert!(raw_state.anomalies.iter().any(|a| a.kind == AnomalyKind::UnknownFree));
    assert!(raw_state.index.history(200, 0x1000).unwrap().live().is_some());
}

#[test]
fn overlapping_state_changing_pair_is_undecidable_and_nothing_is_dropped() {
    let trace = "\
v3|CAL|collector-a|wide|680|700|180|200|12
v3|CAL|collector-b|wide|190|210|190|210|12
v3|ALLOC|collector-a|201|2011|690|0x2000|32|1|1|alloc;ambiguous
v3|FREE|collector-b|201|2012|200|0x2000
";
    let (_book, events, merged) = merge_v1(trace);

    assert_eq!(merged.undecidable.len(), 1);
    let verdict = &merged.undecidable[0];
    assert_eq!(verdict.version, OrderingVersionId(1));
    assert_eq!(verdict.pid, 201);
    assert_eq!(verdict.address, 0x2000);
    assert_eq!(
        verdict.impact,
        profstack::calibration::StateImpact::AllocFreeResolution
    );
    assert!(verdict.earlier.source.as_str() == "collector-a");
    assert!(verdict.later.source.as_str() == "collector-b");
    // Intervals really overlap and the two counterfactual states differ.
    assert!(verdict.earlier_interval.overlaps(verdict.later_interval));
    assert_ne!(verdict.candidate_state, verdict.swapped_state);
    assert!(verdict.candidate_state.to_string().contains("alloc#0->release#1:freed"));
    assert!(verdict.swapped_state.to_string().contains("alloc#0->release#-:live"));

    // Every input event survives in the merged ordering, exactly once.
    assert_eq!(merged.events.len(), events.len());
    let input_keys: std::collections::BTreeSet<_> =
        events.iter().map(profstack::calibration::EventKey::of).collect();
    let output_keys: std::collections::BTreeSet<_> =
        merged.ordered_indices.iter().map(|&i| profstack::calibration::EventKey::of(&events[i])).collect();
    assert_eq!(input_keys, output_keys);
    assert_eq!(merged.uncertain_event_count(), 2);

    // The verdict is visible through the standard anomaly channel.
    let anomaly = verdict.to_anomaly();
    assert_eq!(anomaly.kind, AnomalyKind::UndecidableOrder);
    assert_eq!(anomaly.address, Some(0x2000));

    // The deterministic candidate (center order) still replays to a concrete
    // state; uncertainty is reported rather than forcing a silent guess.
    let state = replay(&merged.events, ReplayConfig::default());
    let history = state.index.history(201, 0x2000).unwrap();
    assert_eq!(history.generations[0].closure, profstack::model::ClosureReason::Freed);
}

#[test]
fn overlap_without_state_impact_is_not_undecidable() {
    let trace = "\
v3|CAL|collector-a|wide|680|700|180|200|12
v3|CAL|collector-b|wide|190|210|190|210|12
v3|ALLOC|collector-a|203|2031|688|0x4000|8|1|1|other-a
v3|ALLOC|collector-b|203|2032|192|0x4001|8|1|1|other-b
";
    let (_book, _events, merged) = merge_v1(trace);
    assert!(merged.undecidable.is_empty());
    assert!(merged.notes.is_empty());
    let state = replay(&merged.events, ReplayConfig::default());
    assert_eq!(state.index.live_at(220).len(), 2);
}

#[test]
fn same_source_order_is_fixed_by_monotonic_clock_despite_overlapping_error() {
    let trace = "\
v3|CAL|collector-a|wide|680|700|180|200|12
v3|ALLOC|collector-a|202|2021|685|0x3000|16|1|1|same-source
v3|FREE|collector-a|202|2022|695|0x3000
";
    let (_book, _events, merged) = merge_v1(trace);
    assert!(merged.undecidable.is_empty());
    assert_eq!(merged.resolved_same_source, 1);
    assert!(merged.entries[0].interval.overlaps(merged.entries[1].interval));
    let state = replay(&merged.events, ReplayConfig::default());
    let history = state.index.history(202, 0x3000).unwrap();
    assert_eq!(history.generations[0].closure, profstack::model::ClosureReason::Freed);
    assert_eq!(history.generations[0].release_tid, Some(2022));
}

#[test]
fn supplementary_calibration_only_adds_version_and_old_snapshot_recomputes() {
    let trace = "\
v3|CAL|collector-a|wide|680|700|180|200|12
v3|CAL|collector-b|wide|190|210|190|210|12
v3|ALLOC|collector-a|201|2011|690|0x2000|32|1|1|amb
v3|FREE|collector-b|201|2012|200|0x2000
";
    let parsed = parse_str(trace).unwrap();
    let mut book = CalibrationBook::new();
    book.push(CalibrationBatch::new(parsed.calibrations.clone()));

    let merged_v1 = book.merge(&parsed.events, OrderingVersionId(1)).unwrap();
    assert_eq!(merged_v1.undecidable.len(), 1);
    let snapshot_v1 = merged_v1.snapshot();
    assert_eq!(snapshot_v1.version, OrderingVersionId(1));
    assert_eq!(snapshot_v1.undecidable.len(), 1);

    // Supplementary tighter calibration creates version 2 ...
    let supplement = "\
v3|CAL|collector-a|refine|680|700|180|200|2
v3|CAL|collector-b|refine|190|210|190|210|2
";
    let supplement_parsed = parse_str(supplement).unwrap();
    let v2 = book.push(CalibrationBatch::labeled("supplement", supplement_parsed.calibrations));
    assert_eq!(v2, OrderingVersionId(2));

    let merged_v2 = book.merge(&parsed.events, OrderingVersionId(2)).unwrap();
    assert_eq!(merged_v2.undecidable.len(), 0);
    assert_eq!(merged_v2.resolved_by_interval, 1);
    // The tighter selected declaration comes from the supplement.
    assert_eq!(merged_v2.calibrations.len(), 4);
    let ambiguous_alloc = &merged_v2.entries[0];
    assert_eq!(ambiguous_alloc.calibration_position, Some(2));

    // ... while version 1 stays frozen and its snapshot recomputes identically.
    assert_eq!(book.version(OrderingVersionId(1)).unwrap().declarations[0].error_ns, 12);
    let recomputed = snapshot_v1.recompute(&book, &parsed.events).unwrap();
    assert_eq!(recomputed, merged_v1);
    assert!(snapshot_v1.matches(&recomputed));
    assert_eq!(recomputed.snapshot(), snapshot_v1);

    // Selecting the old version explicitly still yields the verdict.
    let again_v1 = book.merge(&parsed.events, OrderingVersionId(1)).unwrap();
    assert_eq!(again_v1.undecidable.len(), 1);
}

#[test]
fn shipped_sample_and_supplement_are_consistent_end_to_end() {
    let parsed = parse_str(V3_SAMPLE).unwrap();
    let mut book = CalibrationBook::new();
    book.push(CalibrationBatch::labeled("embedded", parsed.calibrations.clone()));

    let v1 = book.merge(&parsed.events, OrderingVersionId(1)).unwrap();
    assert_eq!(v1.undecidable.len(), 1);
    assert_eq!(v1.undecidable[0].pid, 201);
    assert_eq!(v1.undecidable[0].address, 0x2000);
    // The determinable scenario is ordered by calibration, not raw clocks.
    let determined = v1.ordered_indices.iter().map(|&i| &parsed.events[i]).collect::<Vec<_>>();
    let alloc_pos = determined.iter().position(|e| matches!(&e.kind, profstack::model::EventKind::Allocate(a) if a.pid == 200 && a.address == 0x1000)).unwrap();
    let free_pos = determined.iter().position(|e| matches!(&e.kind, profstack::model::EventKind::Free(f) if f.pid == 200 && f.address == 0x1000)).unwrap();
    assert!(alloc_pos < free_pos);

    let supplement_decls = profstack::calibration::parse_calibration_reader(
        std::io::Cursor::new(SUPPLEMENT.as_bytes()),
    ).unwrap();
    assert_eq!(supplement_decls.len(), 2);
    book.push(CalibrationBatch::labeled("supplement-file", supplement_decls));
    let v2 = book.merge_latest(&parsed.events).unwrap();
    assert_eq!(v2.version, OrderingVersionId(2));
    assert_eq!(v2.undecidable.len(), 0);

    // Old snapshot from the shipped v1 remains reproducible after v2 exists.
    let snapshot = v1.snapshot();
    let recomputed = snapshot.recompute(&book, &parsed.events).unwrap();
    assert_eq!(recomputed, v1);
}

#[test]
fn overlapping_alloc_alloc_reuse_swap_changes_generation_attribution() {
    let trace = "\
v3|CAL|collector-a|wide|0|100|0|100|10
v3|CAL|collector-b|wide|0|100|0|100|10
v3|ALLOC|collector-a|1|1|10|0x10|8|1|1|first
v3|ALLOC|collector-b|1|2|15|0x10|9|1|1|second
";
    let (_book, _events, merged) = merge_v1(trace);
    assert_eq!(merged.undecidable.len(), 1);
    let verdict = &merged.undecidable[0];
    assert_eq!(verdict.impact, profstack::calibration::StateImpact::ReuseGenerationOrder);
    assert_ne!(verdict.candidate_state, verdict.swapped_state);
    // Candidate order: the seq-1 allocation is generation 2 and overwrites gen 1.
    assert!(verdict.candidate_state.to_string().contains("g1:alloc#0->release#1:overwritten"));
    assert!(verdict.candidate_state.to_string().contains("g2:alloc#1->release#-:live"));
    // Swapped order assigns generation 1 to the seq-1 observation.
    assert!(verdict.swapped_state.to_string().contains("g1:alloc#1->release#0:overwritten"));
}

#[test]
fn overlapping_free_free_pair_changes_release_attribution() {
    let trace = "\
v3|CAL|collector-a|wide|0|100|0|100|10
v3|CAL|collector-b|wide|0|100|0|100|10
v3|ALLOC|collector-a|1|1|10|0x10|8|1|1|owner
v3|FREE|collector-b|1|2|15|0x10
v3|FREE|collector-a|1|3|18|0x10
";
    let (_book, _events, merged) = merge_v1(trace);
    // Adjacent chain pairs: (ALLOC, FREE-b) and (FREE-b, FREE-a) both ambiguous.
    assert_eq!(merged.undecidable.len(), 2);
    let free_free = merged
        .undecidable
        .iter()
        .find(|v| v.impact == profstack::calibration::StateImpact::ReleaseAttribution)
        .expect("free/free verdict");
    assert_ne!(free_free.candidate_state, free_free.swapped_state);
}

#[test]
fn missing_calibration_for_unknown_source_is_warned_but_events_kept() {
    let trace = "\
v3|ALLOC|mystery-collector|1|1|10|0x10|8|1|1|a
v3|FREE|mystery-collector|1|1|20|0x10
";
    let parsed = parse_str(trace).unwrap();
    let mut book = CalibrationBook::new();
    book.push(CalibrationBatch::new(Vec::new()));
    let merged = book.merge(&parsed.events, OrderingVersionId(1)).unwrap();
    assert_eq!(merged.events.len(), 2);
    assert_eq!(merged.warnings.len(), 1);
    assert!(matches!(
        merged.warnings[0],
        profstack::calibration::CalibrationWarning::MissingCalibration { .. }
    ));
    // Same-source pair is still ordered by its monotonic clock.
    assert!(merged.undecidable.is_empty());
    let state = replay(&merged.events, ReplayConfig::default());
    assert_eq!(state.index.history(1, 0x10).unwrap().generations[0].closure, profstack::model::ClosureReason::Freed);
}
