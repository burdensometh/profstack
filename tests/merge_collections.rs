//! Multi-collection merge guarantees:
//! * source and original event sequence stay attached to every adopted fact;
//! * the same physical event changes an object's bytes exactly once;
//! * same-identity/different-bytes records quarantine only the affected object;
//! * file iteration and in-file disorder cannot change the merged result;
//! * production replay and the independent reference oracle agree after merge;
//! * the diff points at the adopted collection fact.

use profstack::aggregate::aggregate_live;
use profstack::diff::{capture_snapshot, diff_snapshots};
use profstack::ingest::{merge_parsed, render_merged, MergeConflict};
use profstack::lifecycle::{replay, ReplayConfig};
use profstack::model::{AnomalyKind, EventIdentity, EventOrigin};
use profstack::reference::reference_at;

fn parse_named(name: &str, text: &str) -> (String, profstack::ingest::ParsedTrace) {
    let parsed = profstack::ingest::parse_reader_named(
        std::io::Cursor::new(text.as_bytes()), name).unwrap();
    (name.to_owned(), parsed)
}

fn merge(texts: Vec<(&str, &str)>) -> profstack::ingest::MergedTrace {
    let parsed = texts.into_iter().map(|(name, text)| parse_named(name, text)).collect();
    merge_parsed(parsed, 0).unwrap()
}

#[test]
fn provenance_names_source_and_original_sequence() {
    let merged = merge(vec![
        ("a.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|FREE|1|2|20|0x10\n"),
        ("b.trace", "v2|ALLOC|1|1|30|0x20|4|1|1|api\n"),
    ]);
    let origins: Vec<EventOrigin> = merged.events.iter().map(|event| event.origin.clone()).collect();
    assert!(origins.contains(&EventOrigin::new("a.trace", 0, 1)));
    assert!(origins.contains(&EventOrigin::new("a.trace", 1, 2)));
    assert!(origins.contains(&EventOrigin::new("b.trace", 0, 1)));
}

#[test]
fn duplicate_event_changes_object_bytes_once_but_keeps_every_provenance() {
    let shared = "v2|ALLOC|1|1|10|0x10|8|1|1|api\n";
    let merged = merge(vec![
        ("a.trace", shared),
        ("b.trace", shared),
        ("c.trace", shared),
    ]);
    assert_eq!(merged.report.adopted_events, 1);
    assert_eq!(merged.report.suppressed_duplicates, 2);
    let event = &merged.events[0];
    assert_eq!(event.origin.source, "a.trace");
    let duplicate_sources: Vec<_> = event.duplicate_origins.iter().map(|value| value.source.as_str()).collect();
    assert_eq!(duplicate_sources, vec!["b.trace", "c.trace"]);

    let state = replay(&merged.events, ReplayConfig::default());
    let retention = aggregate_live(&state.index, u64::MAX).unwrap();
    assert_eq!(retention.summary.live_objects, 1);
    assert_eq!(retention.summary.sampled_bytes, 8);
}

#[test]
fn byte_conflict_quarantines_affected_object_and_keeps_other_objects() {
    let merged = merge(vec![
        ("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|ALLOC|1|1|11|0x20|5|1|1|keep\n"),
        ("b.trace", "v2|ALLOC|1|1|10|0x10|99|1|1|api\n"),
    ]);
    assert_eq!(merged.report.conflict_count, 1);
    let state = replay(&merged.events, ReplayConfig::default());
    let retention = aggregate_live(&state.index, u64::MAX).unwrap();
    assert_eq!(retention.summary.live_objects, 1);
    assert_eq!(retention.summary.sampled_bytes, 5);
    let poisoned = state.index.history(1, 0x10).unwrap();
    assert!(poisoned.generations[0].quarantined);
    assert!(poisoned.generations[0].quarantine_reason.is_some());
    // The conflict evidence retains both contradictory records.
    let conflict = &merged.report.conflicts[0];
    assert_eq!(conflict.variants.len(), 2);
    assert!(conflict.variants.iter().all(|value| value.payload.contains("ALLOC")));
}

#[test]
fn free_conflict_stops_object_without_touching_unrelated_objects() {
    let merged = merge(vec![
        ("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|ALLOC|1|1|12|0x30|7|1|1|keep\nv2|FREE|1|2|20|0x10\n"),
        ("b.trace", "v2|FREE|1|9|20|0x10\n"),
    ]);
    assert_eq!(merged.report.conflicts[0].identity, EventIdentity::Free { pid: 1, timestamp: 20, address: 0x10 });
    let state = replay(&merged.events, ReplayConfig::default());
    let retention = aggregate_live(&state.index, u64::MAX).unwrap();
    assert_eq!(retention.summary.sampled_bytes, 7);
    assert!(state.index.history(1, 0x10).unwrap().generations[0].quarantined);
    assert!(state.anomalies.iter().any(|value| value.kind == AnomalyKind::MergeConflict));
}

#[test]
fn conflicting_free_without_a_live_object_is_not_an_unknown_free() {
    let merged = merge(vec![
        ("a.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|FREE|1|2|99|0x99\n"),
        ("b.trace", "v2|FREE|1|9|99|0x99\n"),
    ]);
    let state = replay(&merged.events, ReplayConfig::default());
    assert!(state.anomalies.iter().all(|value| value.kind != AnomalyKind::UnknownFree));
    assert!(state.anomalies.iter().any(|value| value.kind == AnomalyKind::MergeConflict));
    // The unrelated live object keeps replaying normally.
    assert_eq!(aggregate_live(&state.index, u64::MAX).unwrap().summary.sampled_bytes, 8);
    let reference = reference_at(&merged.events, u64::MAX).unwrap();
    assert_eq!(reference.unknown_frees, 0);
    assert_eq!(reference.sampled_bytes, 8);
}

#[test]
fn merge_is_order_independent_across_files_and_within_files() {
    let a = ("a.trace",
        "v2|FREE|1|2|20|0x10\nv2|ALLOC|1|1|10|0x10|8|1|1|api\n");
    let b = ("b.trace",
        "v2|ALLOC|1|1|30|0x20|4|1|1|cache\nv2|ALLOC|1|1|10|0x10|8|1|1|api\n");
    let one = merge(vec![a.clone(), b.clone()]);
    let two = merge(vec![b, a]);
    let facts = |trace: &profstack::ingest::MergedTrace| {
        trace.events.iter().map(profstack::ingest::canonical_line).collect::<Vec<_>>()
    };
    assert_eq!(facts(&one), facts(&two));
    assert_eq!(one.report, two.report);
    assert_eq!(render_merged(&one), render_merged(&two));
}

#[test]
fn every_shuffle_of_three_overlapping_files_converges() {
    let base = vec![
        ("a.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|FREE|1|2|20|0x10\n"),
        ("b.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|ALLOC|1|1|30|0x20|4|1|1|cache\n"),
        ("c.trace", "v2|ALLOC|1|1|10|0x10|12|1|1|api\nv2|ALLOC|1|1|40|0x30|9|1|1|other\n"),
    ];
    let orders: Vec<Vec<usize>> = vec![
        vec![0, 1, 2], vec![0, 2, 1], vec![1, 0, 2],
        vec![1, 2, 0], vec![2, 0, 1], vec![2, 1, 0],
    ];
    let reference = {
        let texts: Vec<(&str, &str)> = base.iter().map(|(name, text)| (*name, *text)).collect();
        merge(texts)
    };
    let reference_facts: Vec<String> = reference.events.iter().map(profstack::ingest::canonical_line).collect();
    for order in orders {
        let texts: Vec<(&str, &str)> = order.iter()
            .map(|index| (base[*index].0, base[*index].1)).collect();
        let candidate = merge(texts);
        let facts: Vec<String> = candidate.events.iter().map(profstack::ingest::canonical_line).collect();
        assert_eq!(facts, reference_facts, "order {order:?} changed adopted facts");
        assert_eq!(candidate.report, reference.report, "order {order:?} changed the report");
        let state = replay(&candidate.events, ReplayConfig::default());
        let retention = aggregate_live(&state.index, u64::MAX).unwrap();
        // 0x10 allocation conflicts -> quarantined; 0x20 and 0x30 stay live.
        assert_eq!(retention.summary.live_objects, 2, "order {order:?}");
        assert_eq!(retention.summary.sampled_bytes, 13, "order {order:?}");
    }
}

#[test]
fn production_and_reference_agree_after_conflict_quarantine() {
    let merged = merge(vec![
        ("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|ALLOC|1|1|11|0x20|6|1|2|keep\n"),
        ("b.trace", "v2|ALLOC|1|1|10|0x10|12|1|1|api\n"),
    ]);
    let state = replay(&merged.events, ReplayConfig::default());
    for cutoff in [9, 10, 11, 100, u64::MAX] {
        let production = aggregate_live(&state.index, cutoff).unwrap();
        let reference = reference_at(&merged.events, cutoff).unwrap();
        assert_eq!(production.summary.sampled_bytes, reference.sampled_bytes, "cutoff {cutoff}");
        assert_eq!(production.summary.estimated_bytes, reference.estimated_bytes, "cutoff {cutoff}");
        assert_eq!(production.summary.live_objects, reference.objects.len(), "cutoff {cutoff}");
    }
}

#[test]
fn diff_traces_change_back_to_adopted_collection_fact() {
    let merged = merge(vec![
        ("a.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api\n"),
        ("b.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|FREE|1|2|20|0x10\n"),
    ]);
    let state = replay(&merged.events, ReplayConfig::default());
    let diff = diff_snapshots(&capture_snapshot(&state.index, 15).unwrap(),
                              &capture_snapshot(&state.index, 25).unwrap()).unwrap();
    let freed = diff.entries.iter().find(|entry| entry.address == 0x10).unwrap();
    assert_eq!(freed.before_origin.as_ref().unwrap().source, "a.trace");
    assert_eq!(freed.before_origin.as_ref().unwrap().sequence, 0);
    assert!(freed.after_origin.is_none());
}

#[test]
fn conflict_identity_distinguishes_address_process_and_timestamp() {
    let merged = merge(vec![
        ("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|ALLOC|2|1|10|0x10|8|1|1|api\n"),
        ("b.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|ALLOC|1|1|11|0x10|8|1|1|api\n"),
    ]);
    // Different pid or different timestamp means a different event identity:
    // only the exact (pid=1, ts=10, addr=0x10) allocation is a duplicate.
    assert_eq!(merged.report.suppressed_duplicates, 1);
    assert_eq!(merged.report.conflict_count, 0);
    assert_eq!(merged.report.adopted_events, 3);
}

#[test]
fn duplicate_v1_and_v2_records_merge_by_event_identity() {
    let merged = merge(vec![
        ("legacy.trace", "v1|A|1|1|10|0x10|8|4|api\n"),
        ("modern.trace", "v2|ALLOC|1|1|10|0x10|8|1|4|api\n"),
    ]);
    // Canonical payloads are byte-identical after v1 probability normalization.
    assert_eq!(merged.report.adopted_events, 1);
    assert_eq!(merged.report.suppressed_duplicates, 1);
    assert_eq!(merged.events[0].all_origins().len(), 2);
}

#[test]
fn rendered_report_is_deterministic_and_self_describing() {
    let merged = merge(vec![
        ("a.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api\n"),
        ("b.trace", "v2|ALLOC|1|1|10|0x10|9|1|1|api\n"),
    ]);
    let text = render_merged(&merged);
    assert!(text.contains("# profstack merged collection"));
    assert!(text.contains("quarantine=true"));
    assert!(text.contains("conflicts=1"));
    // Every adopted event carries an origin comment directly above it.
    assert_eq!(text.matches("# origin=").count(), 1);
}

#[test]
fn render_parse_and_remerge_is_idempotent() {
    let merged = merge(vec![
        ("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api\nv2|ALLOC|1|1|11|0x20|5|1|1|keep\n"),
        ("b.trace", "v2|ALLOC|1|1|10|0x10|16|1|1|api\n"),
    ]);
    let rendered = render_merged(&merged);
    let reparsed = profstack::ingest::parse_str(&rendered).unwrap();
    let remerged = merge_parsed(vec![("merged.trace".to_owned(), reparsed)], 0).unwrap();

    assert_eq!(remerged.report.conflict_count, 1);
    assert_eq!(remerged.report.quarantined_identities, 1);
    let first_state = replay(&merged.events, ReplayConfig::default());
    let second_state = replay(&remerged.events, ReplayConfig::default());
    for cutoff in [10, 11, 100, u64::MAX] {
        let first = aggregate_live(&first_state.index, cutoff).unwrap();
        let second = aggregate_live(&second_state.index, cutoff).unwrap();
        assert_eq!(first.summary.sampled_bytes, second.summary.sampled_bytes, "cutoff {cutoff}");
        assert_eq!(first.summary.estimated_bytes, second.summary.estimated_bytes, "cutoff {cutoff}");
        assert_eq!(first.summary.live_objects, second.summary.live_objects, "cutoff {cutoff}");
    }
    // The adopted origin survives the round trip.
    assert_eq!(remerged.events.iter().find(|event| event.is_quarantined()).unwrap().origin.source, "a.trace");
}

#[test]
fn remerge_with_a_fresh_file_keeps_conflict_ids_stable() {
    let first = merge(vec![
        ("a.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api\n"),
        ("b.trace", "v2|ALLOC|1|1|10|0x10|16|1|1|api\n"),
    ]);
    let reparsed = profstack::ingest::parse_str(&render_merged(&first)).unwrap();
    // A new, unrelated conflict appears alongside the re-parsed one.
    let fresh = parse_named("c.trace", "v2|ALLOC|1|1|20|0x40|8|1|1|new\n");
    let fresh_conflict = parse_named("d.trace", "v2|ALLOC|1|1|20|0x40|9|1|1|new\n");
    let remerged = merge_parsed(vec![
        ("merged.trace".to_owned(), reparsed), fresh, fresh_conflict,
    ], 0).unwrap();
    let ids: Vec<u64> = remerged.report.conflicts.iter().map(|value| value.conflict_id).collect();
    let mut sorted_ids = ids.clone();
    sorted_ids.sort_unstable();
    assert_eq!(ids, sorted_ids);
    assert_eq!(remerged.report.quarantined_identities, 2);
}

#[test]
fn merge_report_types_are_public_and_constructable() {
    let conflict = MergeConflict {
        conflict_id: 1,
        identity: EventIdentity::Snapshot { pid: 1, timestamp: 2 },
        reason: "test".to_owned(),
        quarantines_object: false,
        variants: Vec::new(),
        adopted_origin: EventOrigin::new("x", 0, 1),
    };
    assert!(!conflict.identity.quarantines_object());
}
