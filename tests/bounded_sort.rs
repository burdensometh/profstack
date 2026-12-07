use profstack::aggregate::aggregate_live;
use profstack::ingest::{
    canonical_line, order_events, order_reader_bounded, order_str_bounded, BoundedOrderConfig, SortFaults,
};
use profstack::lifecycle::{replay, ReplayConfig};
use profstack::model::{AnomalyKind, TraceEvent};
use profstack::reference::{generate_workload, reference_at, WorkloadConfig};
use std::fs;
use std::io::BufReader;

fn canonical(events: &[TraceEvent]) -> Vec<(u64, u64)> {
    events.iter().map(|event| (event.order.timestamp, event.order.sequence)).collect()
}

fn canonical_lines(events: &[TraceEvent]) -> Vec<String> {
    events.iter().map(canonical_line).collect()
}

fn sample_temp(prefix: &str) -> std::path::PathBuf {
    let base = std::env::temp_dir().join(format!("profstack-test-{prefix}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    base
}

#[test]
fn bounded_order_matches_in_memory_with_tiny_budget() {
    let text = generate_workload(WorkloadConfig {
        processes: 4,
        objects_per_process: 120,
        reuse_every: 5,
        sampling_denominator: 8,
        seed: 7,
    });
    let parsed = profstack::ingest::parse_str(&text).unwrap();
    let expected = order_events(parsed.events.clone(), profstack::ingest::ReorderConfig::default());
    let expected_times = canonical(&expected.events);
    let expected_lines = canonical_lines(&expected.events);

    for budget in [120usize, 500, 2_000] {
        let dir = sample_temp("order");
        let sorted = order_str_bounded(&text, BoundedOrderConfig::new(0).with_budget(budget).with_temp_dir(&dir)).unwrap();
        let events = sorted.into_events().unwrap();
        assert_eq!(canonical(&events), expected_times, "budget {budget}");
        assert_eq!(canonical_lines(&events), expected_lines, "full event content round-trips at budget {budget}");
        assert_eq!(events.len(), parsed.events.len(), "every event retained at budget {budget}");
        assert!(dir.read_dir().unwrap().next().is_none(), "session directory cleaned up");
    }
}

#[test]
fn many_runs_force_multi_level_merge_and_preserve_order() {
    // A one-event budget spills almost every event, guaranteeing more runs than the
    // merge fan-in and exercising the multi-pass merge.
    let mut text = String::new();
    let total = 400u64;
    for index in 0..total {
        let ts = (total - index) * 2; // strictly descending input
        text.push_str(&format!("v2|FREE|1|1|{ts}|0x{:x}\n", index + 1));
    }
    let parsed = profstack::ingest::parse_str(&text).unwrap();
    let expected = order_events(parsed.events.clone(), profstack::ingest::ReorderConfig::default());
    let dir = sample_temp("multi");
    let sorted = order_str_bounded(&text, BoundedOrderConfig::new(0).with_budget(32).with_temp_dir(&dir)).unwrap();
    assert_eq!(sorted.event_count, total as usize);
    let events = sorted.into_events().unwrap();
    assert_eq!(canonical(&events), canonical(&expected.events));
}

#[test]
fn events_beyond_window_are_kept_and_flagged_late() {
    let dir = sample_temp("late");
    let text = "v2|FREE|1|1|20|0x1\nv2|FREE|1|1|10|0x2\nv2|FREE|1|1|15|0x3\n";
    // Window 0: any event behind the running watermark is late. Events at 10 and 15
    // trail the watermark of 20.
    let sorted = order_str_bounded(text, BoundedOrderConfig::new(0).with_budget(200).with_temp_dir(&dir)).unwrap();
    assert_eq!(sorted.event_count, 3, "no event is silently dropped");
    assert_eq!(sorted.late_count, 2, "events behind the watermark are late");

    let events = sorted.into_events().unwrap();
    assert_eq!(canonical(&events), vec![(10, 1), (15, 2), (20, 0)], "final order is timestamp, then sequence");
    let _ = events;

    let anomalies = sorted_anomalies(&dir);
    assert_eq!(anomalies.len(), 2);
    assert!(anomalies.iter().all(|anomaly| anomaly.kind == AnomalyKind::LateEvent));
}

fn sorted_anomalies(dir: &std::path::Path) -> Vec<profstack::model::Anomaly> {
    let text = "v2|FREE|1|1|20|0x1\nv2|FREE|1|1|10|0x2\nv2|FREE|1|1|15|0x3\n";
    order_str_bounded(text, BoundedOrderConfig::new(0).with_budget(200).with_temp_dir(dir))
        .unwrap()
        .collect_anomalies()
        .unwrap()
}

#[test]
fn late_events_participate_in_reference_and_production_summaries() {
    let dir = sample_temp("summary");
    let text = "\
v2|ALLOC|1|1|10|0x10|8|1|2|a\n\
v2|ALLOC|1|1|30|0x10|4|1|1|b\n\
v2|FREE|1|1|20|0x10\n\
v2|ALLOC|2|2|40|0x20|6|1|1|c\n";
    let sorted = order_str_bounded(text, BoundedOrderConfig::new(5).with_budget(200).with_temp_dir(&dir)).unwrap();
    let events = sorted.into_events().unwrap();

    // The out-of-order free at 20 must still be applied in sorted position.
    let state = replay(&events, ReplayConfig::default());
    let production = aggregate_live(&state.index, u64::MAX).unwrap();
    let reference = reference_at(&events, u64::MAX).unwrap();
    assert_eq!(production.summary.sampled_bytes, reference.sampled_bytes);
    assert_eq!(production.summary.estimated_bytes, reference.estimated_bytes);
    assert_eq!(production.summary.live_objects, reference.objects.len());
}

#[test]
fn interrupted_spill_leaves_no_published_run() {
    let dir = sample_temp("fail-spill");
    let mut text = String::new();
    for index in 0..200u64 {
        text.push_str(&format!("v2|FREE|1|1|{}|0x{:x}\n", index * 2, index));
    }
    // Budget small enough to spill; injection aborts the first run after its first event.
    let config = BoundedOrderConfig::new(0)
        .with_budget(200)
        .with_temp_dir(&dir)
        .with_faults(SortFaults { fail_on_spill_events: Some(1), fail_on_merge_events: None });
    let error = order_str_bounded(&text, config).unwrap_err();
    assert!(matches!(error.kind, profstack::ErrorKind::Io));
    assert!(dir.read_dir().unwrap().next().is_none(), "failed spill must not leave a .dat or .part behind");
}

#[test]
fn interrupted_merge_leaves_no_partial_result() {
    let dir = sample_temp("fail-merge");
    let mut text = String::new();
    for index in 0..200u64 {
        text.push_str(&format!("v2|FREE|1|1|{}|0x{:x}\n", (200 - index) * 2, index));
    }
    let config = BoundedOrderConfig::new(0)
        .with_budget(64)
        .with_temp_dir(&dir)
        .with_faults(SortFaults { fail_on_spill_events: None, fail_on_merge_events: Some(10) });
    let error = order_str_bounded(&text, config).unwrap_err();
    assert!(matches!(error.kind, profstack::ErrorKind::Io));
    assert!(dir.read_dir().unwrap().next().is_none(), "failed merge must remove every segment");
}

#[test]
fn bounded_reader_streams_and_reports_metadata() {
    let text = "# comment\nv2|ALLOC|1|1|5|0x10|8|1|1|a\nv2|FREE|1|1|6|0x10\n";
    let dir = sample_temp("reader");
    let config = BoundedOrderConfig::new(0).with_budget(64).with_temp_dir(&dir);
    let sorted = order_reader_bounded(BufReader::new(text.as_bytes()), config).unwrap();
    assert_eq!(sorted.event_count, 2);
    assert_eq!(sorted.metadata.ignored_lines, 1);
    assert_eq!(sorted.metadata.protocol_counts.get("v2"), Some(&2));
    let mut stream = sorted.events().unwrap();
    let mut seen = 0;
    while stream.next_event().unwrap().is_some() {
        seen += 1;
    }
    assert_eq!(seen, 2);
}
