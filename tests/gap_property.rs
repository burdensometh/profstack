//! Soundness properties for gap intervals, checked with a deterministic LCG
//! and Monte-Carlo realizations of the unknown lost block:
//!
//! 1. The wide envelope `[max(0, K - L), K + L]` must contain the true count
//!    for *arbitrary* lost blocks.
//! 2. The evidence-tightened interval computed by `cutoff_bounds` must contain
//!    the true count for blocks consistent with the known anchors (each
//!    missing-allocation anchor is backed by a forced lost allocation).

use profstack::gap::{cutoff_bounds, GapAnchor};
use profstack::ingest::{order_events, parse_str, ReorderConfig};
use profstack::lifecycle::{replay, ReplayConfig};
use profstack::model::{
    AllocationEvent, EventKind, EventOrder, FreeEvent, ProtocolVersion, SamplingProbability,
    StackTrace, TraceEvent,
};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1))
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

/// Build a deterministic single-gap trace whose known events exercise address
/// reuse, matched frees and unknown frees around the gap.
fn random_trace(rng: &mut Rng) -> String {
    let mut lines = Vec::new();
    let mut timestamp = 1u64;
    let event_count = 8 + rng.below(12);
    let mut gap_placed = false;
    for index in 0..event_count {
        timestamp += 1 + rng.below(4);
        let address = 0x1000 + rng.below(5) * 0x100;
        let op = rng.below(4);
        if op == 0 || op == 1 {
            lines.push(format!(
                "v2|ALLOC|1|{index}|{timestamp}|0x{address:x}|{}|1|1|stack{}",
                1 + rng.below(64),
                rng.below(3),
            ));
        } else if op == 2 {
            lines.push(format!("v2|FREE|1|{index}|{timestamp}|0x{address:x}"));
        } else if !gap_placed && index >= event_count / 2 {
            let lost = 1 + rng.below(5);
            lines.push(format!("v2|GAP|1|{index}|{timestamp}|{lost}|property"));
            gap_placed = true;
        } else {
            lines.push(format!("v2|SNAPSHOT|1|{index}|{timestamp}|s{index}"));
        }
    }
    if !gap_placed {
        timestamp += 1;
        let lost = 1 + rng.below(5);
        lines.push(format!("v2|GAP|1|99|{timestamp}|{lost}|property"));
    }
    lines.join("\n")
}

fn synthetic_event(rng: &mut Rng, gap_ts: u64, sequence: u64, forced_address: Option<u64>) -> TraceEvent {
    let address = match forced_address {
        Some(address) => address,
        None if rng.below(2) == 0 => 0x9000 + rng.below(8) * 0x10,
        None => 0x1000 + rng.below(5) * 0x100,
    };
    let order = EventOrder::new(gap_ts, sequence);
    let kind = if forced_address.is_some() || rng.below(2) == 0 {
        EventKind::Allocate(AllocationEvent {
            pid: 1,
            tid: 1,
            address,
            size: 1 + rng.below(128),
            probability: SamplingProbability::always(),
            stack: StackTrace::new(vec![format!("lost;stack{}", rng.below(3))]),
        })
    } else {
        EventKind::Free(FreeEvent { pid: 1, tid: 1, address })
    };
    TraceEvent { order, kind, source_line: 0, protocol: ProtocolVersion::V2 }
}

/// Fully arbitrary lost block of `lost` events.
fn arbitrary_block(rng: &mut Rng, gap_ts: u64, lost: u64) -> Vec<TraceEvent> {
    (0..lost)
        .map(|k| synthetic_event(rng, gap_ts, 10_000 + k, None))
        .collect()
}

/// Evidence-consistent block: one forced lost allocation per anchor, followed
/// by `residual` unconstrained events.
fn consistent_block(rng: &mut Rng, gap_ts: u64, anchors: &[GapAnchor], residual: u64) -> Vec<TraceEvent> {
    let mut block = Vec::new();
    for (k, anchor) in anchors.iter().enumerate() {
        block.push(synthetic_event(rng, gap_ts, 20_000 + k as u64, Some(anchor.address)));
    }
    for k in 0..residual {
        block.push(synthetic_event(rng, gap_ts, 30_000 + k, None));
    }
    block
}

fn splice_block(ordered: &[TraceEvent], gap_index: usize, block: Vec<TraceEvent>) -> Vec<TraceEvent> {
    let mut events = Vec::with_capacity(ordered.len() + block.len());
    for (index, event) in ordered.iter().enumerate() {
        if index == gap_index {
            events.extend(block.iter().cloned());
        }
        events.push(event.clone());
    }
    events
}

fn true_count(events: &[TraceEvent]) -> u64 {
    let state = replay(events, ReplayConfig::default());
    state.index.live_at(u64::MAX).len() as u64
}

#[test]
fn intervals_are_sound_under_random_gap_realizations() {
    let mut rng = Rng::new(20261207);
    let traces = 100;
    let realizations = 50;
    for trace_index in 0..traces {
        let text = random_trace(&mut rng);
        let parsed = parse_str(&text).unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default()).events;
        let baseline = replay(&ordered, ReplayConfig::default());
        let bounds = cutoff_bounds(&ordered, &baseline.index, &baseline.anomalies, u64::MAX).unwrap();

        let gap_index = ordered
            .iter()
            .position(|event| matches!(&event.kind, EventKind::Gap { .. }))
            .expect("trace contains a gap");
        let gap_ts = ordered[gap_index].order.timestamp;
        let lost = match &ordered[gap_index].kind {
            EventKind::Gap { lost, .. } => *lost,
            _ => unreachable!(),
        };

        // 1. Wide envelope over arbitrary blocks.
        let wide_lower = bounds.known_objects.saturating_sub(lost);
        let wide_upper = bounds.known_objects.saturating_add(lost);
        for realization_index in 0..realizations {
            let mut block_rng = Rng::new(rng.next_u64());
            let block = arbitrary_block(&mut block_rng, gap_ts, lost);
            let events = splice_block(&ordered, gap_index, block);
            let count = true_count(&events);
            assert!(
                wide_lower <= count && count <= wide_upper,
                "wide envelope violation trace={trace_index} r={realization_index} \
                 wide=[{wide_lower},{wide_upper}] true={count}\n{text}",
            );
        }

        // 2. Tightened interval over evidence-consistent blocks.
        let account = &bounds.accounts[0];
        if !account.inconsistent {
            for realization_index in 0..realizations {
                let mut block_rng = Rng::new(rng.next_u64());
                let block = consistent_block(&mut block_rng, gap_ts, &account.anchors, account.residual_events);
                let events = splice_block(&ordered, gap_index, block);
                let count = true_count(&events);
                assert!(
                    bounds.objects.lower <= count && count <= bounds.objects.upper,
                    "tight envelope violation trace={trace_index} r={realization_index} \
                     bounds={} true={count} anchors={:?} residual={} lost={lost}\n{text}",
                    bounds.objects,
                    account.anchors.iter().map(|a| a.address).collect::<Vec<_>>(),
                    account.residual_events,
                );
            }
        }
    }
}
