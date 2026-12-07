//! Order adjudication under calibration uncertainty.
//!
//! For every adjacent pair of state-mutating events (`ALLOC`/`FREE`) touching
//! the same `(pid, address)` chain in the candidate calibrated order:
//!
//! * events from the same source are ordered by that source's monotonic clock
//!   (the affine map is strictly increasing), so calibration error only affects
//!   cross-source alignment;
//! * cross-source pairs whose uncertainty intervals are disjoint get a definite
//!   order from the calibration;
//! * overlapping cross-source pairs are tested with a counterfactual replay of
//!   the address chain under both orders. If the reconstructed object state
//!   differs, the pair is recorded as [`UndecidableOrder`] (never dropped);
//!   otherwise it becomes a transparency [`OrderingNote`].

use super::clock::{CalibratedEntry, EventKey, Interval, Ratio};
use crate::lifecycle::{replay, ReplayConfig};
use crate::model::{
    Anomaly, AnomalyKind, Address, ClosureReason, EventKind, ProcessId, TraceEvent,
};
use std::collections::BTreeMap;
use std::fmt;

/// Compact, coordinate-independent signature of one address history: which
/// generation each allocation opened and which event sequence closed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenState {
    pub generation: u64,
    pub alloc_sequence: u64,
    pub release_sequence: Option<u64>,
    pub closure: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyState {
    pub generations: Vec<GenState>,
}

impl KeyState {
    /// Replays only the events of one `(pid, address)` chain. Address keys are
    /// independent in the lifecycle index, so this isolates the state
    /// consequence of swapping one adjacent chain pair.
    pub fn of_chain(chain: &[TraceEvent], pid: ProcessId, address: Address) -> Self {
        let result = replay(chain, ReplayConfig::default());
        let Some(history) = result.index.history(pid, address) else {
            return Self::default();
        };
        Self {
            generations: history
                .generations
                .iter()
                .map(|generation| GenState {
                    generation: generation.id.generation,
                    alloc_sequence: generation.allocation.sequence,
                    release_sequence: generation.release.map(|order| order.sequence),
                    closure: match generation.closure {
                        ClosureReason::Live => "live",
                        ClosureReason::Freed => "freed",
                        ClosureReason::Overwritten => "overwritten",
                    },
                })
                .collect(),
        }
    }
}

impl fmt::Display for KeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.generations.is_empty() {
            return f.write_str("empty");
        }
        let parts = self
            .generations
            .iter()
            .map(|gen| {
                format!(
                    "g{}:alloc#{}->release#{}:{}",
                    gen.generation,
                    gen.alloc_sequence,
                    gen.release_sequence.map(|seq| seq.to_string()).unwrap_or_else(|| "-".to_owned()),
                    gen.closure
                )
            })
            .collect::<Vec<_>>()
            .join(";");
        f.write_str(&parts)
    }
}

/// Which kind of state change the ambiguous pair can cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateImpact {
    /// ALLOC vs FREE at the same address: the free either closes the new
    /// generation or is an unknown free while the allocation stays live.
    AllocFreeResolution,
    /// Two allocations at the same address: generation/overwrite attribution
    /// and the surviving stack swap.
    ReuseGenerationOrder,
    /// Two frees at the same address: which free releases the live generation
    /// and which is recorded as unknown.
    ReleaseAttribution,
}

impl StateImpact {
    pub fn from_kinds(first: &EventKind, second: &EventKind) -> Self {
        match (first, second) {
            (EventKind::Allocate(_), EventKind::Free(_))
            | (EventKind::Free(_), EventKind::Allocate(_)) => Self::AllocFreeResolution,
            (EventKind::Allocate(_), EventKind::Allocate(_)) => Self::ReuseGenerationOrder,
            (EventKind::Free(_), EventKind::Free(_)) => Self::ReleaseAttribution,
            // The adjudicator only visits ALLOC/FREE chain members.
            _ => Self::AllocFreeResolution,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllocFreeResolution => "alloc_free_resolution",
            Self::ReuseGenerationOrder => "reuse_generation_order",
            Self::ReleaseAttribution => "release_attribution",
        }
    }
}

impl fmt::Display for StateImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
}

/// A pair of state-mutating events whose calibrated uncertainty intervals
/// overlap and whose relative order changes reconstructed object state.
/// The events themselves remain in the merged ordering; this record is the
/// explicit, non-silent verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndecidableOrder {
    pub id: u64,
    pub version: super::version::OrderingVersionId,
    pub pid: ProcessId,
    pub address: Address,
    pub impact: StateImpact,
    pub earlier: EventKey,
    pub later: EventKey,
    pub earlier_local: u64,
    pub later_local: u64,
    pub earlier_center: Ratio,
    pub later_center: Ratio,
    pub earlier_interval: Interval,
    pub later_interval: Interval,
    pub overlap: Interval,
    pub candidate_state: KeyState,
    pub swapped_state: KeyState,
    /// Canonical u64 timestamp of the candidate-later event, for anomaly order.
    pub later_canonical_timestamp: u64,
}

impl UndecidableOrder {
    /// Converts the verdict into a standard anomaly so existing anomaly
    /// summaries, reports and CLI output keep surfacing it.
    pub fn to_anomaly(&self) -> Anomaly {
        Anomaly {
            kind: AnomalyKind::UndecidableOrder,
            order: crate::model::EventOrder::new(self.later_canonical_timestamp, self.later.sequence),
            pid: self.pid,
            tid: 0,
            address: Some(self.address),
            detail: format!(
                "calibration {} cannot order {} vs {} on pid={} address=0x{:x}; overlapping error intervals change object state (candidate=[{}] swapped=[{}])",
                self.version, self.earlier, self.later, self.pid, self.address,
                self.candidate_state, self.swapped_state
            ),
        }
    }

    pub fn key(&self) -> super::version::UndecidableKey {
        super::version::UndecidableKey {
            pid: self.pid,
            address: self.address,
            earlier: self.earlier.clone(),
            later: self.later.clone(),
        }
    }
}

/// An overlapping pair that does not change object state; kept as evidence
/// rather than promoted to an undecidable verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderingNote {
    pub pid: ProcessId,
    pub address: Address,
    pub earlier: EventKey,
    pub later: EventKey,
    pub earlier_interval: Interval,
    pub later_interval: Interval,
    pub detail: String,
}

/// Calibration coverage problems that never cause events to be dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalibrationWarning {
    /// A source has events but no calibration declaration in this version.
    MissingCalibration { source: crate::model::SourceId, event_count: usize },
    /// Events fell outside every declared range for their source and were
    /// positioned by extrapolation.
    OutOfRange { source: crate::model::SourceId, count: usize, first_local: u64, last_local: u64 },
}

impl fmt::Display for CalibrationWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCalibration { source, event_count } => {
                write!(f, "missing_calibration source={source} events={event_count}")
            }
            Self::OutOfRange { source, count, first_local, last_local } => {
                write!(f, "out_of_range source={source} events={count} local_range=[{first_local},{last_local}] extrapolated=yes")
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Adjudication {
    pub adjacent_pairs: usize,
    pub resolved_same_source: usize,
    pub resolved_by_interval: usize,
    pub undecidable: Vec<UndecidableOrder>,
    pub notes: Vec<OrderingNote>,
}

/// Runs the chain adjudication over the candidate total order. `entries` is
/// indexed by original event index; `ordered_indices` is the permutation from
/// candidate order back to original indices.
pub fn adjudicate(
    events: &[TraceEvent],
    entries: &[CalibratedEntry],
    ordered_indices: &[usize],
    version: super::version::OrderingVersionId,
) -> Adjudication {
    // Stateful chains per (pid, address), built in candidate order.
    let mut chains: BTreeMap<(ProcessId, Address), Vec<usize>> = BTreeMap::new();
    for &input_index in ordered_indices {
        let event = &events[input_index];
        match &event.kind {
            EventKind::Allocate(allocation) => {
                chains.entry((allocation.pid, allocation.address)).or_default().push(input_index);
            }
            EventKind::Free(free) => {
                chains.entry((free.pid, free.address)).or_default().push(input_index);
            }
            EventKind::Snapshot { .. } | EventKind::Gap { .. } => {}
        }
    }

    let mut report = Adjudication::default();
    for ((pid, address), chain) in &chains {
        for position in 0..chain.len().saturating_sub(1) {
            let first_index = chain[position];
            let second_index = chain[position + 1];
            let first_entry = &entries[first_index];
            let second_entry = &entries[second_index];
            report.adjacent_pairs += 1;

            if first_entry.key.source == second_entry.key.source {
                // A source monotonic clock gives the intra-source order directly;
                // the affine calibration map is strictly increasing.
                report.resolved_same_source += 1;
                continue;
            }

            if !first_entry.interval.overlaps(second_entry.interval) {
                report.resolved_by_interval += 1;
                continue;
            }

            // Ambiguous cross-source pair: compare the two possible orders via
            // the production lifecycle replay on this isolated address chain.
            let chain_events: Vec<TraceEvent> =
                chain.iter().map(|&index| events[index].clone()).collect();
            let mut swapped_events = chain_events.clone();
            swapped_events.swap(position, position + 1);
            let candidate_state = KeyState::of_chain(&chain_events, *pid, *address);
            let swapped_state = KeyState::of_chain(&swapped_events, *pid, *address);

            if candidate_state == swapped_state {
                report.notes.push(OrderingNote {
                    pid: *pid,
                    address: *address,
                    earlier: first_entry.key.clone(),
                    later: second_entry.key.clone(),
                    earlier_interval: first_entry.interval,
                    later_interval: second_entry.interval,
                    detail: "overlapping intervals but swapping the pair does not change object state".to_owned(),
                });
                continue;
            }

            let overlap = first_entry
                .interval
                .intersection(second_entry.interval)
                .unwrap_or(Interval { low: Ratio::ZERO, high: Ratio::ZERO });
            let impact = StateImpact::from_kinds(&events[first_index].kind, &events[second_index].kind);
            report.undecidable.push(UndecidableOrder {
                id: report.undecidable.len() as u64 + 1,
                version,
                pid: *pid,
                address: *address,
                impact,
                earlier: first_entry.key.clone(),
                later: second_entry.key.clone(),
                earlier_local: first_entry.local_timestamp,
                later_local: second_entry.local_timestamp,
                earlier_center: first_entry.center,
                later_center: second_entry.center,
                earlier_interval: first_entry.interval,
                later_interval: second_entry.interval,
                overlap,
                candidate_state,
                swapped_state,
                later_canonical_timestamp: second_entry.canonical_timestamp,
            });
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calibration::OrderingVersionId;
    use crate::ingest::parse_str;

    #[test]
    fn key_state_signature_distinguishes_alloc_free_order() {
        let alloc_first = parse_str(
            "v2|ALLOC|1|1|10|0x10|8|1|1|a\nv2|FREE|1|2|20|0x10\n",
        ).unwrap().events;
        let free_first = parse_str(
            "v2|FREE|1|2|10|0x10\nv2|ALLOC|1|1|20|0x10|8|1|1|a\n",
        ).unwrap().events;
        let left = KeyState::of_chain(&alloc_first, 1, 0x10);
        let right = KeyState::of_chain(&free_first, 1, 0x10);
        assert_ne!(left, right);
        assert_eq!(left.generations[0].closure, "freed");
        assert_eq!(right.generations[0].closure, "live");
    }

    #[test]
    fn undecidable_verdict_converts_to_anomaly_kind() {
        // Construct a minimal verdict through the public merge pipeline is done
        // in tests/calibration.rs; here just exercise the anomaly mapping shape.
        let state = KeyState::default();
        let verdict = UndecidableOrder {
            id: 1, version: OrderingVersionId(1), pid: 7, address: 0x42,
            impact: StateImpact::AllocFreeResolution,
            earlier: EventKey { source: crate::model::SourceId::new("a"), sequence: 0, source_line: 1 },
            later: EventKey { source: crate::model::SourceId::new("b"), sequence: 1, source_line: 2 },
            earlier_local: 10, later_local: 20,
            earlier_center: Ratio::from_u64(10), later_center: Ratio::from_u64(20),
            earlier_interval: Interval::point(Ratio::from_u64(10)),
            later_interval: Interval::point(Ratio::from_u64(20)),
            overlap: Interval::point(Ratio::ZERO),
            candidate_state: state.clone(), swapped_state: state,
            later_canonical_timestamp: 20,
        };
        let anomaly = verdict.to_anomaly();
        assert_eq!(anomaly.kind, AnomalyKind::UndecidableOrder);
        assert_eq!(anomaly.pid, 7);
        assert_eq!(anomaly.address, Some(0x42));
    }
}
