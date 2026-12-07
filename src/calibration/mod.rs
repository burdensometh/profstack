//! Multi-collector clock calibration and versioned trace merging.
//!
//! The pipeline turns a heterogeneous collection of [`TraceEvent`]s (each tagged
//! with a [`SourceId`]) into one deterministic merged ordering:
//!
//! 1. Every event is mapped through its source's frozen calibration version to
//!    an exact canonical center and a symmetric uncertainty [`Interval`].
//! 2. Events are sorted by canonical center (then stable sequence/index),
//!    producing the candidate total order; calibrated copies carry u64
//!    canonical timestamps for the existing lifecycle/aggregation pipeline.
//! 3. Adjacent ALLOC/FREE pairs on the same `(pid, address)` are adjudicated:
//!    same-source order is known from the monotonic clock; disjoint intervals
//!    are ordered by calibration; overlapping intervals that change replay
//!    state become explicit [`UndecidableOrder`] records.
//!
//! Nothing is dropped: [`MergedOrdering::events`] contains every input event
//! exactly once, and every uncertainty verdict is retained in
//! [`MergedOrdering::undecidable`].
//!
//! Calibration versions are append-only and immutable (see [`CalibrationBook`]);
//! supplementary calibration creates a new version while old
//! [`OrderingSnapshot`]s remain recomputable under their original version.

mod adjudicate;
mod clock;
mod version;

pub use adjudicate::{
    adjudicate, CalibrationWarning, GenState, KeyState, OrderingNote, StateImpact,
    UndecidableOrder,
};
pub use clock::{
    parse_calibration_reader, CalibratedEntry, CalibrationDecl, Coverage, EventKey, Interval,
    Ratio,
};
pub use version::{
    CalibrationBatch, CalibrationBook, CalibrationVersion, OrderingSnapshot,
    OrderingVersionId, UndecidableKey,
};

use crate::model::{EventOrder, SourceId, TraceEvent};
use crate::Result;
use std::collections::{BTreeMap, BTreeSet};

/// The complete result of ordering one event stream under one calibration version.
#[derive(Clone, Debug, PartialEq)]
pub struct MergedOrdering {
    pub version: OrderingVersionId,
    pub version_label: Option<String>,
    /// The frozen declarations used by this version (cumulative).
    pub calibrations: Vec<CalibrationDecl>,
    /// Calibrated detail per input event, indexed by the original slice index.
    pub entries: Vec<CalibratedEntry>,
    /// Permutation: output position -> original input index.
    pub ordered_indices: Vec<usize>,
    /// Calibrated event copies in merged order; `order.timestamp` is the rounded
    /// canonical timestamp while `order.sequence` is preserved.
    pub events: Vec<TraceEvent>,
    pub undecidable: Vec<UndecidableOrder>,
    pub notes: Vec<OrderingNote>,
    pub warnings: Vec<CalibrationWarning>,
    pub adjacent_pairs: usize,
    pub resolved_same_source: usize,
    pub resolved_by_interval: usize,
}

impl MergedOrdering {
    pub fn sources(&self) -> BTreeSet<SourceId> {
        self.entries.iter().map(|entry| entry.key.source.clone()).collect()
    }

    /// Builds the reproducible versioned snapshot of this ordering.
    pub fn snapshot(&self) -> OrderingSnapshot {
        OrderingSnapshot {
            version: self.version,
            label: self.version_label.clone(),
            order: self.ordered_indices.iter().map(|&index| self.entries[index].key.clone()).collect(),
            undecidable: self.undecidable.iter().map(UndecidableOrder::key).collect(),
        }
    }

    /// Number of events that participate in at least one undecidable pair.
    pub fn uncertain_event_count(&self) -> usize {
        let mut keys = BTreeSet::new();
        for verdict in &self.undecidable {
            keys.insert(verdict.earlier.clone());
            keys.insert(verdict.later.clone());
        }
        keys.len()
    }
}

/// Calibrates and orders `events` using the given frozen calibration version.
pub fn merge_events(events: &[TraceEvent], version: &CalibrationVersion) -> Result<MergedOrdering> {
    let mut entries = Vec::with_capacity(events.len());
    let mut missing_counts = BTreeMap::<SourceId, usize>::new();
    let mut out_of_range = BTreeMap::<SourceId, (usize, u64, u64)>::new();

    for (input_index, event) in events.iter().enumerate() {
        let source = event.source.clone();
        let local_timestamp = event.timestamp();
        let key = EventKey::of(event);

        let (center, interval, canonical_timestamp, coverage, calibration_position) =
            match choose_declaration(version, &source, local_timestamp) {
                Some((position, declaration, coverage)) => {
                    let center = declaration.center(local_timestamp)?;
                    let interval = Interval::centered(center, declaration.error_ns)?;
                    let canonical_timestamp = center.round_to_u64()?;
                    if coverage != Coverage::InRange {
                        let entry = out_of_range.entry(source.clone()).or_insert((0, local_timestamp, local_timestamp));
                        entry.0 += 1;
                        entry.1 = entry.1.min(local_timestamp);
                        entry.2 = entry.2.max(local_timestamp);
                    }
                    (center, interval, canonical_timestamp, coverage, Some(position))
                }
                None => {
                    if source.as_str() != SourceId::LOCAL {
                        *missing_counts.entry(source.clone()).or_default() += 1;
                    }
                    let center = Ratio::from_u64(local_timestamp);
                    (center, Interval::point(center), local_timestamp, Coverage::InRange, None)
                }
            };

        entries.push(CalibratedEntry {
            input_index,
            key,
            local_timestamp,
            center,
            interval,
            canonical_timestamp,
            coverage,
            calibration_position,
        });
    }

    let mut ordered_indices: Vec<usize> = (0..events.len()).collect();
    ordered_indices.sort_by(|&left, &right| {
        entries[left]
            .center
            .cmp(&entries[right].center)
            .then_with(|| events[left].order.sequence.cmp(&events[right].order.sequence))
            .then_with(|| left.cmp(&right))
    });

    let mut ordered_events = Vec::with_capacity(events.len());
    for &input_index in &ordered_indices {
        let entry = &entries[input_index];
        let mut event = events[input_index].clone();
        event.order = EventOrder::new(entry.canonical_timestamp, event.order.sequence);
        ordered_events.push(event);
    }

    let adjudication = adjudicate(events, &entries, &ordered_indices, version.id);

    let mut warnings = Vec::new();
    for (source, event_count) in missing_counts {
        warnings.push(CalibrationWarning::MissingCalibration { source, event_count });
    }
    for (source, (count, first_local, last_local)) in out_of_range {
        warnings.push(CalibrationWarning::OutOfRange { source, count, first_local, last_local });
    }

    Ok(MergedOrdering {
        version: version.id,
        version_label: version.label.clone(),
        calibrations: version.declarations.clone(),
        entries,
        ordered_indices,
        events: ordered_events,
        undecidable: adjudication.undecidable,
        notes: adjudication.notes,
        warnings,
        adjacent_pairs: adjudication.adjacent_pairs,
        resolved_same_source: adjudication.resolved_same_source,
        resolved_by_interval: adjudication.resolved_by_interval,
    })
}

/// Selects the deterministic calibration declaration for a source/time:
/// covering ranges win (tightest error, then declaration order); otherwise the
/// nearest range is used for extrapolation. A source with no declarations at
/// all returns `None` (identity fallback).
fn choose_declaration<'a>(
    version: &'a CalibrationVersion,
    source: &SourceId,
    local: u64,
) -> Option<(usize, &'a CalibrationDecl, Coverage)> {
    let covering: Vec<(usize, &CalibrationDecl)> = version
        .declarations
        .iter()
        .enumerate()
        .filter(|(_, declaration)| {
            &declaration.source == source
                && declaration.local_lo <= local
                && local <= declaration.local_hi
        })
        .collect();
    if let Some((position, declaration)) = covering
        .into_iter()
        .min_by(|(left_pos, left), (right_pos, right)| {
            left.error_ns
                .cmp(&right.error_ns)
                .then_with(|| left_pos.cmp(right_pos))
        })
    {
        return Some((position, declaration, Coverage::InRange));
    }

    let same_source: Vec<(usize, &CalibrationDecl)> = version
        .declarations
        .iter()
        .enumerate()
        .filter(|(_, declaration)| &declaration.source == source)
        .collect();
    let (position, declaration) = same_source
        .into_iter()
        .min_by(|(left_pos, left), (right_pos, right)| {
            left.distance_to_range(local)
                .cmp(&right.distance_to_range(local))
                .then_with(|| left.error_ns.cmp(&right.error_ns))
                .then_with(|| left_pos.cmp(right_pos))
        })?;
    let coverage = declaration.coverage(local);
    Some((position, declaration, coverage))
}

/// Convenience helper used by tests and callers that already built a book.
pub fn merge_latest(book: &CalibrationBook, events: &[TraceEvent]) -> Result<MergedOrdering> {
    book.merge_latest(events)
}
