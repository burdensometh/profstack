//! Gap-aware uncertainty accounting for collection gaps.
//!
//! The module turns the `lost_event_count` reported by `GAP` records into
//! provable intervals for retained object counts and propagates those intervals
//! through cutoff diffs. See [`analysis`] for the accounting model.

mod analysis;
mod interval;

pub use analysis::{
    analyze_gaps, cutoff_bounds, gap_markers, interval_diff, CutoffBounds, GapAccount, GapAnchor,
    GapAnchorKind, GapMarker, IntervalDiff, ProcessBounds,
};
pub use interval::{CountRange, DeltaRange};

/// Vocabulary aliases for the gap analysis result.
pub type GapAnalysis = CutoffBounds;
pub type GapBounds = CutoffBounds;
