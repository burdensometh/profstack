//! Gap-aware retained-inventory accounting.
//!
//! A `GAP` marker reports that `lost` lifecycle events (allocations and frees
//! in the marker's process) were not collected. The contents of those events
//! are unknown, so a point estimate would be fabricated. Instead this module
//! derives *provable* intervals for the true live object count:
//!
//! 1. The normal deterministic replay gives the exact **known** count `K`
//!    from all observed events.
//! 2. Known events straddling a gap can force part of the lost block: a known
//!    free at an address with no known allocation is a *missing-allocation
//!    anchor* — its object must have been created by a lost allocation. Such a
//!    forced allocation is created inside the gap and released by the known
//!    anchor free at or before the cutoff, so its net contribution at the
//!    cutoff is zero.
//! 3. Every remaining lost event is an unattributable **residual** event whose
//!    type (alloc/free) and address are unconstrained. Each residual event can
//!    move the endpoint count by at most one, giving the propagated range
//!    `[max(0, K - R), K + R]` per process (and the Minkowski sum across
//!    processes).
//!
//! Events after a gap are replayed exactly as usual; the gap only adds an
//! uncertainty envelope, it never removes or rewrites observed objects.

use super::interval::{CountRange, DeltaRange};
use crate::lifecycle::LifecycleIndex;
use crate::model::{
    Address, Anomaly, AnomalyKind, EventKind, EventOrder, ProcessId, ThreadId, TraceEvent,
};
use crate::{ErrorKind, ProfError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A gap marker extracted from the ordered event stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapMarker {
    pub pid: ProcessId,
    pub tid: ThreadId,
    pub timestamp: u64,
    pub order: EventOrder,
    pub lost: u64,
    pub reason: String,
}

/// Kind of evidence tying a known event across a gap to the lost block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapAnchorKind {
    /// A known free has no live known allocation at its address, so the
    /// matching allocation must be one of the lost events.
    MissingAllocation,
}

impl fmt::Display for GapAnchorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingAllocation => "missing_allocation",
        })
    }
}

/// A known event that attributes part of a gap's lost event budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapAnchor {
    pub pid: ProcessId,
    pub timestamp: u64,
    pub order: EventOrder,
    pub address: Address,
    pub kind: GapAnchorKind,
    /// Number of lost events this anchor forces (one lost allocation).
    pub forced_lost_events: u64,
    pub detail: String,
}

/// Per-gap reconciliation result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapAccount {
    pub marker: GapMarker,
    /// Known live objects in the gap's process immediately before the lost
    /// block is inserted (state at the marker's stream position).
    pub known_live_before: u64,
    /// Lost events explained by concrete before/after evidence.
    pub attributed_events: u64,
    /// Lost events that cannot be assigned to any known transition.
    pub residual_events: u64,
    /// Evidence anchors found around the gap.
    pub anchors: Vec<GapAnchor>,
    /// Credible retained-count interval immediately after the lost block,
    /// using all evidence visible at the analysis cutoff.
    pub at_gap: CountRange,
    /// True when the evidence requires more lost events than the marker
    /// reports; attribution is then ignored and the full reported budget is
    /// carried as residual uncertainty rather than guessing.
    pub inconsistent: bool,
    pub notes: Vec<String>,
}

/// Interval bounds for one process at a cutoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessBounds {
    pub pid: ProcessId,
    /// Exact live count from observed events only.
    pub known_objects: u64,
    /// Credible interval for the true live count.
    pub objects: CountRange,
    /// Unattributable residual lost events in this process affecting cutoff.
    pub residual_events: u64,
}

/// Gap-aware retained inventory bounds at one cutoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutoffBounds {
    pub cutoff: u64,
    /// Exact total live object count from observed events only.
    pub known_objects: u64,
    /// Credible interval for the true total live object count.
    pub objects: CountRange,
    /// Total unattributable residual lost events across all active gaps.
    pub residual_events: u64,
    pub per_process: BTreeMap<ProcessId, ProcessBounds>,
    pub accounts: Vec<GapAccount>,
}

impl CutoffBounds {
    /// Whether the total retained count is provably exact at this cutoff.
    pub fn exact(&self) -> bool {
        self.objects.is_exact()
    }
}

/// Interval-propagated diff between two cutoffs. Both endpoint intervals are
/// propagated through interval subtraction; a definite net change is reported
/// only when the resulting delta interval is a singleton.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntervalDiff {
    pub from: u64,
    pub to: u64,
    pub before: CutoffBounds,
    pub after: CutoffBounds,
    pub object_delta: DeltaRange,
    pub definite_object_delta: Option<i128>,
    pub exact: bool,
}

impl IntervalDiff {
    /// Per-process propagated deltas, including processes present at only one
    /// endpoint.
    pub fn process_deltas(&self) -> Vec<(ProcessId, DeltaRange, bool)> {
        let pids: BTreeSet<ProcessId> = self
            .before
            .per_process
            .keys()
            .chain(self.after.per_process.keys())
            .copied()
            .collect();
        pids.into_iter()
            .map(|pid| {
                let before = self
                    .before
                    .per_process
                    .get(&pid)
                    .map(|value| value.objects)
                    .unwrap_or_else(|| CountRange::exact(0));
                let after = self
                    .after
                    .per_process
                    .get(&pid)
                    .map(|value| value.objects)
                    .unwrap_or_else(|| CountRange::exact(0));
                let delta = DeltaRange::subtract_counts(after, before);
                let exact = delta.is_exact();
                (pid, delta, exact)
            })
            .collect()
    }
}

/// Extract all gap markers in deterministic `(timestamp, sequence)` order.
pub fn gap_markers(events: &[TraceEvent]) -> Vec<GapMarker> {
    let mut markers: Vec<GapMarker> = events
        .iter()
        .filter_map(|event| match &event.kind {
            EventKind::Gap { pid, tid, lost, reason } => Some(GapMarker {
                pid: *pid,
                tid: *tid,
                timestamp: event.order.timestamp,
                order: event.order,
                lost: *lost,
                reason: reason.clone(),
            }),
            _ => None,
        })
        .collect();
    markers.sort_by_key(|marker| marker.order);
    markers
}

/// Compute gap-aware retained-count bounds at `cutoff`.
///
/// `index` is the fully replayed lifecycle index (as produced by
/// [`crate::lifecycle::replay`]); `unknown_frees` are the replay anomalies of
/// kind [`AnomalyKind::UnknownFree`]. Only gaps and anchors at or before the
/// cutoff participate, so a diff never uses future information.
pub fn cutoff_bounds(
    events: &[TraceEvent],
    index: &LifecycleIndex,
    unknown_frees: &[Anomaly],
    cutoff: u64,
) -> Result<CutoffBounds> {
    let markers = gap_markers(events);

    // Exact known baseline at the cutoff.
    let live = index.live_at(cutoff);
    let mut known_by_pid: BTreeMap<ProcessId, u64> = BTreeMap::new();
    for lifetime in &live {
        *known_by_pid.entry(lifetime.id.pid).or_default() += 1;
    }
    let known_objects = live.len() as u64;

    // Allocation orders per (pid, address), used to decide whether an unknown
    // free can be explained by a known allocation (e.g. a duplicate free) or
    // genuinely forces a lost allocation.
    let mut alloc_orders: BTreeMap<(ProcessId, Address), Vec<EventOrder>> = BTreeMap::new();
    for event in events {
        if let EventKind::Allocate(allocation) = &event.kind {
            alloc_orders
                .entry((allocation.pid, allocation.address))
                .or_default()
                .push(event.order);
        }
    }

    // Assign each qualifying unknown-free anomaly to the nearest preceding gap
    // of the same process. A qualifying free has no known allocation at its
    // address at or before the free, so its object must come from the lost
    // block(s). Each such free is a missing-allocation anchor.
    let mut anchors_by_gap: BTreeMap<usize, Vec<GapAnchor>> = BTreeMap::new();
    for anomaly in unknown_frees {
        if anomaly.kind != AnomalyKind::UnknownFree {
            continue;
        }
        if anomaly.order.timestamp > cutoff {
            continue;
        }
        let Some(address) = anomaly.address else { continue };
        let has_known_allocation = alloc_orders
            .get(&(anomaly.pid, address))
            .map(|orders| orders.iter().any(|order| *order <= anomaly.order))
            .unwrap_or(false);
        if has_known_allocation {
            // The free may be a duplicate/late free of a known generation; it
            // is already recorded as an anomaly and does not attribute gap
            // events.
            continue;
        }
        let owner_index = markers
            .iter()
            .enumerate()
            .filter(|(_, marker)| {
                marker.pid == anomaly.pid
                    && marker.order < anomaly.order
                    && marker.timestamp <= cutoff
            })
            .max_by_key(|(_, marker)| marker.order)
            .map(|(index, _)| index);
        if let Some(owner_index) = owner_index {
            let owner = &markers[owner_index];
            let anchor = GapAnchor {
                pid: anomaly.pid,
                timestamp: anomaly.order.timestamp,
                order: anomaly.order,
                address,
                kind: GapAnchorKind::MissingAllocation,
                forced_lost_events: 1,
                detail: format!(
                    "known free at {} for 0x{address:x} has no known allocation; \
                     its allocation must be a lost event from a gap at or before this free \
                     (nearest gap at {} reports {} lost event(s))",
                    anomaly.order.timestamp, owner.timestamp, owner.lost
                ),
            };
            anchors_by_gap.entry(owner_index).or_default().push(anchor);
        }
    }

    let mut residual_by_pid: BTreeMap<ProcessId, u64> = BTreeMap::new();
    let mut accounts = Vec::new();

    for (marker_index, marker) in markers.iter().enumerate() {
        if marker.timestamp > cutoff {
            continue;
        }
        let mut anchors = anchors_by_gap.remove(&marker_index).unwrap_or_default();
        anchors.sort_by_key(|anchor| anchor.order);
        let attributed = anchors
            .iter()
            .map(|anchor| anchor.forced_lost_events)
            .sum::<u64>();

        let mut notes = Vec::new();
        let inconsistent = attributed > marker.lost;
        let residual = if inconsistent {
            notes.push(format!(
                "{} unmatched known free anchor(s) force {} lost allocation(s), but the gap reports only {} lost event(s); \
                 attribution is not trusted and the full lost budget is carried as residual",
                anchors.len(),
                attributed,
                marker.lost
            ));
            marker.lost
        } else {
            marker.lost - attributed
        };
        let residual_total_for_pid = residual_by_pid.get(&marker.pid).copied().unwrap_or(0);
        residual_by_pid.insert(
            marker.pid,
            residual_total_for_pid.saturating_add(residual),
        );

        // Known live objects of this process at the gap marker's stream position.
        let mut known_live_before = 0u64;
        for ((pid, _address), history) in index.histories() {
            if *pid != marker.pid {
                continue;
            }
            for generation in &history.generations {
                let live_at_marker = generation.allocation <= marker.order
                    && generation.release.map_or(true, |release| release > marker.order);
                if live_at_marker {
                    known_live_before += 1;
                }
            }
        }

        let at_gap = if inconsistent {
            CountRange::new(
                known_live_before.saturating_sub(marker.lost),
                known_live_before.saturating_add(marker.lost),
            )?
        } else {
            // The `attributed` lost events are forced allocations, so right
            // after the block they each add one live object; the residual
            // events move the count by at most one each in either direction.
            CountRange::new(
                known_live_before
                    .saturating_add(attributed)
                    .saturating_sub(residual),
                known_live_before
                    .saturating_add(attributed)
                    .saturating_add(residual),
            )?
        };

        accounts.push(GapAccount {
            marker: marker.clone(),
            known_live_before,
            attributed_events: attributed,
            residual_events: residual,
            anchors,
            at_gap,
            inconsistent,
            notes,
        });
    }

    // Combine per-process residual budgets and build the total interval.
    // Include every process present in the trace so a process that has zero
    // known live objects at the cutoff still gets an explicit exact entry
    // (important for per-process diff propagation).
    let mut pids: BTreeSet<ProcessId> = known_by_pid.keys().copied().collect();
    pids.extend(residual_by_pid.keys().copied());
    pids.extend(events.iter().map(TraceEvent::pid));
    let mut per_process = BTreeMap::new();
    let mut total_lower = 0u64;
    let mut total_upper = 0u64;
    let mut residual_total = 0u64;
    for pid in pids {
        let known = known_by_pid.get(&pid).copied().unwrap_or(0);
        let residual = residual_by_pid.get(&pid).copied().unwrap_or(0);
        // At most `residual` known live objects can be removed by lost frees;
        // counts are non-negative, so the lower end clamps at zero.
        let objects = CountRange::new(
            known.saturating_sub(residual),
            known.saturating_add(residual),
        )?;
        total_lower = total_lower.saturating_add(objects.lower);
        total_upper = total_upper.saturating_add(objects.upper);
        residual_total = residual_total.saturating_add(residual);
        per_process.insert(pid, ProcessBounds { pid, known_objects: known, objects, residual_events: residual });
    }
    let objects = CountRange::new(total_lower, total_upper)?;

    Ok(CutoffBounds {
        cutoff,
        known_objects,
        objects,
        residual_events: residual_total,
        per_process,
        accounts,
    })
}

/// Build an interval-propagated diff between two cutoffs.
///
/// Both endpoints are computed independently from the same deterministic
/// replay; the delta interval is `after - before` with crossed endpoints.
/// The returned `exact` flag (and [`IntervalDiff::definite_object_delta`])
/// is `Some(_)` only when both endpoint intervals are singletons and the
/// subtraction therefore yields one provable net change.
pub fn interval_diff(
    events: &[TraceEvent],
    index: &LifecycleIndex,
    unknown_frees: &[Anomaly],
    from: u64,
    to: u64,
) -> Result<IntervalDiff> {
    if from > to {
        return Err(ProfError::new(
            ErrorKind::Query,
            "interval diff start must not be after end",
        ));
    }
    let before = cutoff_bounds(events, index, unknown_frees, from)?;
    let after = cutoff_bounds(events, index, unknown_frees, to)?;
    let object_delta = DeltaRange::subtract_counts(after.objects, before.objects);
    let exact = object_delta.is_exact();
    let definite_object_delta = object_delta.definite();
    Ok(IntervalDiff { from, to, before, after, object_delta, definite_object_delta, exact })
}

/// Vocabulary alias for [`cutoff_bounds`]: run the gap reconciliation at a
/// cutoff and return the per-gap accounts plus the propagated intervals.
pub fn analyze_gaps(
    events: &[TraceEvent],
    index: &LifecycleIndex,
    unknown_frees: &[Anomaly],
    cutoff: u64,
) -> Result<CutoffBounds> {
    cutoff_bounds(events, index, unknown_frees, cutoff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::replay;

    fn bounds(text: &str, cutoff: u64) -> CutoffBounds {
        let parsed = parse_str(text).unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let state = replay(&ordered.events, crate::lifecycle::ReplayConfig::default());
        cutoff_bounds(&ordered.events, &state.index, &state.anomalies, cutoff).unwrap()
    }

    #[test]
    fn no_gap_gives_exact_bounds() {
        let value = bounds("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|ALLOC|1|1|2|0x20|9|1|1|b", 2);
        assert_eq!(value.known_objects, 2);
        assert_eq!(value.objects, CountRange::exact(2));
        assert_eq!(value.residual_events, 0);
        assert!(value.accounts.is_empty());
    }

    #[test]
    fn bare_gap_uses_full_lost_budget() {
        let value = bounds(
            "v2|ALLOC|1|1|10|0x10|8|1|1|a\nv2|GAP|1|1|20|3|overrun",
            u64::MAX,
        );
        assert_eq!(value.known_objects, 1);
        assert_eq!(value.objects, CountRange::new(0, 4).unwrap());
        assert_eq!(value.residual_events, 3);
        let account = &value.accounts[0];
        assert_eq!(account.known_live_before, 1);
        assert_eq!(account.attributed_events, 0);
        assert_eq!(account.residual_events, 3);
        assert_eq!(account.at_gap, CountRange::new(0, 4).unwrap());
    }

    #[test]
    fn unknown_free_after_gap_attributes_lost_allocation() {
        let value = bounds(
            "v2|ALLOC|1|1|10|0x10|8|1|1|a\n\
             v2|GAP|1|1|20|2|overrun\n\
             v2|FREE|1|1|30|0x20",
            u64::MAX,
        );
        // The 0x20 free forces one lost alloc that is already released at
        // cutoff; one residual event remains.
        assert_eq!(value.accounts[0].attributed_events, 1);
        assert_eq!(value.accounts[0].residual_events, 1);
        assert_eq!(value.accounts[0].anchors[0].address, 0x20);
        assert_eq!(value.objects, CountRange::new(0, 2).unwrap());
        assert_eq!(value.residual_events, 1);
    }

    #[test]
    fn fully_attributed_gap_is_exact_at_cutoff() {
        let value = bounds(
            "v2|ALLOC|1|1|10|0x10|8|1|1|a\n\
             v2|GAP|1|1|20|2|overrun\n\
             v2|FREE|1|1|30|0x20\n\
             v2|FREE|1|1|40|0x30",
            u64::MAX,
        );
        assert_eq!(value.accounts[0].attributed_events, 2);
        assert_eq!(value.accounts[0].residual_events, 0);
        assert_eq!(value.objects, CountRange::exact(1));
        assert!(value.exact());
    }

    #[test]
    fn cutoff_before_gap_is_unaffected() {
        let value = bounds(
            "v2|ALLOC|1|1|10|0x10|8|1|1|a\nv2|GAP|1|1|20|2|overrun",
            19,
        );
        assert_eq!(value.objects, CountRange::exact(1));
        assert!(value.accounts.is_empty());
    }

    #[test]
    fn post_gap_allocation_is_counted_normally() {
        let value = bounds(
            "v2|GAP|1|1|10|1|overrun\n\
             v2|ALLOC|1|1|20|0x10|7|1|1|after;gap",
            u64::MAX,
        );
        // The observed post-gap object is in the exact known baseline.
        assert_eq!(value.known_objects, 1);
        assert_eq!(value.per_process[&1].known_objects, 1);
        // The single residual lost event still widens the envelope.
        assert_eq!(value.objects, CountRange::new(0, 2).unwrap());
    }

    #[test]
    fn contradictory_anchor_count_falls_back_to_wide_range() {
        let value = bounds(
            "v2|GAP|1|1|10|1|overrun\n\
             v2|FREE|1|1|20|0x20\n\
             v2|FREE|1|1|30|0x30",
            u64::MAX,
        );
        let account = &value.accounts[0];
        assert!(account.inconsistent);
        assert_eq!(account.residual_events, 1);
        assert_eq!(account.at_gap, CountRange::new(0, 1).unwrap());
        // Full budget kept: K=0, R=1 -> [0,1].
        assert_eq!(value.objects, CountRange::new(0, 1).unwrap());
    }
}
