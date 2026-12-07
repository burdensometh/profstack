//! Stack residency table (栈驻留表).
//!
//! Deep traces repeat the same frame strings on every allocation. The
//! [`StackTable`] is the content-addressed registry that collapses those
//! repetitions into one resident copy per distinct frame string and one
//! resident [`ResidentStack`] per distinct ordered frame sequence.
//!
//! Identity and ordering are deliberately content-based:
//! * equal frame sequences receive the same [`StackId`] and resolve to the
//!   same canonical [`StackTrace`] handle;
//! * distinct sequences receive distinct ids;
//! * all report/diff ordering still compares [`StackTrace`] values with their
//!   lexicographic frame order, never the (first-seen) ids, so deterministic
//!   output order is unchanged.
//!
//! Retention follows the handles: every resident stack stores a strong
//! `Arc<[String]>` frame slice inside its canonical [`StackTrace`], and every
//! object lifetime, snapshot, diff entry or explanation that references the
//! stack clones that handle. Releasing an allocation (a `FREE` or an overwrite)
//! only closes the generation record; it never drops the shared frame slice
//! while a snapshot, anomaly-adjacent replay result or any other handle still
//! references it. The table itself is append-only for the lifetime of a replay
//! run, so stacks reached through [`ReplayResult::stack_table`] stay resident.
//!
//! The table is process-agnostic: one table serves all pids in a trace, so the
//! same stack in two processes shares one resident entry. Per-process accounting
//! lives in the aggregation maps keyed by `(pid, stack)` and is unaffected.

use crate::model::StackTrace;
use std::collections::BTreeMap;

/// Stable handle to one resident frame string inside a [`StackTable`].
///
/// Ids are assigned in first-intern order and are only meaningful within the
/// table that issued them; they are never used for output ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FrameId(pub u32);

/// Stable handle to one resident stack (an ordered sequence of frames).
///
/// Equal frame sequences always map to the same id within a table; this is the
/// table's stack identity. It is not the same as [`crate::model::ObjectId`] and
/// it does not participate in sorting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StackId(pub u32);

/// A stack that has been interned into a [`StackTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidentStack {
    pub id: StackId,
    /// Resident frame identities in call order.
    pub frame_ids: Vec<FrameId>,
    /// Canonical shared trace. Every handle handed out for this stack clones
    /// this [`StackTrace`]'s reference-counted frame slice.
    pub trace: StackTrace,
}

/// Observability counters for the two residency layers of a [`StackTable`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StackTableStats {
    /// Frame-string intern requests.
    pub frame_lookups: u64,
    /// Frame requests that hit an existing resident frame.
    pub frame_hits: u64,
    /// Stack-sequence intern requests.
    pub stack_lookups: u64,
    /// Stack requests that hit an existing resident stack.
    pub stack_hits: u64,
}

/// Content-addressed stack and frame residency table.
///
/// The table is the production engine's single deduplication point. The
/// independent reference implementation in [`crate::reference`] does not use
/// this table, keeping the two implementations independent.
#[derive(Clone, Debug, Default)]
pub struct StackTable {
    /// Frame text -> stable frame id. `BTreeMap` gives deterministic lookup.
    frame_index: BTreeMap<String, FrameId>,
    /// Canonical frame text per [`FrameId`].
    frames: Vec<String>,
    /// Ordered frame-id sequence -> stable stack id.
    stack_index: BTreeMap<Vec<FrameId>, StackId>,
    /// Canonical resident stacks per [`StackId`].
    stacks: Vec<ResidentStack>,
    stats: StackTableStats,
}

impl StackTable {
    /// Create an empty residency table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a table with preallocated capacity for `stack_cap` distinct
    /// stacks and `frame_cap` distinct frames.
    pub fn with_capacity(stack_cap: usize, frame_cap: usize) -> Self {
        Self {
            frame_index: BTreeMap::new(),
            frames: Vec::with_capacity(frame_cap),
            stack_index: BTreeMap::new(),
            stacks: Vec::with_capacity(stack_cap),
            stats: StackTableStats::default(),
        }
    }

    /// Intern a single frame string, returning its stable [`FrameId`].
    ///
    /// Identical text (compared by value) always yields the same id; no owned
    /// copy is retained for a repeated frame.
    pub fn intern_frame(&mut self, frame: &str) -> FrameId {
        self.stats.frame_lookups = self.stats.frame_lookups.saturating_add(1);
        if let Some(id) = self.frame_index.get(frame) {
            self.stats.frame_hits = self.stats.frame_hits.saturating_add(1);
            return *id;
        }
        let id = FrameId(self.frames.len() as u32);
        self.frame_index.insert(frame.to_owned(), id);
        self.frames.push(frame.to_owned());
        id
    }

    /// Intern a raw protocol stack field (`frame;frame`, with optional
    /// whitespace and empty segments).
    ///
    /// Normalization matches [`StackTrace::parse`] exactly, so `a; b` and
    /// `a;b` resolve to the same resident stack. Returns the canonical
    /// shared [`StackTrace`] handle; repeated raw fields clone only the
    /// reference-counted frame slice instead of copying every string.
    pub fn intern_raw_stack(&mut self, raw: &str) -> StackTrace {
        if raw.trim().is_empty() || raw == "-" {
            return StackTrace::unknown();
        }
        let frame_strs: Vec<&str> = raw
            .split(';')
            .map(str::trim)
            .filter(|frame| !frame.is_empty())
            .collect();
        if frame_strs.is_empty() {
            return StackTrace::unknown();
        }
        let frame_ids: Vec<FrameId> = frame_strs.iter().map(|frame| self.intern_frame(frame)).collect();
        self.stats.stack_lookups = self.stats.stack_lookups.saturating_add(1);
        if let Some(id) = self.stack_index.get(&frame_ids) {
            self.stats.stack_hits = self.stats.stack_hits.saturating_add(1);
            return self.stacks[id.0 as usize].trace.clone();
        }
        // New stack: allocate the canonical frame sequence exactly once.
        let frames: Vec<String> = frame_strs.iter().map(|frame| (*frame).to_owned()).collect();
        let trace = StackTrace::new(frames);
        let id = StackId(self.stacks.len() as u32);
        self.stack_index.insert(frame_ids.clone(), id);
        self.stacks.push(ResidentStack { id, frame_ids, trace: trace.clone() });
        trace
    }

    /// Intern an existing [`StackTrace`] value by its frame sequence and
    /// return its stable [`StackId`].
    ///
    /// This is the replay-path entry point: parsed events already carry
    /// shared handles, and the table canonicalizes them again into the
    /// replay-owned residency registry.
    pub fn intern_trace(&mut self, trace: &StackTrace) -> StackId {
        self.intern_trace_inner(trace)
    }

    /// Vocabulary alias for [`StackTable::intern_trace`].
    pub fn intern(&mut self, trace: &StackTrace) -> StackId {
        self.intern_trace(trace)
    }

    /// Intern a stack from its frame texts (borrowed) and return the stable
    /// id. Equal frame sequences map to the same id.
    pub fn intern_stack(&mut self, frames: &[String]) -> StackId {
        let trace = StackTrace::new(frames.to_vec());
        self.intern_trace(&trace)
    }

    fn intern_trace_inner(&mut self, trace: &StackTrace) -> StackId {
        let frame_ids: Vec<FrameId> =
            trace.frames().iter().map(|frame| self.intern_frame(frame)).collect();
        self.stats.stack_lookups = self.stats.stack_lookups.saturating_add(1);
        if let Some(id) = self.stack_index.get(&frame_ids) {
            self.stats.stack_hits = self.stats.stack_hits.saturating_add(1);
            return *id;
        }
        let id = StackId(self.stacks.len() as u32);
        self.stack_index.insert(frame_ids.clone(), id);
        self.stacks.push(ResidentStack { id, frame_ids, trace: trace.clone() });
        id
    }

    /// Intern an owned frame sequence, returning the stable id and the
    /// canonical shared trace.
    pub fn intern_frames(&mut self, frames: Vec<String>) -> (StackId, StackTrace) {
        let trace = StackTrace::new(frames);
        let id = self.intern_trace(&trace);
        let canonical = self.stacks[id.0 as usize].trace.clone();
        (id, canonical)
    }

    /// Return the resident record for a stack id, if the id is valid.
    pub fn resident(&self, id: StackId) -> Option<&ResidentStack> {
        self.stacks.get(id.0 as usize)
    }

    /// Resolve a stack id to its canonical shared trace.
    pub fn trace(&self, id: StackId) -> Option<&StackTrace> {
        self.stacks.get(id.0 as usize).map(|record| &record.trace)
    }

    /// Resolve a frame id to its canonical text.
    pub fn frame_text(&self, id: FrameId) -> Option<&str> {
        self.frames.get(id.0 as usize).map(String::as_str)
    }

    /// Look up the id of an already-resident trace without interning it.
    pub fn stack_id_for(&self, trace: &StackTrace) -> Option<StackId> {
        let frame_ids: Vec<FrameId> = trace
            .frames()
            .iter()
            .filter_map(|frame| self.frame_index.get(frame).copied())
            .collect();
        if frame_ids.len() != trace.frames().len() {
            return None;
        }
        self.stack_index.get(&frame_ids).copied()
    }

    /// All resident stacks in first-intern order.
    pub fn stacks(&self) -> &[ResidentStack] {
        &self.stacks
    }

    /// All canonical frame texts in first-intern order.
    pub fn frames(&self) -> &[String] {
        &self.frames
    }

    /// Number of distinct resident stacks.
    pub fn stack_count(&self) -> usize {
        self.stacks.len()
    }

    /// Number of distinct resident frame strings.
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Number of resident stacks (alias for [`Self::stack_count`]).
    pub fn len(&self) -> usize {
        self.stacks.len()
    }

    /// Whether no stack has been interned.
    pub fn is_empty(&self) -> bool {
        self.stacks.is_empty()
    }

    /// Residency counters.
    pub fn stats(&self) -> &StackTableStats {
        &self.stats
    }
}

/// Convenience alias for callers that prefer the "interner" vocabulary.
pub type StackInterner = StackTable;

/// Convenience alias matching the "residency table" vocabulary.
pub type StackResidencyTable = StackTable;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_sequences_share_identity_but_keep_content_order() {
        let mut table = StackTable::new();
        let first = table.intern_raw_stack("a;b;c");
        let second = table.intern_raw_stack(" a ; b ; c ");
        let other = table.intern_raw_stack("a;b;d");

        assert_eq!(first, second);
        assert_eq!(first.folded(), "a;b;c");
        assert_ne!(first, other);
        assert_eq!(table.stack_count(), 2);
        assert_eq!(table.frame_count(), 4); // a, b, c, d

        let id_first = table.stack_id_for(&first).unwrap();
        let id_second = table.stack_id_for(&second).unwrap();
        let id_other = table.stack_id_for(&other).unwrap();
        assert_eq!(id_first, id_second);
        assert_ne!(id_first, id_other);

        // The canonical handles are the same shared frame slice.
        assert!(std::sync::Arc::ptr_eq(
            table.trace(id_first).unwrap().frames_arc(),
            table.trace(id_second).unwrap().frames_arc(),
        ));
    }

    #[test]
    fn unknown_and_dash_become_empty_traces_without_residency() {
        let mut table = StackTable::new();
        assert!(table.intern_raw_stack("").is_unknown());
        assert!(table.intern_raw_stack("-").is_unknown());
        assert!(table.intern_raw_stack("  ; ; ").is_unknown());
        assert!(table.is_empty());
    }

    #[test]
    fn handles_outlive_the_table_registry() {
        let handle = {
            let mut table = StackTable::new();
            table.intern_raw_stack("deep;call;chain")
        };
        // The table is gone; the strong handle keeps the frame slice alive.
        assert_eq!(handle.folded(), "deep;call;chain");
        assert_eq!(handle.frames(), &["deep".to_owned(), "call".to_owned(), "chain".to_owned()]);
        let clone = handle.clone();
        assert_eq!(clone, handle);
    }

    #[test]
    fn ids_are_not_ordering_keys_content_order_is_lexicographic() {
        let mut table = StackTable::new();
        // First-seen order is b before a: ids follow insertion order...
        let b = table.intern_raw_stack("b");
        let a = table.intern_raw_stack("a");
        let id_b = table.stack_id_for(&b).unwrap();
        let id_a = table.stack_id_for(&a).unwrap();
        assert!(id_b < id_a);
        // ...while report ordering compares frame content, so a sorts first.
        let mut ordered = vec![b.clone(), a.clone()];
        ordered.sort(); // StackTrace's Ord is lexicographic frame order.
        assert_eq!(ordered[0].folded(), "a");
        assert_eq!(ordered[1].folded(), "b");
    }
}
