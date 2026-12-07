//! Append-only, immutable calibration versions.
//!
//! Every batch of calibration declarations pushed into a [`CalibrationBook`]
//! creates a new [`OrderingVersionId`]. Versions are cumulative and frozen:
//! adding supplementary calibration never mutates earlier versions, so an
//! ordering snapshot produced under version 1 can always be recomputed from
//! version 1 even after version 2 has been added.

use super::clock::{CalibrationDecl, EventKey};
use super::merge_events;
use crate::model::{Address, ProcessId, TraceEvent};
use crate::{ProfError, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OrderingVersionId(pub u64);

impl std::fmt::Display for OrderingVersionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// One supplementary calibration batch. A batch may carry several independent
/// ranges for one or more sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalibrationBatch {
    pub label: Option<String>,
    pub declarations: Vec<CalibrationDecl>,
}

impl CalibrationBatch {
    pub fn new(declarations: Vec<CalibrationDecl>) -> Self {
        Self { label: None, declarations }
    }

    pub fn labeled(label: impl Into<String>, declarations: Vec<CalibrationDecl>) -> Self {
        Self { label: Some(label.into()), declarations }
    }
}

/// A frozen calibration set at one ordering version. `declarations` is the
/// cumulative set (previous versions plus the newly pushed batch) in insertion
/// order; the adjudicator's selection rules make the result deterministic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalibrationVersion {
    pub id: OrderingVersionId,
    pub label: Option<String>,
    pub declarations: Vec<CalibrationDecl>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalibrationBook {
    versions: Vec<CalibrationVersion>,
}

impl CalibrationBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pushes a supplementary calibration batch and returns the new version id.
    pub fn push(&mut self, batch: CalibrationBatch) -> OrderingVersionId {
        let id = OrderingVersionId(self.versions.len() as u64 + 1);
        let mut declarations = self
            .versions
            .last()
            .map(|version| version.declarations.clone())
            .unwrap_or_default();
        declarations.extend(batch.declarations);
        self.versions.push(CalibrationVersion { id, label: batch.label, declarations });
        id
    }

    pub fn version(&self, id: OrderingVersionId) -> Option<&CalibrationVersion> {
        if id.0 == 0 {
            return None;
        }
        self.versions.get(id.0 as usize - 1)
    }

    pub fn latest_id(&self) -> Option<OrderingVersionId> {
        self.versions.last().map(|version| version.id)
    }

    pub fn versions(&self) -> impl Iterator<Item = &CalibrationVersion> {
        self.versions.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }

    /// Merges `events` using exactly the frozen calibration of `version`.
    pub fn merge(&self, events: &[TraceEvent], version: OrderingVersionId) -> Result<super::MergedOrdering> {
        let calibration = self.version(version).ok_or_else(|| {
            ProfError::new(
                crate::ErrorKind::Query,
                format!("unknown calibration ordering version {} (book has {} version(s))", version.0, self.versions.len()),
            )
        })?;
        merge_events(events, calibration)
    }

    /// Merges using the newest calibration version.
    pub fn merge_latest(&self, events: &[TraceEvent]) -> Result<super::MergedOrdering> {
        let id = self.latest_id().ok_or_else(|| {
            ProfError::new(crate::ErrorKind::Query, "calibration book has no ordering version")
        })?;
        self.merge(events, id)
    }
}

/// Identity of one adjudicated-undecidable pair inside a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UndecidableKey {
    pub pid: ProcessId,
    pub address: Address,
    pub earlier: EventKey,
    pub later: EventKey,
}

/// A reproducible handle to an ordering result: the calibration version it was
/// produced with and the complete ordered event keys plus undecidable pairs.
/// It contains no timestamps, so it can be stored alongside a report and later
/// recomputed against the same append-only book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderingSnapshot {
    pub version: OrderingVersionId,
    pub label: Option<String>,
    pub order: Vec<EventKey>,
    pub undecidable: Vec<UndecidableKey>,
}

impl OrderingSnapshot {
    pub fn recompute(&self, book: &CalibrationBook, events: &[TraceEvent]) -> Result<super::MergedOrdering> {
        book.merge(events, self.version)
    }

    /// Returns true when a freshly merged ordering has exactly this snapshot.
    pub fn matches(&self, merged: &super::MergedOrdering) -> bool {
        merged.snapshot() == *self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calibration::clock::CalibrationDecl;
    use crate::model::SourceId;

    fn decl(source: &str, lo: u64, hi: u64, clo: u64, chi: u64, error: u64) -> CalibrationDecl {
        CalibrationDecl {
            source: SourceId::new(source), revision: None,
            local_lo: lo, local_hi: hi, canonical_lo: clo, canonical_hi: chi, error_ns: error,
        }
    }

    #[test]
    fn supplementary_calibration_adds_version_without_mutating_old() {
        let mut book = CalibrationBook::new();
        let v1 = book.push(CalibrationBatch::new(vec![decl("a", 0, 100, 0, 100, 10)]));
        let v2 = book.push(CalibrationBatch::new(vec![decl("a", 0, 100, 0, 100, 1)]));
        assert_eq!(v1, OrderingVersionId(1));
        assert_eq!(v2, OrderingVersionId(2));
        assert_eq!(book.version(v1).unwrap().declarations.len(), 1);
        assert_eq!(book.version(v2).unwrap().declarations.len(), 2);
        // Old version is frozen with its original error bound.
        assert_eq!(book.version(v1).unwrap().declarations[0].error_ns, 10);
        assert_eq!(book.latest_id(), Some(OrderingVersionId(2)));
        assert!(book.version(OrderingVersionId(9)).is_none());
    }
}
