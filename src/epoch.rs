//! Auditable sampling-epoch bookkeeping.
//!
//! A sampling epoch is a per-process declaration of the probability at which
//! allocations are being sampled. The trace carries explicit `EPOCH` events;
//! before the first declaration in a process the implicit epoch zero applies.
//!
//! Two guarantees live here:
//!
//! * [`EpochRegistry`] records every declaration in replay order, including
//!   repeated declarations of the same id, so a report can explain exactly when
//!   and why the effective probability changed.
//! * Contributions and deltas group estimated bytes by the epoch pinned on each
//!   object. A later epoch change never mutates an existing object, so folding
//!   the per-epoch rows always reproduces the overall total exactly.

use crate::model::{
    EpochId, EventOrder, Fraction, ProcessId, SamplingProbability, SignedFraction,
    IMPLICIT_EPOCH_ID,
};
use crate::{ErrorKind, ProfError, Result};
use std::collections::BTreeMap;

/// One explicit epoch declaration, retained for audit. A repeated id appears
/// once per declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochDeclaration {
    pub order: EventOrder,
    pub pid: ProcessId,
    pub epoch: EpochId,
    pub probability: SamplingProbability,
    pub reason: String,
}

/// Per-process cursor plus the immutable declaration log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EpochRegistry {
    declarations: Vec<EpochDeclaration>,
    active: BTreeMap<ProcessId, EpochId>,
}

impl EpochRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies a declaration at its replay position. `true` means this epoch id
    /// had already been declared for the same process, which the caller reports
    /// as a [`crate::model::AnomalyKind::DuplicateSamplingEpoch`] anomaly.
    pub fn declare(&mut self, declaration: EpochDeclaration) -> bool {
        let duplicate = self.declarations.iter()
            .any(|value| value.pid == declaration.pid && value.epoch == declaration.epoch);
        self.active.insert(declaration.pid, declaration.epoch);
        self.declarations.push(declaration);
        duplicate
    }

    /// Epoch in effect for `pid` at the current replay position.
    pub fn active_id(&self, pid: ProcessId) -> EpochId {
        self.active.get(&pid).copied().unwrap_or(IMPLICIT_EPOCH_ID)
    }

    pub fn declarations(&self) -> &[EpochDeclaration] {
        &self.declarations
    }

    pub fn declarations_for(&self, pid: ProcessId) -> impl Iterator<Item = &EpochDeclaration> {
        self.declarations
            .iter()
            .filter(move |value| value.pid == pid)
    }

    /// Probability declared by an epoch in a process, if the epoch is known.
    /// For the implicit epoch zero there is no declared probability.
    pub fn declared_probability(
        &self,
        pid: ProcessId,
        epoch: EpochId,
    ) -> Option<SamplingProbability> {
        if epoch == IMPLICIT_EPOCH_ID {
            return None;
        }
        self.declarations.iter().rev()
            .find(|value| value.pid == pid && value.epoch == epoch)
            .map(|value| value.probability)
    }
}

/// One row of a per-epoch breakdown inside a retention view or snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochContribution {
    pub pid: ProcessId,
    pub epoch: EpochId,
    pub live_objects: usize,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
}

/// Folds live objects into per-epoch rows, ordered by `(pid, epoch)`. The
/// caller owns the objects so the same helper serves the index and snapshots.
pub fn fold_contributions<I>(rows: I) -> Result<Vec<EpochContribution>>
where
    I: IntoIterator<Item = ContributionItem>,
{
    let mut totals: BTreeMap<(ProcessId, EpochId), EpochContribution> = BTreeMap::new();
    for item in rows {
        let entry = totals.entry((item.pid, item.epoch)).or_insert_with(|| EpochContribution {
            pid: item.pid,
            epoch: item.epoch,
            live_objects: 0,
            sampled_bytes: 0,
            estimated_bytes: Fraction::ZERO,
        });
        entry.live_objects = entry.live_objects.checked_add(1)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "epoch object count overflow"))?;
        entry.sampled_bytes = entry.sampled_bytes.checked_add(item.sampled_bytes)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "epoch sampled byte count overflow"))?;
        entry.estimated_bytes = entry.estimated_bytes.checked_add(item.estimated_bytes)?;
    }
    Ok(totals.into_values().collect())
}

/// Input row for [`fold_contributions`].
#[derive(Clone, Debug)]
pub struct ContributionItem {
    pub pid: ProcessId,
    pub epoch: EpochId,
    pub sampled_bytes: u128,
    pub estimated_bytes: Fraction,
}

/// Signed per-epoch change between two snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochDelta {
    pub pid: ProcessId,
    pub epoch: EpochId,
    pub before_objects: usize,
    pub after_objects: usize,
    pub object_delta: i128,
    pub before_sampled_bytes: u128,
    pub after_sampled_bytes: u128,
    pub sampled_delta: i128,
    pub before_estimated_bytes: Fraction,
    pub after_estimated_bytes: Fraction,
    pub estimated_delta: SignedFraction,
}

/// Builds per-epoch deltas from two snapshot breakdowns. Rows present on only
/// one side are emitted with zeroed counterpart values, ordered by
/// `(pid, epoch)`.
pub fn diff_contributions(
    before: &[EpochContribution],
    after: &[EpochContribution],
) -> Result<Vec<EpochDelta>> {
    let mut keys: BTreeMap<(ProcessId, EpochId), (Option<&EpochContribution>, Option<&EpochContribution>)> = BTreeMap::new();
    for row in before {
        keys.entry((row.pid, row.epoch)).or_default().0 = Some(row);
    }
    for row in after {
        keys.entry((row.pid, row.epoch)).or_default().1 = Some(row);
    }
    let mut deltas = Vec::with_capacity(keys.len());
    for ((pid, epoch), (left, right)) in keys {
        let before_row = left.as_ref();
        let after_row = right.as_ref();
        let before_objects = before_row.map_or(0, |row| row.live_objects);
        let after_objects = after_row.map_or(0, |row| row.live_objects);
        let before_sampled = before_row.map_or(0, |row| row.sampled_bytes);
        let after_sampled = after_row.map_or(0, |row| row.sampled_bytes);
        let before_estimated = before_row.map_or(Fraction::ZERO, |row| row.estimated_bytes);
        let after_estimated = after_row.map_or(Fraction::ZERO, |row| row.estimated_bytes);
        deltas.push(EpochDelta {
            pid,
            epoch,
            before_objects,
            after_objects,
            object_delta: signed_delta(before_objects as u128, after_objects as u128)?,
            before_sampled_bytes: before_sampled,
            after_sampled_bytes: after_sampled,
            sampled_delta: signed_delta(before_sampled, after_sampled)?,
            before_estimated_bytes: before_estimated,
            after_estimated_bytes: after_estimated,
            estimated_delta: after_estimated.checked_sub(before_estimated)?,
        });
    }
    Ok(deltas)
}

fn signed_delta(before: u128, after: u128) -> Result<i128> {
    let magnitude = if after >= before {
        after - before
    } else {
        before - after
    };
    let magnitude = i128::try_from(magnitude)
        .map_err(|_| ProfError::new(ErrorKind::Arithmetic, "epoch signed delta overflow"))?;
    Ok(if after >= before {
        magnitude
    } else {
        -magnitude
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implicit_epoch_zero_precedes_any_declaration() {
        let mut registry = EpochRegistry::new();
        assert_eq!(registry.active_id(7), IMPLICIT_EPOCH_ID);
        let duplicate = registry.declare(EpochDeclaration {
            order: EventOrder::new(10, 0),
            pid: 7,
            epoch: 1,
            probability: SamplingProbability::new(1, 4).unwrap(),
            reason: "start".to_owned(),
        });
        assert!(!duplicate);
        assert_eq!(registry.active_id(7), 1);
        assert_eq!(registry.active_id(8), IMPLICIT_EPOCH_ID);
    }

    #[test]
    fn duplicate_declaration_is_flagged_and_moves_cursor() {
        let mut registry = EpochRegistry::new();
        let make = |epoch: u64, timestamp: u64, sequence: u64| EpochDeclaration {
            order: EventOrder::new(timestamp, sequence),
            pid: 1,
            epoch,
            probability: SamplingProbability::new(1, 2).unwrap(),
            reason: "x".to_owned(),
        };
        assert!(!registry.declare(make(1, 1, 0)));
        assert!(registry.declare(make(1, 2, 1)));
        assert!(!registry.declare(make(2, 3, 2)));
        assert_eq!(registry.active_id(1), 2);
        assert_eq!(registry.declarations().len(), 3);
        assert_eq!(registry.declared_probability(1, 1).unwrap().denominator(), 2);
        assert_eq!(registry.declared_probability(1, IMPLICIT_EPOCH_ID), None);
    }

    #[test]
    fn folded_contributions_and_deltas_conserve_totals() {
        let half = Fraction::new(1, 2);
        let items = vec![
            ContributionItem {
                pid: 1,
                epoch: 0,
                sampled_bytes: 4,
                estimated_bytes: half,
            },
            ContributionItem {
                pid: 1,
                epoch: 1,
                sampled_bytes: 8,
                estimated_bytes: Fraction::new(3, 1),
            },
        ];
        let before = fold_contributions(items).unwrap();
        let after = fold_contributions(vec![
            ContributionItem {
                pid: 1,
                epoch: 1,
                sampled_bytes: 8,
                estimated_bytes: Fraction::new(3, 1),
            },
            ContributionItem {
                pid: 1,
                epoch: 2,
                sampled_bytes: 2,
                estimated_bytes: Fraction::new(5, 1),
            },
        ])
        .unwrap();
        let deltas = diff_contributions(&before, &after).unwrap();
        assert_eq!(deltas.len(), 3);
        let mut sampled_sum = 0i128;
        let mut estimated_sum = SignedFraction::new(false, 0, 1);
        for delta in &deltas {
            sampled_sum += delta.sampled_delta;
            estimated_sum = estimated_sum.checked_add(delta.estimated_delta).unwrap();
        }
        // after sampled 10 - before sampled 12 = -2; estimated 8 - 3.5 = 9/2
        assert_eq!(sampled_sum, -2);
        assert_eq!(estimated_sum.to_string(), "9/2");
    }
}
