use super::reference_at;
use crate::aggregate::aggregate_live;
use crate::lifecycle::{replay, ReplayConfig};
use crate::model::{Fraction, ObjectId, TraceEvent};
use crate::Result;
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditMismatch {
    pub cutoff: u64,
    pub field: String,
    pub production: String,
    pub reference: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditReport {
    pub checked_cutoffs: usize,
    pub checked_objects: usize,
    pub mismatches: Vec<AuditMismatch>,
    pub production_final_estimated: Fraction,
    pub reference_final_estimated: Fraction,
}

impl AuditReport {
    pub fn is_match(&self) -> bool { self.mismatches.is_empty() }
}

pub fn audit_trace(events: &[TraceEvent], every_event: bool) -> Result<AuditReport> {
    let replayed = replay(events, ReplayConfig::default());
    let mut cutoffs: BTreeSet<u64> = events.iter().map(TraceEvent::timestamp).collect();
    if !every_event {
        let first = cutoffs.first().copied();
        let last = cutoffs.last().copied();
        cutoffs.clear();
        if let Some(value) = first { cutoffs.insert(value); }
        if let Some(value) = last { cutoffs.insert(value); }
    }
    if cutoffs.is_empty() { cutoffs.insert(0); }
    let mut mismatches = Vec::new();
    let mut checked_objects = 0usize;
    let mut production_final_estimated = Fraction::ZERO;
    let mut reference_final_estimated = Fraction::ZERO;
    for cutoff in cutoffs.iter().copied() {
        let production = aggregate_live(&replayed.index, cutoff)?;
        let reference = reference_at(events, cutoff)?;
        production_final_estimated = production.summary.estimated_bytes;
        reference_final_estimated = reference.estimated_bytes;
        checked_objects += production.summary.live_objects.max(reference.objects.len());
        compare_field(cutoff, "sampled_bytes", production.summary.sampled_bytes, reference.sampled_bytes, &mut mismatches);
        compare_field(cutoff, "estimated_bytes", production.summary.estimated_bytes, reference.estimated_bytes, &mut mismatches);
        compare_field(cutoff, "live_objects", production.summary.live_objects, reference.objects.len(), &mut mismatches);
        let production_ids: BTreeSet<ObjectId> = replayed.index.iter().filter(|value| value.is_live_at(cutoff)).map(|value| value.id).collect();
        let reference_ids: BTreeSet<ObjectId> = reference.objects.keys().copied().collect();
        if production_ids != reference_ids {
            mismatches.push(AuditMismatch {
                cutoff,
                field: "object_ids".to_owned(),
                production: format_ids(&production_ids),
                reference: format_ids(&reference_ids),
            });
        }
        for id in production_ids.intersection(&reference_ids) {
            let production_epoch = replayed.index.object(*id).expect("production object").epoch;
            let reference_epoch = reference.objects[id].epoch;
            compare_field(cutoff, &format!("epoch:{id}"), production_epoch, reference_epoch, &mut mismatches);
        }
    }
    Ok(AuditReport {
        checked_cutoffs: cutoffs.len(), checked_objects, mismatches,
        production_final_estimated, reference_final_estimated,
    })
}

fn compare_field<T: ToString + PartialEq>(cutoff: u64, field: &str, production: T, reference: T, output: &mut Vec<AuditMismatch>) {
    if production != reference {
        output.push(AuditMismatch { cutoff, field: field.to_owned(), production: production.to_string(), reference: reference.to_string() });
    }
}

fn format_ids(values: &BTreeSet<ObjectId>) -> String {
    values.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{order_events, parse_str, ReorderConfig};

    #[test]
    fn audit_checks_each_distinct_timestamp() {
        let parsed = parse_str("v2|ALLOC|1|1|1|1|4|1|2|a\nv2|FREE|1|2|2|1").unwrap();
        let ordered = order_events(parsed.events, ReorderConfig::default());
        let report = audit_trace(&ordered.events, true).unwrap();
        assert!(report.is_match());
        assert_eq!(report.checked_cutoffs, 2);
    }
}
