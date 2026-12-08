//! Multi-file collection merge.
//!
//! Several collection logs can cover the same run and record the same physical
//! event under different file names. The merge entry therefore keys records by
//! an event identity independent of the collection source:
//!
//! * identical payloads under one identity are the same event and collapse into
//!   one adopted record, so an object's sampled and estimated bytes change
//!   exactly once; every suppressed record's provenance is retained;
//! * records sharing an identity but carrying different bytes are a collection
//!   conflict. All contradictory records are preserved as evidence and the
//!   affected object is quarantined during replay, while unrelated objects keep
//!   replaying normally;
//! * the result is a pure function of the record set. File iteration order and
//!   in-file disorder cannot change the adopted fact, the global order or the
//!   conflicts, so any later diff traces back to one adopted collection fact.

use crate::ingest::{canonical_line, order_events, ReorderConfig};
use crate::model::{
    Anomaly, AnomalyKind, ConflictMarker, EventIdentity, EventOrder, EventOrigin, TraceEvent,
};
use crate::{ErrorKind, ProfError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeSource {
    pub source: String,
    pub events: usize,
    pub lines: usize,
}

/// One contradictory record kept inside a [`MergeConflict`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictVariant {
    pub origin: EventOrigin,
    pub payload: String,
    pub adopted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    pub conflict_id: u64,
    pub identity: EventIdentity,
    pub reason: String,
    /// When true, replay stops (quarantines) the object tied to this identity.
    /// Allocation and free contradictions poison an object; snapshot and gap
    /// contradictions are evidence only and leave every object untouched.
    pub quarantines_object: bool,
    pub variants: Vec<ConflictVariant>,
    pub adopted_origin: EventOrigin,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub sources: Vec<MergeSource>,
    pub input_events: usize,
    pub adopted_events: usize,
    pub suppressed_duplicates: usize,
    pub conflict_count: usize,
    pub quarantined_identities: usize,
    pub conflicts: Vec<MergeConflict>,
    /// Every suppressed byte-identical duplicate, kept for provenance audits.
    pub duplicates: Vec<DuplicateEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateEvidence {
    pub identity: EventIdentity,
    pub adopted_origin: EventOrigin,
    pub duplicate_origin: EventOrigin,
}

#[derive(Clone, Debug)]
pub struct MergedTrace {
    pub events: Vec<TraceEvent>,
    pub report: MergeReport,
    pub anomalies: Vec<Anomaly>,
}

/// Reads and merges named collection inputs. `(source_name, reader)` pairs make
/// the provenance label explicit so callers are not forced to use a path.
pub fn merge_readers<'a, R: BufRead>(inputs: &mut [(String, R)], window_ns: u64) -> Result<MergedTrace> {
    let mut seen_names = BTreeSet::new();
    for (name, _) in inputs.iter() {
        if !seen_names.insert(name.clone()) {
            return Err(ProfError::new(ErrorKind::InvalidEvent, format!("duplicate collection source name {name:?}")));
        }
    }
    let mut collected: Vec<(String, crate::ingest::ParsedTrace)> = Vec::new();
    for (name, reader) in inputs.iter_mut() {
        let parsed = crate::ingest::parse_reader_named(reader, name)?;
        collected.push((name.clone(), parsed));
    }
    merge_parsed(collected, window_ns)
}

/// Merges already-parsed collection files. Exposed for tests and callers that
/// parse from strings.
pub fn merge_parsed(
    parsed: Vec<(String, crate::ingest::ParsedTrace)>,
    window_ns: u64,
) -> Result<MergedTrace> {
    let mut sources = Vec::new();
    let mut records: Vec<TraceEvent> = Vec::new();
    let mut input_events = 0usize;
    for (source, trace) in parsed {
        sources.push(MergeSource {
            source: source.clone(),
            events: trace.metadata.accepted_events,
            lines: trace.metadata.input_lines,
        });
        input_events = input_events.checked_add(trace.events.len())
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "merge input event overflow"))?;
        records.extend(trace.events);
    }
    sources.sort_by(|left, right| left.source.cmp(&right.source));

    // Deterministic id floor: pre-marked (re-parsed) conflicts keep their ids,
    // and every freshly discovered conflict gets an id above that floor. This
    // stays stable regardless of the order in which files are handed over.
    let preexisting_id_floor = records.iter()
        .filter_map(|event| event.conflict.as_ref().map(|marker| marker.conflict_id))
        .max()
        .unwrap_or(0);

    // Group by source-independent identity. BTreeMap makes grouping a pure
    // function of record contents: callers may hand files over in any order.
    let mut groups: BTreeMap<EventIdentity, Vec<TraceEvent>> = BTreeMap::new();
    for event in records {
        groups.entry(EventIdentity::of(&event)).or_default().push(event);
    }

    let mut report = MergeReport::default();
    let mut adopted: Vec<TraceEvent> = Vec::with_capacity(groups.len());
    let mut conflict_id = preexisting_id_floor;
    let mut quarantined_identities = 0usize;
    for (identity, mut variants) in groups {
        // Canonical payloads decide "same bytes" independently of source labels
        // and of the order records happened to arrive in.
        variants.sort_by(|left, right| {
            left.origin.cmp(&right.origin)
                .then_with(|| canonical_line(left).cmp(&canonical_line(right)))
        });
        let distinct: BTreeSet<String> = variants.iter().map(canonical_line).collect();

        // An already-marked record comes from re-parsing a previously rendered
        // merge. Re-merging must be idempotent: preserve the adopted fact and
        // its marker instead of treating the stored evidence as a new conflict.
        let preexisting_conflict = variants.iter()
            .find_map(|event| event.conflict.clone());
        if let Some(marker) = &preexisting_conflict {
            if marker.quarantines_object {
                quarantined_identities = quarantined_identities.checked_add(1)
                    .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "quarantine count overflow"))?;
            }
            let adopted_index = 0;
            let adopted_origin = variants[adopted_index].origin.clone();
            let conflict_records: Vec<ConflictVariant> = variants.iter().enumerate()
                .map(|(index, event)| ConflictVariant {
                    origin: event.origin.clone(),
                    payload: canonical_line(event),
                    adopted: index == adopted_index,
                })
                .collect();
            report.conflicts.push(MergeConflict {
                conflict_id: marker.conflict_id,
                identity: identity.clone(),
                reason: marker.reason.clone(),
                quarantines_object: marker.quarantines_object,
                variants: conflict_records,
                adopted_origin,
            });
            let mut chosen = variants.remove(adopted_index);
            for duplicate in variants {
                report.suppressed_duplicates += 1;
                report.duplicates.push(DuplicateEvidence {
                    identity: identity.clone(),
                    adopted_origin: chosen.origin.clone(),
                    duplicate_origin: duplicate.origin.clone(),
                });
                chosen.duplicate_origins.push(duplicate.origin);
            }
            chosen.duplicate_origins.sort();
            adopted.push(chosen);
            continue;
        }

        if distinct.len() == 1 {
            let mut chosen = variants.remove(0);
            for duplicate in variants {
                report.suppressed_duplicates += 1;
                report.duplicates.push(DuplicateEvidence {
                    identity: identity.clone(),
                    adopted_origin: chosen.origin.clone(),
                    duplicate_origin: duplicate.origin.clone(),
                });
                chosen.duplicate_origins.push(duplicate.origin);
            }
            chosen.duplicate_origins.sort();
            adopted.push(chosen);
            continue;
        }

        // Contradictory collection facts. Deterministically adopt the record
        // from the lexicographically smallest origin, keep every variant as
        // evidence, and stop the affected object during replay.
        conflict_id = conflict_id.checked_add(1)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "conflict id overflow"))?;
        let adopted_index = 0;
        let adopted_origin = variants[adopted_index].origin.clone();
        let quarantines_object = identity.quarantines_object();
        if quarantines_object {
            quarantined_identities = quarantined_identities.checked_add(1)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "quarantine count overflow"))?;
        }
        let reason = conflict_reason(&identity, &distinct);
        let conflict_records: Vec<ConflictVariant> = variants.iter().enumerate()
            .map(|(index, event)| ConflictVariant {
                origin: event.origin.clone(),
                payload: canonical_line(event),
                adopted: index == adopted_index,
            })
            .collect();
        report.conflicts.push(MergeConflict {
            conflict_id,
            identity: identity.clone(),
            reason: reason.clone(),
            quarantines_object,
            variants: conflict_records,
            adopted_origin: adopted_origin.clone(),
        });
        let mut chosen = variants.remove(adopted_index);
        chosen.conflict = Some(ConflictMarker {
            conflict_id,
            reason: reason.clone(),
            quarantines_object,
        });
        adopted.push(chosen);
    }

    report.sources = sources;
    report.input_events = input_events;
    report.adopted_events = adopted.len();
    report.conflict_count = report.conflicts.len();
    report.quarantined_identities = quarantined_identities;
    report.duplicates.sort_by(|left, right| {
        left.identity.cmp(&right.identity).then_with(|| left.duplicate_origin.cmp(&right.duplicate_origin))
    });

    // Global deterministic order. The tie-breakers never reference ingestion
    // order: timestamp, event kind precedence, full canonical bytes, then the
    // adopted origin. After sorting, sequences are reassigned globally so the
    // downstream single-sequence ordering keeps working.
    adopted.sort_by(|left, right| {
        left.order.timestamp.cmp(&right.order.timestamp)
            .then_with(|| left.kind.precedence().cmp(&right.kind.precedence()))
            .then_with(|| canonical_line(left).cmp(&canonical_line(right)))
            .then_with(|| left.origin.cmp(&right.origin))
    });
    for (index, event) in adopted.iter_mut().enumerate() {
        let sequence = u64::try_from(index)
            .map_err(|_| ProfError::new(ErrorKind::Arithmetic, "global event sequence overflow"))?;
        event.order.sequence = sequence;
    }

    let ordered = order_events(adopted, ReorderConfig { window_ns });
    let mut anomalies = ordered.anomalies;
    for conflict in &report.conflicts {
        let order = EventOrder::new(conflict.identity.timestamp(), 0);
        anomalies.push(Anomaly {
            kind: AnomalyKind::MergeConflict,
            order,
            pid: conflict.identity.pid(),
            tid: 0,
            address: conflict.identity.address(),
            detail: format!(
                "conflict#{} {}: {} (adopted {})",
                conflict.conflict_id, conflict.identity, conflict.reason, conflict.adopted_origin.tag()
            ),
        });
    }
    anomalies.sort_by(|left, right| {
        left.order.timestamp.cmp(&right.order.timestamp)
            .then_with(|| left.kind.to_string().cmp(&right.kind.to_string()))
            .then_with(|| left.detail.cmp(&right.detail))
    });

    Ok(MergedTrace { events: ordered.events, report, anomalies })
}

fn conflict_reason(identity: &EventIdentity, distinct: &BTreeSet<String>) -> String {
    format!(
        "{} contradictory payloads for identity {}",
        distinct.len(),
        identity
    )
}

/// Parses a single file as a one-source merge, which keeps the merge pipeline
/// (global resequencing and late-event detection) usable without changing the
/// semantics of the historical single-file entry.
pub fn merge_single(source: String, parsed: crate::ingest::ParsedTrace, window_ns: u64) -> Result<MergedTrace> {
    merge_parsed(vec![(source, parsed)], window_ns)
}

/// Renders the adopted facts with provenance comments. Comments preserve the
/// collection source, original in-file event sequence and duplicate/conflict
/// evidence alongside the canonical protocol line.
pub fn render_merged(trace: &MergedTrace) -> String {
    let mut out = String::new();
    out.push_str("# profstack merged collection\n");
    for source in &trace.report.sources {
        out.push_str(&format!("# source name={} events={} lines={}\n", escape(&source.source), source.events, source.lines));
    }
    out.push_str(&format!(
        "# summary input={} adopted={} duplicates={} conflicts={} quarantined={}\n",
        trace.report.input_events,
        trace.report.adopted_events,
        trace.report.suppressed_duplicates,
        trace.report.conflict_count,
        trace.report.quarantined_identities
    ));
    for event in &trace.events {
        out.push_str(&render_provenance_comment(event));
        out.push('\n');
        out.push_str(&canonical_line(event));
        out.push('\n');
    }
    out
}

fn render_provenance_comment(event: &TraceEvent) -> String {
    let mut parts = vec![format!("origin={}", escape(&event.origin.tag()))];
    if !event.duplicate_origins.is_empty() {
        let duplicates = event.duplicate_origins.iter()
            .map(|origin| escape(&origin.tag())).collect::<Vec<_>>().join(",");
        parts.push(format!("duplicates={duplicates}"));
    }
    if let Some(conflict) = &event.conflict {
        parts.push(format!(
            "conflict={} quarantine={} reason={}",
            conflict.conflict_id, conflict.quarantines_object, escape(&conflict.reason)
        ));
    }
    format!("# {}", parts.join(" "))
}

fn escape(value: &str) -> String {
    value.replace(' ', "\\s").replace('|', "\\p").replace('#', "\\h")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_named(name: &str, text: &str) -> (String, crate::ingest::ParsedTrace) {
        let parsed = crate::ingest::parse_reader_named(
            std::io::Cursor::new(text.as_bytes()), name).unwrap();
        (name.to_owned(), parsed)
    }

    fn two_files() -> MergedTrace {
        let left = parse_named("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api;load\nv2|FREE|1|2|20|0x10\n");
        let right = parse_named("b.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api;load\nv2|ALLOC|1|3|30|0x20|4|1|1|api;cache\n");
        merge_parsed(vec![left, right], 0).unwrap()
    }

    #[test]
    fn identical_event_is_counted_once_with_full_provenance() {
        let merged = two_files();
        assert_eq!(merged.report.input_events, 4);
        assert_eq!(merged.report.adopted_events, 3);
        assert_eq!(merged.report.suppressed_duplicates, 1);
        let allocation = merged.events.iter()
            .find(|event| EventIdentity::of(event) == EventIdentity::Allocate { pid: 1, timestamp: 10, address: 0x10 })
            .unwrap();
        assert_eq!(allocation.origin.source, "a.trace");
        assert_eq!(allocation.duplicate_origins.len(), 1);
        assert_eq!(allocation.duplicate_origins[0].source, "b.trace");
        assert_eq!(allocation.duplicate_origins[0].sequence, 0);
    }

    #[test]
    fn merge_result_is_independent_of_file_and_record_order() {
        let left = parse_named("a.trace",
            "v2|FREE|1|2|20|0x10\nv2|ALLOC|1|1|10|0x10|8|1|1|api;load\n");
        let right = parse_named("b.trace",
            "v2|ALLOC|1|3|30|0x20|4|1|1|api;cache\nv2|ALLOC|1|1|10|0x10|8|1|1|api;load\n");
        let forward = merge_parsed(vec![left.clone(), right.clone()], 0).unwrap();
        let reversed = merge_parsed(vec![right, left], 0).unwrap();
        let facts = |trace: &MergedTrace| trace.events.iter().map(canonical_line).collect::<Vec<_>>();
        assert_eq!(facts(&forward), facts(&reversed));
        assert_eq!(forward.report, reversed.report);
    }

    #[test]
    fn same_identity_different_bytes_quarantines_only_affected_object() {
        let left = parse_named("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api;load\nv2|ALLOC|1|1|11|0x20|5|1|1|api;ok\n");
        let right = parse_named("b.trace",
            "v2|ALLOC|1|1|10|0x10|16|1|1|api;load\n");
        let merged = merge_parsed(vec![left, right], 0).unwrap();
        assert_eq!(merged.report.conflict_count, 1);
        assert_eq!(merged.report.quarantined_identities, 1);
        let conflict = &merged.report.conflicts[0];
        assert_eq!(conflict.variants.len(), 2);
        assert!(conflict.variants.iter().filter(|value| value.adopted).count() == 1);
        let state = crate::lifecycle::replay(&merged.events, crate::lifecycle::ReplayConfig::default());
        let retention = crate::aggregate::aggregate_live(&state.index, u64::MAX).unwrap();
        assert_eq!(retention.summary.live_objects, 1);
        assert_eq!(retention.summary.sampled_bytes, 5);
        let poisoned = state.index.history(1, 0x10).unwrap();
        assert!(poisoned.generations[0].quarantined);
        assert!(!poisoned.generations[0].is_live_at(u64::MAX));
        assert!(state.anomalies.iter().any(|value| value.kind == AnomalyKind::MergeConflict));
    }

    #[test]
    fn conflicting_frees_quarantine_live_object_but_other_objects_keep_replaying() {
        let left = parse_named("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api;load\nv2|ALLOC|1|1|12|0x30|7|1|1|api;keep\nv2|FREE|1|2|20|0x10\n");
        let right = parse_named("b.trace",
            "v2|FREE|1|9|20|0x10\n");
        let merged = merge_parsed(vec![left, right], 0).unwrap();
        assert_eq!(merged.report.conflicts[0].identity, EventIdentity::Free { pid: 1, timestamp: 20, address: 0x10 });
        let state = crate::lifecycle::replay(&merged.events, crate::lifecycle::ReplayConfig::default());
        let retention = crate::aggregate::aggregate_live(&state.index, u64::MAX).unwrap();
        assert_eq!(retention.summary.live_objects, 1);
        assert_eq!(retention.summary.sampled_bytes, 7);
        assert!(state.index.history(1, 0x10).unwrap().generations[0].quarantined);
    }

    #[test]
    fn snapshot_conflicts_keep_evidence_without_quarantining_objects() {
        let left = parse_named("a.trace",
            "v2|ALLOC|1|1|10|0x10|8|1|1|api;load\nv2|SNAPSHOT|1|1|20|first\n");
        let right = parse_named("b.trace",
            "v2|SNAPSHOT|1|1|20|second\n");
        let merged = merge_parsed(vec![left, right], 0).unwrap();
        assert_eq!(merged.report.conflict_count, 1);
        assert_eq!(merged.report.quarantined_identities, 0);
        let state = crate::lifecycle::replay(&merged.events, crate::lifecycle::ReplayConfig::default());
        assert_eq!(crate::aggregate::aggregate_live(&state.index, u64::MAX).unwrap().summary.sampled_bytes, 8);
    }

    #[test]
    fn rendered_merged_trace_carries_origin_and_conflict_evidence() {
        let left = parse_named("a.trace", "v2|ALLOC|1|1|10|0x10|8|1|1|api;load\n");
        let right = parse_named("b.trace", "v2|ALLOC|1|1|10|0x10|9|1|1|api;load\n");
        let merged = merge_parsed(vec![left, right], 0).unwrap();
        let text = render_merged(&merged);
        assert!(text.contains("# origin=a.trace\\h0"));
        assert!(text.contains("conflict=1 quarantine=true"));
        assert!(text.contains("# source name=a.trace"));
    }
}
