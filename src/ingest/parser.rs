use crate::model::{
    AllocationEvent, ConflictMarker, EventKind, EventOrder, EventOrigin, FreeEvent,
    ProtocolVersion, SamplingProbability, StackTrace, TraceEvent, TraceMetadata,
};
use crate::{ErrorKind, ProfError, Result};
use super::parse_address;
use std::io::BufRead;

#[derive(Clone, Debug, Default)]
struct PendingProvenance {
    origin: Option<EventOrigin>,
    duplicates: Vec<EventOrigin>,
    conflict: Option<ConflictMarker>,
}

#[derive(Clone, Debug)]
pub struct ParsedTrace {
    pub events: Vec<TraceEvent>,
    pub metadata: TraceMetadata,
}

pub fn parse_str(input: &str) -> Result<ParsedTrace> {
    parse_reader(std::io::Cursor::new(input.as_bytes()))
}

pub fn parse_reader<R: BufRead>(reader: R) -> Result<ParsedTrace> {
    parse_reader_named(reader, "trace")
}

/// Parses one collection file. `source` labels every event's provenance; the
/// parser's own event index is preserved as the origin sequence even though
/// the merge entry may renumber events globally afterwards.
///
/// Provenance comments emitted by the merge entry (`# origin=... duplicates=...
/// conflict=...`) are honored so a merged stream keeps its quarantine and
/// duplicate evidence across a write/re-parse round trip. Any other comment is
/// ignored as before.
pub fn parse_reader_named<R: BufRead>(reader: R, source: &str) -> Result<ParsedTrace> {
    let mut events = Vec::new();
    let mut metadata = TraceMetadata::default();
    let mut sequence = 0u64;
    let mut pending = PendingProvenance::default();

    for (offset, raw) in reader.lines().enumerate() {
        let line_number = offset + 1;
        metadata.input_lines += 1;
        let raw = raw.map_err(ProfError::from)?;
        let line = raw.trim();
        if line.is_empty() {
            metadata.ignored_lines += 1;
            continue;
        }
        if line.starts_with('#') {
            metadata.ignored_lines += 1;
            if let Some(parsed) = parse_provenance_comment(line) {
                pending = parsed;
            }
            continue;
        }
        let origin = pending.origin.take().unwrap_or_else(|| EventOrigin::new(source, sequence, line_number));
        let mut event = parse_line(line, origin)?;
        // A restored origin stores no original line in the comment; record the
        // line the event occupies in this stream instead of leaving it at zero.
        event.origin.line = line_number;
        event.duplicate_origins = std::mem::take(&mut pending.duplicates);
        event.conflict = pending.conflict.take();
        pending = PendingProvenance::default();
        sequence = sequence.checked_add(1)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "event sequence overflow"))?;
        let key = match event.protocol { ProtocolVersion::V1 => "v1", ProtocolVersion::V2 => "v2" };
        *metadata.protocol_counts.entry(key.to_owned()).or_default() += 1;
        metadata.accepted_events += 1;
        events.push(event);
    }
    Ok(ParsedTrace { events, metadata })
}

/// Parses `# origin=name\hseq duplicates=a\h0,b\h1 conflict=id quarantine=bool reason=...`.
/// Returns None for ordinary comments so unknown `#` lines stay ignored.
fn parse_provenance_comment(line: &str) -> Option<PendingProvenance> {
    let body = line.strip_prefix('#')?.trim();
    let mut tokens = body.split_whitespace();
    let first = tokens.next()?;
    let origin_tag = first.strip_prefix("origin=")?;
    let mut provenance = PendingProvenance::default();
    provenance.origin = Some(parse_origin_tag(origin_tag)?);
    for token in tokens {
        if let Some(value) = token.strip_prefix("duplicates=") {
            provenance.duplicates = value.split(',').filter_map(parse_origin_tag).collect();
        } else if let Some(value) = token.strip_prefix("conflict=") {
            let conflict_id = value.parse().ok()?;
            provenance.conflict = Some(ConflictMarker {
                conflict_id,
                reason: String::new(),
                quarantines_object: false,
            });
        } else if let Some(value) = token.strip_prefix("quarantine=") {
            let marker = provenance.conflict.as_mut()?;
            marker.quarantines_object = value == "true";
        } else if let Some(value) = token.strip_prefix("reason=") {
            let marker = provenance.conflict.as_mut()?;
            marker.reason = unescape(value);
        }
    }
    Some(provenance)
}

/// Parses `file\hname\hsequence` where `#` is escaped as `\h` inside comments.
/// The separator is the last escaped hash, so file names containing a literal
/// `\h` round trip exactly like the merge renderer wrote them.
fn parse_origin_tag(raw: &str) -> Option<EventOrigin> {
    let (source, sequence) = raw.rsplit_once("\\h")?;
    Some(EventOrigin::new(unescape(source), sequence.parse().ok()?, 0))
}

fn unescape(value: &str) -> String {
    value.replace("\\s", " ").replace("\\p", "|").replace("\\h", "#")
}

fn parse_line(line: &str, origin: EventOrigin) -> Result<TraceEvent> {
    let line_number = origin.line;
    let fields: Vec<&str> = line.split('|').collect();
    let version = fields.first().copied().unwrap_or_default();
    let result = match version {
        "v1" => parse_v1(&fields, origin.clone()),
        "v2" => parse_v2(&fields, origin.clone()),
        _ => Err(ProfError::new(ErrorKind::Parse, format!("unsupported protocol version {version:?}"))),
    };
    result.map_err(|error| if error.line.is_some() { error } else { error.at_line(line_number) })
}

fn event(origin: EventOrigin, order: EventOrder, kind: EventKind, protocol: ProtocolVersion) -> TraceEvent {
    let source_line = origin.line;
    TraceEvent {
        order, kind, source_line, protocol, origin,
        duplicate_origins: Vec::new(), conflict: None,
    }
}

fn parse_v2(fields: &[&str], origin: EventOrigin) -> Result<TraceEvent> {
    let line_number = origin.line;
    let sequence = origin.sequence;
    let op = required(fields, 1, "operation")?;
    match op {
        "ALLOC" => {
            require_len(fields, 10, "v2 allocation")?;
            let timestamp = number(fields, 4, "timestamp")?;
            let probability = SamplingProbability::new(
                number(fields, 7, "sampling numerator")?,
                number(fields, 8, "sampling denominator")?,
            )?;
            Ok(event(
                origin,
                EventOrder::new(timestamp, sequence),
                EventKind::Allocate(AllocationEvent {
                    pid: number(fields, 2, "pid")?,
                    tid: number(fields, 3, "tid")?,
                    address: parse_address(required(fields, 5, "address")?)?,
                    size: positive(fields, 6, "size")?,
                    probability,
                    stack: StackTrace::parse(required(fields, 9, "stack")?),
                }),
                ProtocolVersion::V2,
            ))
        }
        "FREE" => {
            require_len(fields, 6, "v2 free")?;
            Ok(event(
                origin,
                EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                EventKind::Free(FreeEvent {
                    pid: number(fields, 2, "pid")?,
                    tid: number(fields, 3, "tid")?,
                    address: parse_address(required(fields, 5, "address")?)?,
                }),
                ProtocolVersion::V2,
            ))
        }
        "SNAPSHOT" => {
            require_len(fields, 6, "v2 snapshot")?;
            Ok(event(
                origin,
                EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                EventKind::Snapshot {
                    pid: number(fields, 2, "pid")?, tid: number(fields, 3, "tid")?,
                    label: required(fields, 5, "label")?.to_owned(),
                },
                ProtocolVersion::V2,
            ))
        }
        "GAP" => {
            require_len(fields, 7, "v2 gap")?;
            Ok(event(
                origin,
                EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                EventKind::Gap {
                    pid: number(fields, 2, "pid")?, tid: number(fields, 3, "tid")?,
                    lost: positive(fields, 5, "lost event count")?,
                    reason: required(fields, 6, "gap reason")?.to_owned(),
                },
                ProtocolVersion::V2,
            ))
        }
        _ => Err(ProfError::new(ErrorKind::Parse, format!("unknown v2 operation {op:?}")).at_line(line_number)),
    }
}

fn parse_v1(fields: &[&str], origin: EventOrigin) -> Result<TraceEvent> {
    let line_number = origin.line;
    let sequence = origin.sequence;
    let op = required(fields, 1, "operation")?;
    match op {
        "A" => {
            require_len(fields, 9, "v1 allocation")?;
            let sample_rate: u64 = positive(fields, 7, "sample rate")?;
            Ok(event(
                origin,
                EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                EventKind::Allocate(AllocationEvent {
                    pid: number(fields, 2, "pid")?,
                    tid: number(fields, 3, "tid")?,
                    address: parse_address(required(fields, 5, "address")?)?,
                    size: positive(fields, 6, "size")?,
                    probability: SamplingProbability::new(1, sample_rate)?,
                    stack: StackTrace::parse(required(fields, 8, "stack")?),
                }),
                ProtocolVersion::V1,
            ))
        }
        "F" => {
            require_len(fields, 6, "v1 free")?;
            Ok(event(
                origin,
                EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                EventKind::Free(FreeEvent {
                    pid: number(fields, 2, "pid")?, tid: number(fields, 3, "tid")?,
                    address: parse_address(required(fields, 5, "address")?)?,
                }),
                ProtocolVersion::V1,
            ))
        }
        _ => Err(ProfError::new(ErrorKind::Parse, format!("unknown v1 operation {op:?}")).at_line(line_number)),
    }
}

fn required<'a>(fields: &'a [&str], index: usize, label: &str) -> Result<&'a str> {
    let value = fields.get(index).copied().unwrap_or_default();
    if value.is_empty() {
        Err(ProfError::new(ErrorKind::Parse, format!("missing {label}")))
    } else {
        Ok(value)
    }
}

fn require_len(fields: &[&str], expected: usize, label: &str) -> Result<()> {
    if fields.len() != expected {
        return Err(ProfError::new(ErrorKind::Parse, format!("{label} expects {expected} fields, got {}", fields.len())));
    }
    Ok(())
}

fn number<T: std::str::FromStr>(fields: &[&str], index: usize, label: &str) -> Result<T> {
    required(fields, index, label)?.parse::<T>()
        .map_err(|_| ProfError::new(ErrorKind::Parse, format!("invalid {label}")))
}

fn positive<T>(fields: &[&str], index: usize, label: &str) -> Result<T>
where T: std::str::FromStr + Default + PartialEq,
{
    let value: T = number(fields, index, label)?;
    if value == T::default() {
        Err(ProfError::new(ErrorKind::InvalidEvent, format!("{label} must be positive")))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_protocols_with_same_weight() {
        let trace = parse_str("v1|A|1|2|10|0x10|8|4|a;b\nv2|ALLOC|1|2|11|0x20|8|1|4|a;b\n").unwrap();
        let weights: Vec<_> = trace.events.iter().map(|event| match &event.kind {
            EventKind::Allocate(alloc) => alloc.probability.inverse_weight().to_string(),
            _ => unreachable!(),
        }).collect();
        assert_eq!(weights, vec!["4", "4"]);
    }

    #[test]
    fn rejects_zero_size() {
        let error = parse_str("v2|ALLOC|1|1|1|1|0|1|1|x").unwrap_err();
        assert_eq!(error.line, Some(1));
    }

    #[test]
    fn origin_keeps_source_and_original_sequence() {
        let trace = parse_reader_named(std::io::Cursor::new(
            "v2|FREE|1|1|20|1\n# note\nv2|FREE|1|1|10|2\n".as_bytes()), "collector-a.trace").unwrap();
        assert_eq!(trace.events.len(), 2);
        assert_eq!(trace.events[0].origin.source, "collector-a.trace");
        assert_eq!(trace.events[0].origin.sequence, 0);
        assert_eq!(trace.events[0].origin.line, 1);
        assert_eq!(trace.events[1].origin.sequence, 1);
        assert_eq!(trace.events[1].origin.line, 3);
    }

    #[test]
    fn provenance_comment_restores_duplicates_and_quarantine() {
        let text = "# origin=collector-a.trace\\h0 duplicates=collector-b.trace\\h0\n\
                    v2|ALLOC|1|1|10|0x10|8|1|1|api\n\
                    # origin=collector-a.trace\\h1 conflict=7 quarantine=true reason=conflicting\\sbytes\n\
                    v2|ALLOC|1|1|20|0x20|4|1|1|api\n";
        let trace = parse_reader_named(std::io::Cursor::new(text.as_bytes()), "merged.trace").unwrap();
        assert_eq!(trace.events.len(), 2);
        let first = &trace.events[0];
        assert_eq!(first.origin.source, "collector-a.trace");
        assert_eq!(first.origin.sequence, 0);
        assert_eq!(first.duplicate_origins.len(), 1);
        assert_eq!(first.duplicate_origins[0].source, "collector-b.trace");
        assert!(first.conflict.is_none());
        let second = &trace.events[1];
        let marker = second.conflict.as_ref().unwrap();
        assert_eq!(marker.conflict_id, 7);
        assert!(marker.quarantines_object);
        assert_eq!(marker.reason, "conflicting bytes");
        assert!(second.is_quarantined());
    }

    #[test]
    fn ordinary_comments_are_ignored_and_do_not_attach_provenance() {
        let trace = parse_str("# just a note\nv2|FREE|1|1|10|1\n").unwrap();
        assert_eq!(trace.events.len(), 1);
        assert!(trace.events[0].conflict.is_none());
        assert!(trace.events[0].duplicate_origins.is_empty());
        assert_eq!(trace.events[0].origin.source, "trace");
    }
}
