use crate::model::{
    AllocationEvent, EpochEvent, EventKind, EventOrder, FreeEvent, ProtocolVersion,
    SamplingProbability, StackTrace, TraceEvent, TraceMetadata, IMPLICIT_EPOCH_ID,
};
use crate::{ErrorKind, ProfError, Result};
use super::parse_address;
use std::io::BufRead;

#[derive(Clone, Debug)]
pub struct ParsedTrace {
    pub events: Vec<TraceEvent>,
    pub metadata: TraceMetadata,
}

pub fn parse_str(input: &str) -> Result<ParsedTrace> {
    parse_reader(std::io::Cursor::new(input.as_bytes()))
}

pub fn parse_reader<R: BufRead>(reader: R) -> Result<ParsedTrace> {
    let mut events = Vec::new();
    let mut metadata = TraceMetadata::default();
    let mut sequence = 0u64;

    for (offset, raw) in reader.lines().enumerate() {
        let line_number = offset + 1;
        metadata.input_lines += 1;
        let raw = raw.map_err(ProfError::from)?;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            metadata.ignored_lines += 1;
            continue;
        }
        let event = parse_line(line, line_number, sequence)?;
        sequence = sequence.checked_add(1)
            .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "event sequence overflow"))?;
        let key = match event.protocol { ProtocolVersion::V1 => "v1", ProtocolVersion::V2 => "v2" };
        *metadata.protocol_counts.entry(key.to_owned()).or_default() += 1;
        metadata.accepted_events += 1;
        events.push(event);
    }
    Ok(ParsedTrace { events, metadata })
}

fn parse_line(line: &str, line_number: usize, sequence: u64) -> Result<TraceEvent> {
    let fields: Vec<&str> = line.split('|').collect();
    let version = fields.first().copied().unwrap_or_default();
    let result = match version {
        "v1" => parse_v1(&fields, line_number, sequence),
        "v2" => parse_v2(&fields, line_number, sequence),
        _ => Err(ProfError::new(ErrorKind::Parse, format!("unsupported protocol version {version:?}"))),
    };
    result.map_err(|error| if error.line.is_some() { error } else { error.at_line(line_number) })
}

fn parse_v2(fields: &[&str], line_number: usize, sequence: u64) -> Result<TraceEvent> {
    let op = required(fields, 1, "operation")?;
    match op {
        "ALLOC" => {
            require_len(fields, 10, "v2 allocation")?;
            let timestamp = number(fields, 4, "timestamp")?;
            let probability = SamplingProbability::new(
                number(fields, 7, "sampling numerator")?,
                number(fields, 8, "sampling denominator")?,
            )?;
            Ok(TraceEvent {
                order: EventOrder::new(timestamp, sequence),
                kind: EventKind::Allocate(AllocationEvent {
                    pid: number(fields, 2, "pid")?,
                    tid: number(fields, 3, "tid")?,
                    address: parse_address(required(fields, 5, "address")?)?,
                    size: positive(fields, 6, "size")?,
                    probability,
                    stack: StackTrace::parse(required(fields, 9, "stack")?),
                }),
                source_line: line_number,
                protocol: ProtocolVersion::V2,
            })
        }
        "FREE" => {
            require_len(fields, 6, "v2 free")?;
            Ok(TraceEvent {
                order: EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                kind: EventKind::Free(FreeEvent {
                    pid: number(fields, 2, "pid")?,
                    tid: number(fields, 3, "tid")?,
                    address: parse_address(required(fields, 5, "address")?)?,
                }),
                source_line: line_number,
                protocol: ProtocolVersion::V2,
            })
        }
        "SNAPSHOT" => {
            require_len(fields, 6, "v2 snapshot")?;
            Ok(TraceEvent {
                order: EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                kind: EventKind::Snapshot {
                    pid: number(fields, 2, "pid")?, tid: number(fields, 3, "tid")?,
                    label: required(fields, 5, "label")?.to_owned(),
                },
                source_line: line_number,
                protocol: ProtocolVersion::V2,
            })
        }
        "GAP" => {
            require_len(fields, 7, "v2 gap")?;
            Ok(TraceEvent {
                order: EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                kind: EventKind::Gap {
                    pid: number(fields, 2, "pid")?, tid: number(fields, 3, "tid")?,
                    lost: positive(fields, 5, "lost event count")?,
                    reason: required(fields, 6, "gap reason")?.to_owned(),
                },
                source_line: line_number,
                protocol: ProtocolVersion::V2,
            })
        }
        "EPOCH" => {
            require_len(fields, 9, "v2 epoch")?;
            let epoch: u64 = positive(fields, 5, "epoch id")?;
            if epoch == IMPLICIT_EPOCH_ID {
                return Err(ProfError::new(ErrorKind::InvalidEvent,
                    "epoch id zero is reserved for the implicit epoch"));
            }
            let probability = SamplingProbability::new(
                number(fields, 6, "sampling numerator")?,
                number(fields, 7, "sampling denominator")?,
            )?;
            Ok(TraceEvent {
                order: EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                kind: EventKind::Epoch(EpochEvent {
                    pid: number(fields, 2, "pid")?,
                    tid: number(fields, 3, "tid")?,
                    epoch,
                    probability,
                    reason: required(fields, 8, "epoch reason")?.to_owned(),
                }),
                source_line: line_number,
                protocol: ProtocolVersion::V2,
            })
        }
        _ => Err(ProfError::new(ErrorKind::Parse, format!("unknown v2 operation {op:?}"))),
    }
}

fn parse_v1(fields: &[&str], line_number: usize, sequence: u64) -> Result<TraceEvent> {
    let op = required(fields, 1, "operation")?;
    match op {
        "A" => {
            require_len(fields, 9, "v1 allocation")?;
            let sample_rate: u64 = positive(fields, 7, "sample rate")?;
            Ok(TraceEvent {
                order: EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                kind: EventKind::Allocate(AllocationEvent {
                    pid: number(fields, 2, "pid")?,
                    tid: number(fields, 3, "tid")?,
                    address: parse_address(required(fields, 5, "address")?)?,
                    size: positive(fields, 6, "size")?,
                    probability: SamplingProbability::new(1, sample_rate)?,
                    stack: StackTrace::parse(required(fields, 8, "stack")?),
                }),
                source_line: line_number,
                protocol: ProtocolVersion::V1,
            })
        }
        "F" => {
            require_len(fields, 6, "v1 free")?;
            Ok(TraceEvent {
                order: EventOrder::new(number(fields, 4, "timestamp")?, sequence),
                kind: EventKind::Free(FreeEvent {
                    pid: number(fields, 2, "pid")?, tid: number(fields, 3, "tid")?,
                    address: parse_address(required(fields, 5, "address")?)?,
                }),
                source_line: line_number,
                protocol: ProtocolVersion::V1,
            })
        }
        _ => Err(ProfError::new(ErrorKind::Parse, format!("unknown v1 operation {op:?}"))),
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
    fn parses_epoch_declarations() {
        let parsed = parse_str("v2|EPOCH|1|2|10|3|1|4|rate-switch\n").unwrap();
        match &parsed.events[0].kind {
            EventKind::Epoch(epoch) => {
                assert_eq!(epoch.pid, 1);
                assert_eq!(epoch.tid, 2);
                assert_eq!(epoch.epoch, 3);
                assert_eq!(epoch.probability.numerator(), 1);
                assert_eq!(epoch.probability.denominator(), 4);
                assert_eq!(epoch.reason, "rate-switch");
            }
            other => panic!("expected epoch event, got {other:?}"),
        }
    }

    #[test]
    fn rejects_reserved_implicit_epoch_id() {
        let error = parse_str("v2|EPOCH|1|1|1|0|1|4|x").unwrap_err();
        assert_eq!(error.line, Some(1));
    }

    #[test]
    fn rejects_malformed_epoch_field_count() {
        let error = parse_str("v2|EPOCH|1|1|1|2|1|4").unwrap_err();
        assert_eq!(error.line, Some(1));
    }
}

