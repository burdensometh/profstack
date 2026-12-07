use crate::model::{
    AllocationEvent, EventKind, EventOrder, FreeEvent, ProtocolVersion, SamplingProbability,
    StackTrace, TraceEvent, TraceMetadata,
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
    let mut parser = StreamParser::new(reader);
    let mut events = Vec::new();
    while let Some(event) = parser.next_event()? {
        events.push(event);
    }
    let metadata = parser.metadata().clone();
    Ok(ParsedTrace { events, metadata })
}

/// Incremental line parser. It yields exactly the same events, sequence numbers and
/// metadata accounting as `parse_reader`, but never holds more than one line at a time.
/// This is what the bounded reorder path consumes so ingest itself is streaming.
pub struct StreamParser<R: BufRead> {
    lines: std::io::Lines<R>,
    line_number: usize,
    sequence: u64,
    metadata: TraceMetadata,
    finished: bool,
}

impl<R: BufRead> StreamParser<R> {
    pub fn new(reader: R) -> Self {
        Self {
            lines: reader.lines(),
            line_number: 0,
            sequence: 0,
            metadata: TraceMetadata::default(),
            finished: false,
        }
    }

    pub fn next_event(&mut self) -> Result<Option<TraceEvent>> {
        if self.finished {
            return Ok(None);
        }
        loop {
            let raw = match self.lines.next() {
                Some(Ok(raw)) => raw,
                Some(Err(error)) => return Err(ProfError::from(error)),
                None => {
                    self.finished = true;
                    return Ok(None);
                }
            };
            self.line_number += 1;
            self.metadata.input_lines += 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                self.metadata.ignored_lines += 1;
                continue;
            }
            let event = parse_line(line, self.line_number, self.sequence)?;
            self.sequence = self.sequence.checked_add(1)
                .ok_or_else(|| ProfError::new(ErrorKind::Arithmetic, "event sequence overflow"))?;
            let key = match event.protocol { ProtocolVersion::V1 => "v1", ProtocolVersion::V2 => "v2" };
            *self.metadata.protocol_counts.entry(key.to_owned()).or_default() += 1;
            self.metadata.accepted_events += 1;
            return Ok(Some(event));
        }
    }

    pub fn metadata(&self) -> &TraceMetadata {
        &self.metadata
    }

    pub fn line_number(&self) -> usize {
        self.line_number
    }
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
}

