//! The commit-point record: one atomic bundle of
//!
//! 1. the **consumed event position** (cursor into the ordered trace, chunk
//!    identity, last event order, and a fingerprint of the whole stream);
//! 2. the **address-generation state** (the full [`LifecycleIndex`] with every
//!    generation, closure and release);
//! 3. the **exact aggregate values** (integer sampled bytes and normalized
//!    rational estimated bytes accumulated over the consumed allocations).
//!
//! The whole record is checksummed and, on load, the aggregate values are
//! recomputed from the restored generation state and compared, so the three
//! bindings cannot disagree.

use super::codec::{crc32_iso, ByteReader, ByteWriter, Fnv1a64};
use super::error::{CheckpointError, CheckpointResult};
use crate::ingest::canonical_line;
use crate::lifecycle::{AddressHistory, LifecycleIndex, ReplayConfig, ReplayResult, ReplayStats};
use crate::model::{
    Anomaly, AnomalyKind, ClosureReason, EventOrder, ObjectId, ObjectLifetime, ProcessId,
    TraceEvent,
};
use crate::model::{Fraction, SamplingProbability, StackTrace};
use std::path::Path;

/// Magic prefix `PSCK` ("ProfStack Checkpoint").
pub const CHECKPOINT_MAGIC: &[u8; 4] = b"PSCK";
/// Checkpoint format version produced and understood by this build.
pub const CHECKPOINT_FORMAT_VERSION: u16 = 1;
/// Fixed file header size: magic(4) + version(2) + flags(2) + body_len(8) + crc(4).
pub const CHECKPOINT_HEADER_LEN: usize = 20;

/// Deterministic 64-bit fingerprint of the ordered event stream a checkpoint
/// was built from. The runner recomputes it for the events it was given and
/// refuses to resume a checkpoint bound to a different stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TraceFingerprint(pub u64);

impl TraceFingerprint {
    pub fn of_events(events: &[TraceEvent]) -> Self {
        let mut hasher = Fnv1a64::new();
        hasher.write_u64(events.len() as u64);
        for event in events {
            // Bind both the stable sort key and the canonical protocol line so
            // reordering, duplicate timestamps or content edits change the hash.
            hasher.write_u64(event.order.timestamp);
            hasher.write_u64(event.order.sequence);
            hasher.write_str(&canonical_line(event));
            hasher.write_u8(b'\n');
        }
        Self(hasher.finish())
    }

    pub fn as_u64(self) -> u64 {
        self.0
    }
}

/// Exact aggregate values bound to a commit point.
///
/// Byte totals are exact: sampled bytes are integer sums of allocation sizes,
/// estimated bytes are sums of the exact rational weight
/// `size * denominator / numerator` (no floating point).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExactAggregates {
    /// Number of ordered events already consumed (equals the position cursor).
    pub consumed_events: u64,
    /// Number of ALLOC events consumed.
    pub allocations: u64,
    /// Number of FREE events consumed.
    pub frees: u64,
    /// Number of SNAPSHOT events consumed.
    pub snapshots: u64,
    /// Number of GAP events consumed.
    pub gaps: u64,
    /// Exact sum of allocation sizes over every opened generation.
    pub sampled_bytes: u128,
    /// Exact rational weighted byte sum over every opened generation.
    pub estimated_bytes: Fraction,
}

impl ExactAggregates {
    /// Add one allocation event's exact contribution.
    pub fn add_allocation(
        &mut self,
        size: u64,
        probability: SamplingProbability,
    ) -> CheckpointResult<()> {
        self.allocations = self
            .allocations
            .checked_add(1)
            .ok_or_else(|| CheckpointError::Arithmetic("allocation count overflow".to_owned()))?;
        self.sampled_bytes = self
            .sampled_bytes
            .checked_add(u128::from(size))
            .ok_or_else(|| CheckpointError::Arithmetic("sampled aggregate overflow".to_owned()))?;
        let weighted = probability
            .inverse_weight()
            .checked_mul_u64(size)
            .map_err(|error| CheckpointError::Arithmetic(error.message))?;
        self.estimated_bytes = self
            .estimated_bytes
            .checked_add(weighted)
            .map_err(|error| CheckpointError::Arithmetic(error.message))?;
        Ok(())
    }

    /// Synchronize event counters from the replay stats and the cursor.
    pub fn sync_counts(&mut self, cursor: usize, stats: &ReplayStats) {
        self.consumed_events = cursor as u64;
        self.allocations = stats.allocations as u64;
        self.frees = stats.frees as u64;
        self.snapshots = stats.snapshots as u64;
        self.gaps = stats.gaps as u64;
    }

    /// Recompute the byte totals directly from a restored generation index.
    /// Used to verify that the aggregate values stored in the commit record
    /// are exactly the aggregates of the bound address-generation state.
    pub fn from_index(
        index: &LifecycleIndex,
        cursor: usize,
        stats: &ReplayStats,
    ) -> CheckpointResult<Self> {
        let mut aggregates = Self {
            consumed_events: cursor as u64,
            allocations: stats.allocations as u64,
            frees: stats.frees as u64,
            snapshots: stats.snapshots as u64,
            gaps: stats.gaps as u64,
            ..Self::default()
        };
        for lifetime in index.iter() {
            aggregates.sampled_bytes = aggregates
                .sampled_bytes
                .checked_add(u128::from(lifetime.size))
                .ok_or_else(|| {
                    CheckpointError::Arithmetic("sampled aggregate overflow".to_owned())
                })?;
            let weighted = lifetime
                .weighted_bytes()
                .map_err(|error| CheckpointError::Arithmetic(error.message))?;
            aggregates.estimated_bytes = aggregates
                .estimated_bytes
                .checked_add(weighted)
                .map_err(|error| CheckpointError::Arithmetic(error.message))?;
        }
        Ok(aggregates)
    }
}

/// The consumed-event position bound to a commit point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitPosition {
    /// Number of ordered events consumed; the next event is `events[cursor]`.
    pub cursor: usize,
    /// Total length of the ordered event slice.
    pub total_events: usize,
    /// Chunk size used to define commit boundaries.
    pub chunk_size: usize,
    /// Zero-based id of the chunk whose commit this is (`None` at cursor 0).
    pub chunk_id: Option<u64>,
    /// Number of chunks committed so far.
    pub chunks_committed: u64,
    /// Timestamp of the last consumed event, for diagnostics.
    pub last_timestamp: Option<u64>,
    /// Original parse sequence of the last consumed event.
    pub last_sequence: Option<u64>,
    /// Fingerprint of the complete ordered event stream.
    pub fingerprint: TraceFingerprint,
}

/// The complete recoverable commit record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub version: u16,
    pub position: CommitPosition,
    pub config: ReplayConfig,
    /// Full replay state: address generations, anomalies, snapshot markers, stats.
    pub result: ReplayResult,
    /// Exact aggregate values bound to `position` and `result.index`.
    pub aggregates: ExactAggregates,
}

impl Checkpoint {
    /// Build and validate a commit record at `cursor` consumed events.
    #[allow(clippy::too_many_arguments)]
    pub fn commit(
        events: &[TraceEvent],
        config: ReplayConfig,
        chunk_size: usize,
        chunk_id: Option<u64>,
        result: ReplayResult,
        mut aggregates: ExactAggregates,
    ) -> CheckpointResult<Self> {
        let cursor = aggregates.consumed_events as usize;
        if cursor > events.len() {
            return Err(CheckpointError::CursorOutOfRange {
                cursor,
                total: events.len(),
            });
        }
        aggregates.sync_counts(cursor, &result.stats);
        let (last_timestamp, last_sequence) = if cursor > 0 {
            let last = &events[cursor - 1].order;
            (Some(last.timestamp), Some(last.sequence))
        } else {
            (None, None)
        };
        let position = CommitPosition {
            cursor,
            total_events: events.len(),
            chunk_size,
            chunk_id,
            chunks_committed: chunk_id.map_or(0, |id| id + 1),
            last_timestamp,
            last_sequence,
            fingerprint: TraceFingerprint::of_events(events),
        };
        let checkpoint = Self {
            version: CHECKPOINT_FORMAT_VERSION,
            position,
            config,
            result,
            aggregates,
        };
        checkpoint.verify_binding()?;
        Ok(checkpoint)
    }

    /// Validate the internal three-way binding (position ↔ generation state ↔
    /// exact aggregates) and basic record invariants.
    pub fn verify_binding(&self) -> CheckpointResult<()> {
        if self.version != CHECKPOINT_FORMAT_VERSION {
            return Err(CheckpointError::UnsupportedVersion(self.version));
        }
        let position = &self.position;
        if position.cursor > position.total_events {
            return Err(CheckpointError::CursorOutOfRange {
                cursor: position.cursor,
                total: position.total_events,
            });
        }
        if position.total_events != 0 && position.chunk_size == 0 {
            return Err(CheckpointError::InvalidRecord(
                "chunk size must be positive".to_owned(),
            ));
        }
        // Every ALLOC event appends exactly one generation, so the generation
        // count must equal the allocation counter.
        if self.result.stats.allocations != self.result.index.len() {
            return Err(CheckpointError::InvalidRecord(format!(
                "allocation stats {} disagree with {} address generations",
                self.result.stats.allocations,
                self.result.index.len()
            )));
        }
        if self.aggregates.allocations != self.result.stats.allocations as u64 {
            return Err(CheckpointError::InvalidRecord(
                "aggregate allocation count disagrees with replay stats".to_owned(),
            ));
        }
        if self.aggregates.consumed_events as usize != position.cursor {
            return Err(CheckpointError::InvalidRecord(
                "aggregate consumed count disagrees with position cursor".to_owned(),
            ));
        }
        let recomputed =
            ExactAggregates::from_index(&self.result.index, position.cursor, &self.result.stats)?;
        if recomputed.sampled_bytes != self.aggregates.sampled_bytes
            || recomputed.estimated_bytes != self.aggregates.estimated_bytes
        {
            return Err(CheckpointError::InvalidRecord(
                "stored exact aggregates do not match the address-generation state".to_owned(),
            ));
        }
        Ok(())
    }

    /// Encode just the record body (the file framing adds length + CRC).
    pub fn encode_body(&self) -> Vec<u8> {
        let mut writer = ByteWriter::new();
        writer.write_u16(self.version);
        encode_position(&mut writer, &self.position);
        writer.write_bool(self.config.cutoff.is_some());
        if let Some(cutoff) = self.config.cutoff {
            writer.write_u64(cutoff);
        }
        writer.write_bool(self.config.keep_future_events);
        encode_result(&mut writer, &self.result);
        encode_aggregates(&mut writer, &self.aggregates);
        writer.finish()
    }

    /// Decode and validate a record body.
    pub fn decode_body(body: &[u8]) -> CheckpointResult<Self> {
        let mut reader = ByteReader::new(body);
        let version = reader.read_u16()?;
        if version != CHECKPOINT_FORMAT_VERSION {
            return Err(CheckpointError::UnsupportedVersion(version));
        }
        let position = decode_position(&mut reader)?;
        let cutoff = if reader.read_bool()? {
            Some(reader.read_u64()?)
        } else {
            None
        };
        let keep_future_events = reader.read_bool()?;
        let config = ReplayConfig {
            cutoff,
            keep_future_events,
        };
        let result = decode_result(&mut reader)?;
        let aggregates = decode_aggregates(&mut reader)?;
        reader.finish()?;
        let checkpoint = Self {
            version,
            position,
            config,
            result,
            aggregates,
        };
        checkpoint.verify_binding()?;
        Ok(checkpoint)
    }

    /// Encode the complete on-disk file: fixed header + length-prefixed body
    /// + CRC-32 of the body.
    pub fn encode_file(&self) -> Vec<u8> {
        let body = self.encode_body();
        let crc = crc32_iso(&body);
        let mut file = Vec::with_capacity(CHECKPOINT_HEADER_LEN + body.len());
        file.extend_from_slice(CHECKPOINT_MAGIC);
        file.extend_from_slice(&CHECKPOINT_FORMAT_VERSION.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes()); // flags
        file.extend_from_slice(&(body.len() as u64).to_le_bytes());
        file.extend_from_slice(&crc.to_le_bytes());
        file.extend_from_slice(&body);
        file
    }

    /// Decode a complete checkpoint file. Any truncation, length mismatch,
    /// checksum failure or decode error is returned as [`CheckpointError`];
    /// a half-written file can therefore never be restored.
    pub fn decode_file(bytes: &[u8]) -> CheckpointResult<Self> {
        if bytes.len() < CHECKPOINT_HEADER_LEN {
            return Err(CheckpointError::Truncated {
                what: "checkpoint header",
            });
        }
        if &bytes[0..4] != CHECKPOINT_MAGIC {
            return Err(CheckpointError::BadMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != CHECKPOINT_FORMAT_VERSION {
            return Err(CheckpointError::UnsupportedVersion(version));
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if flags != 0 {
            return Err(CheckpointError::BadFlags(flags));
        }
        let body_len = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let stored_crc = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let expected_len = usize::try_from(body_len)
            .map_err(|_| CheckpointError::LengthMismatch {
                expected: body_len,
                actual: bytes.len(),
            })?
            .checked_add(CHECKPOINT_HEADER_LEN)
            .ok_or(CheckpointError::LengthMismatch {
                expected: body_len,
                actual: bytes.len(),
            })?;
        if bytes.len() != expected_len {
            // Covers both a half-written body (file shorter) and trailing data.
            return Err(CheckpointError::LengthMismatch {
                expected: body_len,
                actual: bytes.len(),
            });
        }
        let body = &bytes[CHECKPOINT_HEADER_LEN..];
        if crc32_iso(body) != stored_crc {
            return Err(CheckpointError::ChecksumMismatch);
        }
        Self::decode_body(body)
    }

    /// Convenience: read and validate a checkpoint file from disk.
    pub fn read_path(path: impl AsRef<Path>) -> CheckpointResult<Self> {
        let bytes = std::fs::read(path.as_ref())?;
        Self::decode_file(&bytes)
    }
}

// ---------------------------------------------------------------------------
// Model codec
// ---------------------------------------------------------------------------

fn encode_order(writer: &mut ByteWriter, order: &EventOrder) {
    writer.write_u64(order.timestamp);
    writer.write_u64(order.sequence);
}

fn decode_order(reader: &mut ByteReader) -> CheckpointResult<EventOrder> {
    Ok(EventOrder::new(reader.read_u64()?, reader.read_u64()?))
}

fn encode_stack(writer: &mut ByteWriter, stack: &StackTrace) {
    writer.write_usize(stack.frames().len());
    for frame in stack.frames() {
        writer.write_str(frame);
    }
}

fn decode_stack(reader: &mut ByteReader) -> CheckpointResult<StackTrace> {
    let len = reader.read_usize()?;
    let mut frames = Vec::with_capacity(len.min(1 << 20));
    for _ in 0..len {
        frames.push(reader.read_string()?);
    }
    Ok(StackTrace::new(frames))
}

fn closure_tag(reason: ClosureReason) -> u8 {
    match reason {
        ClosureReason::Live => 0,
        ClosureReason::Freed => 1,
        ClosureReason::Overwritten => 2,
    }
}

fn decode_closure(tag: u8) -> CheckpointResult<ClosureReason> {
    match tag {
        0 => Ok(ClosureReason::Live),
        1 => Ok(ClosureReason::Freed),
        2 => Ok(ClosureReason::Overwritten),
        other => Err(CheckpointError::Decode(format!(
            "invalid closure tag {other}"
        ))),
    }
}

fn encode_lifetime(writer: &mut ByteWriter, lifetime: &ObjectLifetime) {
    writer.write_u32(lifetime.id.pid);
    writer.write_u64(lifetime.id.address);
    writer.write_u64(lifetime.id.generation);
    encode_order(writer, &lifetime.allocation);
    writer.write_u32(lifetime.allocation_tid);
    writer.write_u64(lifetime.size);
    writer.write_u64(lifetime.probability.numerator());
    writer.write_u64(lifetime.probability.denominator());
    encode_stack(writer, &lifetime.stack);
    match &lifetime.release {
        Some(order) => {
            writer.write_bool(true);
            encode_order(writer, order);
        }
        None => writer.write_bool(false),
    }
    writer.write_optional_u32(lifetime.release_tid);
    writer.write_u8(closure_tag(lifetime.closure));
}

fn decode_lifetime(reader: &mut ByteReader) -> CheckpointResult<ObjectLifetime> {
    let pid: ProcessId = reader.read_u32()?;
    let address = reader.read_u64()?;
    let generation = reader.read_u64()?;
    let allocation = decode_order(reader)?;
    let allocation_tid = reader.read_u32()?;
    let size = reader.read_u64()?;
    let numerator = reader.read_u64()?;
    let denominator = reader.read_u64()?;
    let probability = SamplingProbability::new(numerator, denominator)
        .map_err(|error| CheckpointError::Decode(format!("invalid stored probability: {error}")))?;
    let stack = decode_stack(reader)?;
    let release = if reader.read_bool()? {
        Some(decode_order(reader)?)
    } else {
        None
    };
    let release_tid = reader.read_optional_u32()?;
    let closure = decode_closure(reader.read_u8()?)?;
    Ok(ObjectLifetime {
        id: ObjectId {
            pid,
            address,
            generation,
        },
        allocation,
        allocation_tid,
        size,
        probability,
        stack,
        release,
        release_tid,
        closure,
    })
}

fn encode_index(writer: &mut ByteWriter, index: &LifecycleIndex) {
    let histories: Vec<(&(ProcessId, u64), &AddressHistory)> = index.histories().collect();
    writer.write_usize(histories.len());
    for ((pid, address), history) in histories {
        writer.write_u32(*pid);
        writer.write_u64(*address);
        writer.write_usize(history.generations.len());
        for lifetime in &history.generations {
            encode_lifetime(writer, lifetime);
        }
    }
}

fn decode_index(reader: &mut ByteReader) -> CheckpointResult<LifecycleIndex> {
    let mut index = LifecycleIndex::default();
    let address_count = reader.read_usize()?;
    for _ in 0..address_count {
        let pid = reader.read_u32()?;
        let address = reader.read_u64()?;
        let generation_count = reader.read_usize()?;
        let history = index.history_mut(pid, address);
        history.generations.reserve(generation_count.min(1 << 20));
        for _ in 0..generation_count {
            history.generations.push(decode_lifetime(reader)?);
        }
    }
    Ok(index)
}

fn anomaly_kind_tag(kind: AnomalyKind) -> u8 {
    match kind {
        AnomalyKind::UnknownFree => 0,
        AnomalyKind::OverwrittenAllocation => 1,
        AnomalyKind::CrossThreadFree => 2,
        AnomalyKind::LateEvent => 3,
        AnomalyKind::MissingStack => 4,
        AnomalyKind::ObservationGap => 5,
    }
}

fn decode_anomaly_kind(tag: u8) -> CheckpointResult<AnomalyKind> {
    match tag {
        0 => Ok(AnomalyKind::UnknownFree),
        1 => Ok(AnomalyKind::OverwrittenAllocation),
        2 => Ok(AnomalyKind::CrossThreadFree),
        3 => Ok(AnomalyKind::LateEvent),
        4 => Ok(AnomalyKind::MissingStack),
        5 => Ok(AnomalyKind::ObservationGap),
        other => Err(CheckpointError::Decode(format!(
            "invalid anomaly kind tag {other}"
        ))),
    }
}

fn encode_anomaly(writer: &mut ByteWriter, anomaly: &Anomaly) {
    writer.write_u8(anomaly_kind_tag(anomaly.kind));
    encode_order(writer, &anomaly.order);
    writer.write_u32(anomaly.pid);
    writer.write_u32(anomaly.tid);
    writer.write_optional_u64(anomaly.address);
    writer.write_str(&anomaly.detail);
}

fn decode_anomaly(reader: &mut ByteReader) -> CheckpointResult<Anomaly> {
    let kind = decode_anomaly_kind(reader.read_u8()?)?;
    let order = decode_order(reader)?;
    let pid = reader.read_u32()?;
    let tid = reader.read_u32()?;
    let address = reader.read_optional_u64()?;
    let detail = reader.read_string()?;
    Ok(Anomaly {
        kind,
        order,
        pid,
        tid,
        address,
        detail,
    })
}

fn encode_stats(writer: &mut ByteWriter, stats: &ReplayStats) {
    writer.write_usize(stats.allocations);
    writer.write_usize(stats.frees);
    writer.write_usize(stats.snapshots);
    writer.write_usize(stats.gaps);
    writer.write_usize(stats.future_events);
    writer.write_usize(stats.process_counts.len());
    for (pid, count) in &stats.process_counts {
        writer.write_u32(*pid);
        writer.write_usize(*count);
    }
}

fn decode_stats(reader: &mut ByteReader) -> CheckpointResult<ReplayStats> {
    let mut stats = ReplayStats {
        allocations: reader.read_usize()?,
        frees: reader.read_usize()?,
        snapshots: reader.read_usize()?,
        gaps: reader.read_usize()?,
        future_events: reader.read_usize()?,
        ..ReplayStats::default()
    };
    let process_count = reader.read_usize()?;
    for _ in 0..process_count {
        let pid = reader.read_u32()?;
        let count = reader.read_usize()?;
        stats.process_counts.insert(pid, count);
    }
    Ok(stats)
}

fn encode_result(writer: &mut ByteWriter, result: &ReplayResult) {
    encode_index(writer, &result.index);
    writer.write_usize(result.anomalies.len());
    for anomaly in &result.anomalies {
        encode_anomaly(writer, anomaly);
    }
    writer.write_usize(result.snapshots.len());
    for (timestamp, pid, label) in &result.snapshots {
        writer.write_u64(*timestamp);
        writer.write_u32(*pid);
        writer.write_str(label);
    }
    encode_stats(writer, &result.stats);
}

fn decode_result(reader: &mut ByteReader) -> CheckpointResult<ReplayResult> {
    let index = decode_index(reader)?;
    let anomaly_count = reader.read_usize()?;
    let mut anomalies = Vec::with_capacity(anomaly_count.min(1 << 24));
    for _ in 0..anomaly_count {
        anomalies.push(decode_anomaly(reader)?);
    }
    let snapshot_count = reader.read_usize()?;
    let mut snapshots = Vec::with_capacity(snapshot_count.min(1 << 20));
    for _ in 0..snapshot_count {
        let timestamp = reader.read_u64()?;
        let pid = reader.read_u32()?;
        let label = reader.read_string()?;
        snapshots.push((timestamp, pid, label));
    }
    let stats = decode_stats(reader)?;
    Ok(ReplayResult {
        index,
        anomalies,
        snapshots,
        stats,
    })
}

fn encode_aggregates(writer: &mut ByteWriter, aggregates: &ExactAggregates) {
    writer.write_u64(aggregates.consumed_events);
    writer.write_u64(aggregates.allocations);
    writer.write_u64(aggregates.frees);
    writer.write_u64(aggregates.snapshots);
    writer.write_u64(aggregates.gaps);
    writer.write_u128(aggregates.sampled_bytes);
    writer.write_u128(aggregates.estimated_bytes.numerator());
    writer.write_u128(aggregates.estimated_bytes.denominator());
}

fn decode_aggregates(reader: &mut ByteReader) -> CheckpointResult<ExactAggregates> {
    let consumed_events = reader.read_u64()?;
    let allocations = reader.read_u64()?;
    let frees = reader.read_u64()?;
    let snapshots = reader.read_u64()?;
    let gaps = reader.read_u64()?;
    let sampled_bytes = reader.read_u128()?;
    let numerator = reader.read_u128()?;
    let denominator = reader.read_u128()?;
    if denominator == 0 {
        return Err(CheckpointError::Decode(
            "aggregate fraction denominator is zero".to_owned(),
        ));
    }
    Ok(ExactAggregates {
        consumed_events,
        allocations,
        frees,
        snapshots,
        gaps,
        sampled_bytes,
        estimated_bytes: Fraction::new(numerator, denominator),
    })
}

fn encode_position(writer: &mut ByteWriter, position: &CommitPosition) {
    writer.write_usize(position.cursor);
    writer.write_usize(position.total_events);
    writer.write_usize(position.chunk_size);
    writer.write_optional_u64(position.chunk_id);
    writer.write_u64(position.chunks_committed);
    writer.write_optional_u64(position.last_timestamp);
    writer.write_optional_u64(position.last_sequence);
    writer.write_u64(position.fingerprint.0);
}

fn decode_position(reader: &mut ByteReader) -> CheckpointResult<CommitPosition> {
    Ok(CommitPosition {
        cursor: reader.read_usize()?,
        total_events: reader.read_usize()?,
        chunk_size: reader.read_usize()?,
        chunk_id: reader.read_optional_u64()?,
        chunks_committed: reader.read_u64()?,
        last_timestamp: reader.read_optional_u64()?,
        last_sequence: reader.read_optional_u64()?,
        fingerprint: TraceFingerprint(reader.read_u64()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::replay;

    fn sample_events() -> Vec<TraceEvent> {
        let parsed = parse_str(include_str!("../../samples/v2-interleaved.trace")).unwrap();
        order_events(parsed.events, ReorderConfig::default()).events
    }

    #[test]
    fn checkpoint_file_round_trips_full_replay_state() {
        let events = sample_events();
        let result = replay(&events, ReplayConfig::default());
        let mut aggregates = ExactAggregates::default();
        for event in &events {
            if let crate::model::EventKind::Allocate(alloc) = &event.kind {
                aggregates
                    .add_allocation(alloc.size, alloc.probability)
                    .unwrap();
            }
        }
        let checkpoint = Checkpoint::commit(
            &events,
            ReplayConfig::default(),
            4,
            Some(2),
            result.clone(),
            aggregates,
        )
        .unwrap();
        let bytes = checkpoint.encode_file();
        let restored = Checkpoint::decode_file(&bytes).unwrap();
        assert_eq!(restored, checkpoint);
        assert_eq!(restored.result, result);
        assert_eq!(
            restored.position.fingerprint,
            TraceFingerprint::of_events(&events)
        );
    }

    #[test]
    fn truncated_and_corrupt_files_are_rejected() {
        let events = sample_events();
        let result = replay(&events, ReplayConfig::default());
        let aggregates =
            ExactAggregates::from_index(&result.index, events.len(), &result.stats).unwrap();
        let checkpoint = Checkpoint::commit(
            &events,
            ReplayConfig::default(),
            4,
            Some(2),
            result,
            aggregates,
        )
        .unwrap();
        let bytes = checkpoint.encode_file();

        // Half-written: every prefix shorter than the file must fail.
        for cut in 0..bytes.len() {
            assert!(
                Checkpoint::decode_file(&bytes[..cut]).is_err(),
                "prefix {cut} accepted"
            );
        }
        // Flipped body byte → checksum/decode failure.
        let mut corrupt = bytes.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        assert!(Checkpoint::decode_file(&corrupt).is_err());
        // Garbage.
        assert!(Checkpoint::decode_file(b"not a checkpoint at all").is_err());
        // Trailing byte → length mismatch.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Checkpoint::decode_file(&trailing).is_err());
    }

    #[test]
    fn aggregate_binding_detects_state_tampering() {
        let events = sample_events();
        let mut result = replay(&events, ReplayConfig::default());
        let checkpoint = Checkpoint::commit(
            &events,
            ReplayConfig::default(),
            4,
            Some(0),
            result.clone(),
            ExactAggregates::from_index(&result.index, events.len(), &result.stats).unwrap(),
        )
        .unwrap();
        assert!(checkpoint.verify_binding().is_ok());

        // Tamper with an aggregate value after construction.
        let mut tampered = checkpoint.clone();
        tampered.aggregates.sampled_bytes += 1;
        assert!(tampered.verify_binding().is_err());

        // Tamper with the generation state without updating aggregates.
        result.index.history_mut(100, 0x1000).generations[0].size += 1;
        let bad = Checkpoint::commit(
            &events,
            ReplayConfig::default(),
            4,
            Some(0),
            result,
            ExactAggregates::from_index(
                &checkpoint.result.index,
                events.len(),
                &checkpoint.result.stats,
            )
            .unwrap(),
        );
        assert!(bad.is_err());
    }
}
