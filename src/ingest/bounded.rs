//! Bounded out-of-order reconciliation.
//!
//! The in-memory [`crate::ingest::order_events`] path needs every event resident at
//! once. This module provides the same deterministic final order
//! `(timestamp, original sequence)` using a configurable memory budget: events are
//! accumulated into fixed-size runs, runs are spilled to crash-safe segments and
//! merged back with a bounded-fan-in k-way merge.
//!
//! Safety properties:
//!
//! * A segment is written to `<name>.part`, completed with a count and checksum
//!   trailer, `sync_all`ed and only then renamed to `<name>.dat`. A `.part` file is
//!   never read as a run, so a write interrupted halfway cannot contribute events.
//! * The merged result is likewise staged and only renamed to `result.dat` after it
//!   is complete and verified. Any error removes the whole private session directory,
//!   so a merge interrupted midway leaves no partial result.
//! * Events that fall behind the reorder window are still sorted (nothing is dropped);
//!   they are also written to an anomaly stream and counted as late events.
//!
//! Memory accounting covers the pending event buffer. One event is always admitted
//! even when it alone exceeds the budget, so a tiny budget still makes progress.

use super::parser::StreamParser;
use crate::model::{
    Anomaly, AnomalyKind, EventKind, EventOrder, ProtocolVersion, SamplingProbability,
    StackTrace, TraceEvent, TraceMetadata,
};
use crate::{ErrorKind, ProfError, Result};
use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

const SEGMENT_MAGIC: &[u8; 8] = b"PSEG\0\0\0\x01";
const TRAILER_MAGIC: &[u8; 8] = b"PEND\0\0\0\x01";
const ANOMALY_MAGIC: &[u8; 8] = b"PANO\0\0\0\x01";
const ANOMALY_TRAILER: &[u8; 8] = b"PANT\0\0\0\x01";
const FAN_IN: usize = 32;

/// Fault injection used by tests to exercise interrupted spills and merges.
/// Production callers use [`SortFaults::none`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SortFaults {
    /// Abort while writing a run segment after this many events were written.
    pub fail_on_spill_events: Option<u64>,
    /// Abort while writing a merged output after this many events were written.
    pub fail_on_merge_events: Option<u64>,
}

impl SortFaults {
    pub const fn none() -> Self {
        Self { fail_on_spill_events: None, fail_on_merge_events: None }
    }

    /// Reads `PROFSTACK_SORT_FAIL` of the form `spill=N,merge=M`. Unset or malformed
    /// values disable injection so an accidental environment setting cannot corrupt
    /// a normal run.
    pub fn from_env() -> Self {
        let mut faults = Self::none();
        let Ok(raw) = std::env::var("PROFSTACK_SORT_FAIL") else {
            return faults;
        };
        for part in raw.split(',') {
            let Some((name, value)) = part.split_once('=') else { continue };
            let Ok(value) = value.trim().parse::<u64>() else { continue };
            match name.trim() {
                "spill" => faults.fail_on_spill_events = Some(value),
                "merge" => faults.fail_on_merge_events = Some(value),
                _ => {}
            }
        }
        faults
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedOrderConfig {
    /// Reorder window used only to classify late events. It never changes final order.
    pub window_ns: u64,
    /// Approximate heap bytes allowed for buffered events. Zero means unbounded.
    pub memory_budget_bytes: usize,
    /// Directory for private spill segments. `None` uses the system temp directory.
    pub temp_dir: Option<PathBuf>,
    pub faults: SortFaults,
}

impl BoundedOrderConfig {
    pub fn new(window_ns: u64) -> Self {
        Self { window_ns, memory_budget_bytes: 0, temp_dir: None, faults: SortFaults::none() }
    }

    pub fn with_budget(mut self, bytes: usize) -> Self {
        self.memory_budget_bytes = bytes;
        self
    }

    pub fn with_temp_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.temp_dir = Some(path.into());
        self
    }

    pub fn with_faults(mut self, faults: SortFaults) -> Self {
        self.faults = faults;
        self
    }
}

impl Default for BoundedOrderConfig {
    fn default() -> Self {
        Self { window_ns: 0, memory_budget_bytes: 0, temp_dir: None, faults: SortFaults::none() }
    }
}

/// Complete, verified bounded order. Drop removes the private spill directory.
#[derive(Debug)]
pub struct BoundedSortedTrace {
    session: SortSession,
    events_path: PathBuf,
    anomalies_path: PathBuf,
    pub event_count: usize,
    pub late_count: usize,
    pub metadata: TraceMetadata,
}

impl BoundedSortedTrace {
    /// A fresh streaming reader over the sorted events. The segment is re-verified
    /// (count and checksum) as it is consumed.
    pub fn events(&self) -> Result<EventStream<'_>> {
        Ok(EventStream { reader: RawReader::open(&self.events_path, SegmentKind::Events)?, _session: &self.session })
    }

    pub fn anomalies(&self) -> Result<AnomalyStream<'_>> {
        Ok(AnomalyStream { reader: RawReader::open(&self.anomalies_path, SegmentKind::Anomalies)?, _session: &self.session })
    }

    /// Materialize the sorted events. This is a convenience for queries that need
    /// random access; callers that care about the budget should use [`Self::events`].
    pub fn into_events(self) -> Result<Vec<TraceEvent>> {
        let mut stream = self.events()?;
        let mut events = Vec::with_capacity(self.event_count);
        while let Some(record) = stream.next_record()? {
            events.push(record.event);
        }
        Ok(events)
    }

    pub fn collect_anomalies(&self) -> Result<Vec<Anomaly>> {
        let mut stream = self.anomalies()?;
        let mut anomalies = Vec::with_capacity(self.late_count);
        while let Some(anomaly) = stream.next_anomaly()? {
            anomalies.push(anomaly);
        }
        Ok(anomalies)
    }

    pub fn temp_dir(&self) -> &Path {
        self.session.dir()
    }
}

/// One sorted event plus whether it was classified late relative to the reorder
/// window at ingest time. Late events are never removed from the stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortedRecord {
    pub event: TraceEvent,
    pub late: bool,
}

pub struct EventStream<'a> {
    reader: RawReader,
    _session: &'a SortSession,
}

impl EventStream<'_> {
    pub fn next_record(&mut self) -> Result<Option<SortedRecord>> {
        self.reader.next_event_record()
    }

    pub fn next_event(&mut self) -> Result<Option<TraceEvent>> {
        Ok(self.next_record()?.map(|record| record.event))
    }
}

pub struct AnomalyStream<'a> {
    reader: RawReader,
    _session: &'a SortSession,
}

impl AnomalyStream<'_> {
    pub fn next_anomaly(&mut self) -> Result<Option<Anomaly>> {
        self.reader.next_anomaly()
    }
}

/// Parse a [`std::io::BufRead`] source, reconcile out-of-order events within the
/// configured budget, and return a verified sorted stream.
pub fn order_reader_bounded<R: std::io::BufRead>(reader: R, config: BoundedOrderConfig) -> Result<BoundedSortedTrace> {
    let session = SortSession::new(config.temp_dir.as_deref())?;
    let mut sorter = Sorter::new(session, config.memory_budget_bytes, config.faults);
    let mut parser = StreamParser::new(reader);
    let mut high_watermark = 0u64;

    while let Some(event) = parser.next_event()? {
        let late = event.timestamp().saturating_add(config.window_ns) < high_watermark;
        if late {
            sorter.record_late(&event, high_watermark, config.window_ns)?;
        }
        high_watermark = high_watermark.max(event.timestamp());
        sorter.push(event, late)?;
    }

    let metadata = parser.metadata().clone();
    sorter.finish(metadata)
}

pub fn order_str_bounded(input: &str, config: BoundedOrderConfig) -> Result<BoundedSortedTrace> {
    order_reader_bounded(std::io::Cursor::new(input.as_bytes()), config)
}

/// Compatibility helper: reconcile an already-parsed in-memory event vector into a
/// verified bounded result. The input vector is borrowed for the duration of the
/// call; the returned stream lives in a private spill directory.
pub fn order_events_bounded(events: &[TraceEvent], config: BoundedOrderConfig) -> Result<BoundedSortedTrace> {
    let session = SortSession::new(config.temp_dir.as_deref())?;
    let mut sorter = Sorter::new(session, config.memory_budget_bytes, config.faults);
    let mut high_watermark = 0u64;
    for event in events {
        let late = event.timestamp().saturating_add(config.window_ns) < high_watermark;
        if late {
            sorter.record_late(event, high_watermark, config.window_ns)?;
        }
        high_watermark = high_watermark.max(event.timestamp());
        sorter.push(event.clone(), late)?;
    }
    sorter.finish(TraceMetadata::default())
}

// ---------------------------------------------------------------------------
// Sorting core
// ---------------------------------------------------------------------------

struct PendingEvent {
    event: TraceEvent,
    late: bool,
}

struct Sorter {
    session: SortSession,
    budget: usize,
    faults: SortFaults,
    buffer: Vec<PendingEvent>,
    buffered_bytes: usize,
    runs: Vec<PathBuf>,
    anomalies: Option<SegmentWriter>,
    late_count: usize,
    spill_index: usize,
}

impl Sorter {
    fn new(session: SortSession, budget: usize, faults: SortFaults) -> Self {
        Self {
            session,
            budget,
            faults,
            buffer: Vec::new(),
            buffered_bytes: 0,
            runs: Vec::new(),
            anomalies: None,
            late_count: 0,
            spill_index: 0,
        }
    }

    fn record_late(&mut self, event: &TraceEvent, watermark: u64, window: u64) -> Result<()> {
        let anomaly = Anomaly {
            kind: AnomalyKind::LateEvent,
            order: event.order,
            pid: event.pid(),
            tid: event.kind.tid(),
            address: match &event.kind {
                EventKind::Allocate(value) => Some(value.address),
                EventKind::Free(value) => Some(value.address),
                _ => None,
            },
            detail: format!(
                "event timestamp {} is behind watermark {} with window {}",
                event.timestamp(), watermark, window
            ),
        };
        if self.anomalies.is_none() {
            self.anomalies = Some(SegmentWriter::new(self.session.dir(), "anomalies", SegmentKind::Anomalies)?);
        }
        // The anomaly segment is a prefix-staged file just like runs: it is only
        // renamed into place after the whole sort succeeds.
        self.anomalies.as_mut().expect("anomaly writer").push_anomaly(&anomaly)?;
        self.late_count += 1;
        Ok(())
    }

    fn push(&mut self, event: TraceEvent, late: bool) -> Result<()> {
        let estimate = estimate_event_bytes(&event);
        if self.budget > 0 && !self.buffer.is_empty() && self.buffered_bytes.saturating_add(estimate) > self.budget {
            self.spill()?;
        }
        self.buffer.push(PendingEvent { event, late });
        self.buffered_bytes = self.buffered_bytes.saturating_add(estimate);
        Ok(())
    }

    fn spill(&mut self) -> Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let mut buffer = std::mem::take(&mut self.buffer);
        buffer.sort_by(order_of);
        let name = format!("run-{}", self.spill_index);
        self.spill_index += 1;
        let mut writer = SegmentWriter::new(self.session.dir(), &name, SegmentKind::Events)?;
        for item in &buffer {
            writer.push_event(item, self.faults.fail_on_spill_events)?;
        }
        let path = match writer.finish() {
            Ok(path) => path,
            Err(error) => return Err(error),
        };
        self.runs.push(path);
        self.buffered_bytes = 0;
        Ok(())
    }

    fn finish(mut self, metadata: TraceMetadata) -> Result<BoundedSortedTrace> {
        self.spill()?;
        let anomalies_path = match self.anomalies.take() {
            Some(writer) => writer.finish_anomalies()?,
            None => write_empty_anomalies(self.session.dir())?,
        };

        let mut runs = std::mem::take(&mut self.runs);
        let mut level = 0usize;
        while runs.len() > FAN_IN {
            let mut next = Vec::new();
            let chunks: Vec<Vec<PathBuf>> = runs.chunks(FAN_IN).map(<[PathBuf]>::to_vec).collect();
            for (group, inputs) in chunks.iter().enumerate() {
                let name = format!("merge-{level}-{group}");
                let output = merge_runs(
                    self.session.dir(),
                    inputs,
                    &name,
                    SegmentKind::Events,
                    self.faults.fail_on_merge_events,
                )?;
                next.push(output);
            }
            for input in &runs {
                let _ = fs::remove_file(input);
            }
            runs = next;
            level += 1;
        }

        let events_path = if runs.is_empty() {
            write_empty_events(self.session.dir())?
        } else if runs.len() == 1 {
            let single = runs.pop().expect("one run");
            let result = self.session.dir().join("result.dat");
            fs::rename(&single, &result)
                .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not publish merged result: {error}")))?;
            result
        } else {
            merge_runs(
                self.session.dir(),
                &runs,
                "result",
                SegmentKind::Events,
                self.faults.fail_on_merge_events,
            )?
        };

        let event_count = count_events(&events_path)?;
        Ok(BoundedSortedTrace {
            session: self.session,
            events_path,
            anomalies_path,
            event_count,
            late_count: self.late_count,
            metadata,
        })
    }
}

fn order_of(left: &PendingEvent, right: &PendingEvent) -> Ordering {
    left.event.order.cmp(&right.event.order)
}

fn estimate_event_bytes(event: &TraceEvent) -> usize {
    let strings = match &event.kind {
        EventKind::Allocate(allocation) => {
            allocation.stack.frames().iter().map(|frame| frame.len() + 32).sum::<usize>()
        }
        EventKind::Snapshot { label, .. } => label.len() + 32,
        EventKind::Gap { reason, .. } => reason.len() + 32,
        EventKind::Free(_) => 0,
    };
    std::mem::size_of::<TraceEvent>().saturating_add(strings).saturating_add(24)
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

struct MergeItem {
    order: EventOrder,
    run: usize,
    item: PendingEvent,
}

impl Ord for MergeItem {
    // Natural ascending order on (timestamp, sequence); callers wrap items in
    // `Reverse` so BinaryHeap (a max-heap) pops the smallest key first.
    fn cmp(&self, other: &Self) -> Ordering {
        self.order.cmp(&other.order).then_with(|| self.run.cmp(&other.run))
    }
}
impl PartialOrd for MergeItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}
impl PartialEq for MergeItem {
    fn eq(&self, other: &Self) -> bool { self.order == other.order && self.run == other.run }
}
impl Eq for MergeItem {}

fn merge_runs(
    dir: &Path,
    inputs: &[PathBuf],
    output_name: &str,
    kind: SegmentKind,
    fail_after: Option<u64>,
) -> Result<PathBuf> {
    let mut cursors = Vec::with_capacity(inputs.len());
    for path in inputs {
        let mut reader = RawReader::open(path, kind)?;
        let current = reader.next_record()?;
        cursors.push((reader, current));
    }
    let mut heap = BinaryHeap::with_capacity(cursors.len());
    for (run, (_, current)) in cursors.iter_mut().enumerate() {
        if let Some(item) = current.take() {
            heap.push(Reverse(MergeItem { order: item.event.order, run, item }));
        }
    }
    let mut writer = SegmentWriter::new(dir, output_name, SegmentKind::Events)?;
    while let Some(Reverse(item)) = heap.pop() {
        writer.push_event(&item.item, fail_after)?;
        let run = item.run;
        if let Some(next) = cursors[run].0.next_record()? {
            heap.push(Reverse(MergeItem { order: next.event.order, run, item: next }));
        }
    }
    // Every input reader must have consumed its trailer without error.
    for (reader, _) in &mut cursors {
        if reader.next_record()?.is_some() {
            return Err(corrupt("segment produced data after its declared count"));
        }
    }
    writer.finish()
}

fn count_events(path: &Path) -> Result<usize> {
    let mut reader = RawReader::open(path, SegmentKind::Events)?;
    let mut count = 0usize;
    while reader.next_record()?.is_some() {
        count = count.saturating_add(1);
    }
    Ok(count)
}

// ---------------------------------------------------------------------------
// Segment format
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum SegmentKind { Events, Anomalies }

impl SegmentKind {
    fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Events => SEGMENT_MAGIC,
            Self::Anomalies => ANOMALY_MAGIC,
        }
    }
    fn trailer(self) -> &'static [u8; 8] {
        match self {
            Self::Events => TRAILER_MAGIC,
            Self::Anomalies => ANOMALY_TRAILER,
        }
    }
}

struct SegmentWriter {
    part: PathBuf,
    dat: PathBuf,
    writer: Option<BufWriter<File>>,
    count: u64,
    hash: u64,
    kind: SegmentKind,
    finished: bool,
}

impl SegmentWriter {
    fn new(dir: &Path, name: &str, kind: SegmentKind) -> Result<Self> {
        let part = dir.join(format!("{name}.part"));
        let dat = dir.join(format!("{name}.dat"));
        let file = File::create(&part)
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not create spill segment: {error}")))?;
        let mut writer = BufWriter::with_capacity(8 * 1024, file);
        writer.write_all(kind.magic())
            .and_then(|_| writer.write_all(&0u64.to_le_bytes()))
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not write segment header: {error}")))?;
        Ok(Self { part, dat, writer: Some(writer), count: 0, hash: FNV_OFFSET, kind, finished: false })
    }

    fn push_event(&mut self, item: &PendingEvent, fail_after: Option<u64>) -> Result<()> {
        let payload = event_payload(&item.event, item.late);
        let writer = self.writer.as_mut().expect("open segment writer");
        writer.write_all(&(payload.len() as u32).to_le_bytes())
            .and_then(|_| writer.write_all(&payload))
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not write event: {error}")))?;
        self.hash = hash_bytes(self.hash, &payload);
        self.count = self.count.saturating_add(1);
        if let Some(limit) = fail_after {
            if self.count >= limit {
                return Err(ProfError::new(ErrorKind::Io, "injected sort failure while writing segment"));
            }
        }
        Ok(())
    }

    fn push_anomaly(&mut self, anomaly: &Anomaly) -> Result<()> {
        let payload = anomaly_payload(anomaly);
        let writer = self.writer.as_mut().expect("open anomaly writer");
        writer.write_all(&(payload.len() as u32).to_le_bytes())
            .and_then(|_| writer.write_all(&payload))
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not write anomaly: {error}")))?;
        self.hash = hash_bytes(self.hash, &payload);
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    fn finish(mut self) -> Result<PathBuf> {
        self.complete_segment()?;
        fs::rename(&self.part, &self.dat)
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not publish segment: {error}")))?;
        self.finished = true;
        Ok(self.dat.clone())
    }

    fn finish_anomalies(mut self) -> Result<PathBuf> {
        self.complete_segment()?;
        fs::rename(&self.part, &self.dat)
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not publish anomaly segment: {error}")))?;
        self.finished = true;
        Ok(self.dat.clone())
    }

    /// Flushes buffered records, backpatches the header count, appends the trailer
    /// and syncs the file. The file is only renamed to `.dat` by the caller after
    /// this succeeds, so a partially written segment is never mistaken for a run.
    fn complete_segment(&mut self) -> Result<()> {
        use std::io::Seek;
        let mut writer = self.writer.take().expect("open segment writer");
        writer.flush()
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not flush segment: {error}")))?;
        let mut file = writer.into_inner()
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not flush segment: {error}")))?;
        file.seek(std::io::SeekFrom::Start(8))
            .and_then(|_| file.write_all(&self.count.to_le_bytes()))
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not patch segment count: {error}")))?;
        let end = file.seek(std::io::SeekFrom::End(0))
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not seek segment end: {error}")))?;
        debug_assert!(end >= 16, "header must contain magic and count");
        file.write_all(self.kind.trailer())
            .and_then(|_| file.write_all(&self.count.to_le_bytes()))
            .and_then(|_| file.write_all(&self.hash.to_le_bytes()))
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not write segment trailer: {error}")))?;
        file.sync_all()
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not sync segment: {error}")))?;
        Ok(())
    }
}

impl Drop for SegmentWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.writer.take();
            let _ = fs::remove_file(&self.part);
        }
    }
}

fn write_empty_events(dir: &Path) -> Result<PathBuf> {
    SegmentWriter::new(dir, "result", SegmentKind::Events)?.finish()
}

fn write_empty_anomalies(dir: &Path) -> Result<PathBuf> {
    SegmentWriter::new(dir, "anomalies", SegmentKind::Anomalies)?.finish_anomalies()
}

struct RawReader {
    reader: BufReader<File>,
    kind: SegmentKind,
    remaining: u64,
    hash: u64,
    expected_count: u64,
    verified: bool,
}

impl RawReader {
    fn open(path: &Path, kind: SegmentKind) -> Result<Self> {
        let file = File::open(path)
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not open sort segment: {error}")))?;
        let mut reader = BufReader::with_capacity(8 * 1024, file);
        let mut magic = [0u8; 8];
        reader.read_exact(&mut magic)
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("truncated segment header: {error}")))?;
        if &magic != kind.magic() {
            return Err(corrupt("segment header magic mismatch"));
        }
        let count = read_u64(&mut reader)?;
        Ok(Self {
            reader,
            kind,
            remaining: count,
            hash: FNV_OFFSET,
            expected_count: count,
            verified: false,
        })
    }

    fn next_event_record(&mut self) -> Result<Option<SortedRecord>> {
        if self.remaining == 0 {
            self.finish_verification()?;
            return Ok(None);
        }
        let bytes = read_record(&mut self.reader)?;
        self.hash = hash_bytes(self.hash, &bytes);
        self.remaining -= 1;
        let record = decode_event(&bytes)?;
        Ok(Some(record))
    }

    fn next_anomaly(&mut self) -> Result<Option<Anomaly>> {
        if self.remaining == 0 {
            self.finish_verification()?;
            return Ok(None);
        }
        let bytes = read_record(&mut self.reader)?;
        self.hash = hash_bytes(self.hash, &bytes);
        self.remaining -= 1;
        Ok(Some(decode_anomaly(&bytes)?))
    }

    // Reaches the trailer exactly once, validates it, then checks for trailing bytes.
    fn finish_verification(&mut self) -> Result<()> {
        if self.verified {
            return Ok(());
        }
        let mut magic = [0u8; 8];
        self.reader.read_exact(&mut magic)
            .map_err(|error| ProfError::new(ErrorKind::Io, format!("truncated segment trailer: {error}")))?;
        if &magic != self.kind.trailer() {
            return Err(corrupt("segment trailer magic mismatch"));
        }
        let count = read_u64(&mut self.reader)?;
        let checksum = read_u64(&mut self.reader)?;
        if count != self.expected_count {
            return Err(corrupt(format!("segment count {} does not match header {}", count, self.expected_count)));
        }
        if checksum != self.hash {
            return Err(corrupt("segment checksum mismatch"));
        }
        let mut extra = [0u8; 1];
        match self.reader.read(&mut extra) {
            Ok(0) => {}
            Ok(_) => return Err(corrupt("segment has trailing bytes after trailer")),
            Err(error) => return Err(ProfError::new(ErrorKind::Io, format!("could not finish segment: {error}"))),
        }
        self.verified = true;
        Ok(())
    }
}

// `next_record` works for both segment kinds; the anomaly stream has its own decoder.
impl RawReader {
    fn next_record(&mut self) -> Result<Option<PendingEvent>> {
        match self.kind {
            SegmentKind::Events => Ok(self.next_event_record()?.map(|record| PendingEvent { event: record.event, late: record.late })),
            SegmentKind::Anomalies => Err(ProfError::new(ErrorKind::Io, "anomaly segment read through event path")),
        }
    }
}

fn read_record(reader: &mut BufReader<File>) -> Result<Vec<u8>> {
    let length = read_u32(reader)? as usize;
    if length == 0 || length > 64 * 1024 * 1024 {
        return Err(corrupt("segment record length out of range"));
    }
    let mut bytes = vec![0u8; length];
    reader.read_exact(&mut bytes)
        .map_err(|error| ProfError::new(ErrorKind::Io, format!("truncated segment record: {error}")))?;
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

fn event_payload(event: &TraceEvent, late: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&event.order.timestamp.to_le_bytes());
    out.extend_from_slice(&event.order.sequence.to_le_bytes());
    out.extend_from_slice(&event.kind.pid().to_le_bytes());
    out.extend_from_slice(&event.kind.tid().to_le_bytes());
    out.push(if late { 1 } else { 0 });
    match &event.kind {
        EventKind::Allocate(allocation) => {
            out.push(0);
            out.extend_from_slice(&allocation.address.to_le_bytes());
            out.extend_from_slice(&allocation.size.to_le_bytes());
            out.extend_from_slice(&allocation.probability.numerator().to_le_bytes());
            out.extend_from_slice(&allocation.probability.denominator().to_le_bytes());
            let frames = allocation.stack.frames();
            put_count(&mut out, frames.len());
            for frame in frames {
                put_bytes(&mut out, frame.as_bytes());
            }
        }
        EventKind::Free(free) => {
            out.push(1);
            out.extend_from_slice(&free.address.to_le_bytes());
        }
        EventKind::Snapshot { label, .. } => {
            out.push(2);
            put_bytes(&mut out, label.as_bytes());
        }
        EventKind::Gap { lost, reason, .. } => {
            out.push(3);
            out.extend_from_slice(&lost.to_le_bytes());
            put_bytes(&mut out, reason.as_bytes());
        }
    }
    out.extend_from_slice(&(event.source_line as u64).to_le_bytes());
    out.push(if event.protocol == ProtocolVersion::V1 { 0 } else { 1 });
    out
}

fn decode_event(bytes: &[u8]) -> Result<SortedRecord> {
    let mut cursor = Cursor::new(bytes);
    let timestamp = cursor.u64()?;
    let sequence = cursor.u64()?;
    let pid = cursor.u32()?;
    let tid = cursor.u32()?;
    let late = cursor.u8()? != 0;
    let kind = match cursor.u8()? {
        0 => {
            let address = cursor.u64()?;
            let size = cursor.u64()?;
            let numerator = cursor.u64()?;
            let denominator = cursor.u64()?;
            let count = cursor.u32()? as usize;
            let mut frames = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                frames.push(cursor.string()?);
            }
            EventKind::Allocate(crate::model::AllocationEvent {
                pid, tid, address, size,
                probability: SamplingProbability::new(numerator, denominator)?,
                stack: StackTrace::new(frames),
            })
        }
        1 => EventKind::Free(crate::model::FreeEvent { pid, tid, address: cursor.u64()? }),
        2 => EventKind::Snapshot { pid, tid, label: cursor.string()? },
        3 => {
            let lost = cursor.u64()?;
            EventKind::Gap { pid, tid, lost, reason: cursor.string()? }
        }
        _ => return Err(corrupt("unknown event kind tag")),
    };
    let source_line = cursor.u64()? as usize;
    let protocol = match cursor.u8()? {
        0 => ProtocolVersion::V1,
        1 => ProtocolVersion::V2,
        _ => return Err(corrupt("unknown protocol tag")),
    };
    if cursor.remaining() != 0 {
        return Err(corrupt("event record has trailing bytes"));
    }
    Ok(SortedRecord { event: TraceEvent { order: EventOrder::new(timestamp, sequence), kind, source_line, protocol }, late })
}

fn anomaly_payload(anomaly: &Anomaly) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.push(anomaly_kind_tag(&anomaly.kind));
    out.extend_from_slice(&anomaly.order.timestamp.to_le_bytes());
    out.extend_from_slice(&anomaly.order.sequence.to_le_bytes());
    out.extend_from_slice(&anomaly.pid.to_le_bytes());
    out.extend_from_slice(&anomaly.tid.to_le_bytes());
    match anomaly.address {
        Some(address) => {
            out.push(1);
            out.extend_from_slice(&address.to_le_bytes());
        }
        None => out.push(0),
    }
    put_bytes(&mut out, anomaly.detail.as_bytes());
    out
}

fn decode_anomaly(bytes: &[u8]) -> Result<Anomaly> {
    let mut cursor = Cursor::new(bytes);
    let kind = match cursor.u8()? {
        0 => AnomalyKind::UnknownFree,
        1 => AnomalyKind::OverwrittenAllocation,
        2 => AnomalyKind::CrossThreadFree,
        3 => AnomalyKind::LateEvent,
        4 => AnomalyKind::MissingStack,
        5 => AnomalyKind::ObservationGap,
        _ => return Err(corrupt("unknown anomaly kind tag")),
    };
    let order = EventOrder::new(cursor.u64()?, cursor.u64()?);
    let pid = cursor.u32()?;
    let tid = cursor.u32()?;
    let address = match cursor.u8()? {
        0 => None,
        1 => Some(cursor.u64()?),
        _ => return Err(corrupt("unknown address flag")),
    };
    let detail = cursor.string()?;
    if cursor.remaining() != 0 {
        return Err(corrupt("anomaly record has trailing bytes"));
    }
    Ok(Anomaly { kind, order, pid, tid, address, detail })
}

fn anomaly_kind_tag(kind: &AnomalyKind) -> u8 {
    match kind {
        AnomalyKind::UnknownFree => 0,
        AnomalyKind::OverwrittenAllocation => 1,
        AnomalyKind::CrossThreadFree => 2,
        AnomalyKind::LateEvent => 3,
        AnomalyKind::MissingStack => 4,
        AnomalyKind::ObservationGap => 5,
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn put_count(out: &mut Vec<u8>, count: usize) {
    out.extend_from_slice(&(count as u32).to_le_bytes());
}

struct Cursor<'a> { bytes: &'a [u8], offset: usize }

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, offset: 0 } }
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(count).ok_or_else(|| corrupt("record length overflow"))?;
        if end > self.bytes.len() {
            return Err(corrupt("record truncated"));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8> { Ok(self.take(1)?[0]) }
    fn u32(&mut self) -> Result<u32> { Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes"))) }
    fn u64(&mut self) -> Result<u64> { Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes"))) }
    fn string(&mut self) -> Result<String> {
        let length = self.u32()? as usize;
        let bytes = self.take(length)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| corrupt("record string is not valid utf-8"))
    }
    fn remaining(&self) -> usize { self.bytes.len() - self.offset }
}

fn read_u32(reader: &mut BufReader<File>) -> Result<u32> {
    let mut bytes = [0u8; 4];
    reader.read_exact(&mut bytes)
        .map_err(|error| ProfError::new(ErrorKind::Io, format!("truncated segment length: {error}")))?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(reader: &mut BufReader<File>) -> Result<u64> {
    let mut bytes = [0u8; 8];
    reader.read_exact(&mut bytes)
        .map_err(|error| ProfError::new(ErrorKind::Io, format!("truncated segment field: {error}")))?;
    Ok(u64::from_le_bytes(bytes))
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn hash_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn corrupt(message: impl Into<String>) -> ProfError {
    ProfError::new(ErrorKind::Io, format!("corrupt sort segment: {}", message.into()))
}

// ---------------------------------------------------------------------------
// Private session directory
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct SortSession { dir: PathBuf }

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(0);

impl SortSession {
    fn new(parent: Option<&Path>) -> Result<Self> {
        let base = parent.map(Path::to_path_buf).unwrap_or_else(std::env::temp_dir);
        if !base.exists() {
            fs::create_dir_all(&base)
                .map_err(|error| ProfError::new(ErrorKind::Io, format!("could not create temp directory: {error}")))?;
        }
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|value| value.as_nanos()).unwrap_or(0);
        let mut attempt = 0u64;
        loop {
            let counter = SESSION_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let dir = base.join(format!("profstack-sort-{}-{nanos}-{counter}-{attempt}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self { dir }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    attempt += 1;
                    if attempt > 16 {
                        return Err(ProfError::new(ErrorKind::Io, "could not allocate a temp sort directory"));
                    }
                }
                Err(error) => {
                    return Err(ProfError::new(ErrorKind::Io, format!("could not create temp sort directory: {error}")));
                }
            }
        }
    }

    fn dir(&self) -> &Path { &self.dir }
}

impl Drop for SortSession {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
