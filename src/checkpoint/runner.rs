//! Chunked replay with recoverable commit points.
//!
//! A [`ChunkReplayer`] consumes the ordered event slice in fixed-size chunks.
//! After each chunk is applied through the same [`crate::lifecycle::ReplayResult::apply_event`]
//! step used by one-shot [`crate::lifecycle::replay`], a [`Checkpoint`] is
//! atomically committed. The checkpoint binds the consumed cursor, the full
//! address-generation state and the exact aggregate totals.
//!
//! Recovery model:
//!
//! * A crash while applying a chunk only loses in-memory progress; the last
//!   committed cursor is restored and the whole chunk is re-applied once.
//! * A crash while writing the checkpoint leaves the previous valid checkpoint
//!   (atomic rename) or a rejected half-file (checksum/length validation).
//! * Re-submitting an already committed chunk is a no-op
//!   ([`ChunkCommit::AlreadyCommitted`]); event ranges are gated by the cursor,
//!   so the same chunk can never produce a second allocation or free.
//!
//! The final [`crate::lifecycle::ReplayResult`] is therefore identical to a
//! single [`crate::lifecycle::replay`] of the same ordered events and config.

use super::error::{CheckpointError, CheckpointResult};
use super::record::{Checkpoint, CommitPosition, ExactAggregates, TraceFingerprint};
use super::store::CheckpointStore;
use crate::lifecycle::{ReplayConfig, ReplayResult};
use crate::model::TraceEvent;
use std::path::Path;

/// Default number of ordered events per commit chunk.
pub const DEFAULT_CHUNK_SIZE: usize = 1024;

/// Options for chunked checkpointed replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkOptions {
    /// Events per chunk; clamped to at least 1.
    pub chunk_size: usize,
    /// Replay configuration (must match the one recorded in the checkpoint).
    pub config: ReplayConfig,
}

impl Default for ChunkOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            config: ReplayConfig::default(),
        }
    }
}

impl ChunkOptions {
    pub fn new(chunk_size: usize, config: ReplayConfig) -> Self {
        Self {
            chunk_size: chunk_size.max(1),
            config,
        }
    }
}

/// One chunk descriptor: its id and the half-open event range `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk<'a> {
    pub id: u64,
    pub start: usize,
    pub end: usize,
    pub events: &'a [TraceEvent],
}

/// Result of applying one chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkApply {
    pub id: u64,
    pub start: usize,
    pub end: usize,
    pub applied_events: usize,
}

/// Outcome of persisting the current commit point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitReport {
    /// A new commit point was written at `cursor`.
    Committed { chunk_id: u64, cursor: usize },
    /// The position was already committed; nothing was rewritten or re-applied.
    AlreadyCommitted {
        chunk_id: Option<u64>,
        cursor: usize,
    },
}

/// Outcome of an idempotent [`ChunkReplayer::commit_chunk`] submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkCommit {
    /// The chunk was applied exactly once and a new checkpoint committed.
    Committed { apply: ChunkApply, cursor: usize },
    /// The chunk id was already covered by the committed checkpoint.
    AlreadyCommitted { chunk_id: u64, cursor: usize },
}

/// A resumable chunked replay driver bound to a checkpoint file.
#[derive(Debug)]
pub struct ChunkReplayer<'a> {
    events: &'a [TraceEvent],
    options: ChunkOptions,
    store: CheckpointStore,
    result: ReplayResult,
    aggregates: ExactAggregates,
    /// Events already applied into `result`.
    cursor: usize,
    /// Cursor covered by the last durable checkpoint.
    committed_cursor: usize,
    /// Id of the last committed chunk (`None` before the first commit).
    last_chunk_id: Option<u64>,
    /// True when the driver was restored from an existing checkpoint.
    resumed: bool,
}

impl<'a> ChunkReplayer<'a> {
    /// Open the driver, restoring a valid checkpoint for this exact event
    /// stream and options. A missing file starts a fresh replay. A damaged or
    /// semantically incompatible checkpoint returns an error; use
    /// [`ChunkReplayer::open_or_restart`] to discard corruption and start over.
    pub fn open(
        events: &'a [TraceEvent],
        options: ChunkOptions,
        checkpoint_path: impl AsRef<Path>,
    ) -> CheckpointResult<Self> {
        let options = ChunkOptions::new(options.chunk_size, options.config);
        let store = CheckpointStore::new(checkpoint_path);
        match store.load()? {
            Some(checkpoint) => Self::from_checkpoint(events, options, store, checkpoint),
            None => Ok(Self::fresh(events, options, store, false)),
        }
    }

    /// Open like [`ChunkReplayer::open`], but when the checkpoint file is
    /// damaged or half-written, discard it and start a fresh replay. Semantic
    /// mismatches (different trace/config/chunk size) still error.
    pub fn open_or_restart(
        events: &'a [TraceEvent],
        options: ChunkOptions,
        checkpoint_path: impl AsRef<Path>,
    ) -> CheckpointResult<(Self, Option<CheckpointError>)> {
        let path = checkpoint_path.as_ref().to_path_buf();
        let options = ChunkOptions::new(options.chunk_size, options.config);
        let store = CheckpointStore::new(&path);
        match store.load() {
            Ok(Some(checkpoint)) => {
                let replayer = Self::from_checkpoint(events, options, store, checkpoint)?;
                Ok((replayer, None))
            }
            Ok(None) => Ok((Self::fresh(events, options, store, false), None)),
            Err(error) if error.is_corruption() => {
                // Discard the unusable file so the first commit replaces it.
                let _ = store.remove();
                let replayer = Self::fresh(events, options, store, false);
                Ok((replayer, Some(error)))
            }
            Err(error) => Err(error),
        }
    }

    /// Create a driver that starts at cursor zero without reading the store.
    pub fn fresh(
        events: &'a [TraceEvent],
        options: ChunkOptions,
        store: CheckpointStore,
        resumed: bool,
    ) -> Self {
        let options = ChunkOptions::new(options.chunk_size, options.config);
        Self {
            events,
            options,
            store,
            result: ReplayResult::default(),
            aggregates: ExactAggregates::default(),
            cursor: 0,
            committed_cursor: 0,
            last_chunk_id: None,
            resumed,
        }
    }

    fn from_checkpoint(
        events: &'a [TraceEvent],
        options: ChunkOptions,
        store: CheckpointStore,
        checkpoint: Checkpoint,
    ) -> CheckpointResult<Self> {
        let position: &CommitPosition = &checkpoint.position;
        let expected_fingerprint = TraceFingerprint::of_events(events);
        if position.fingerprint != expected_fingerprint {
            return Err(CheckpointError::TraceMismatch {
                expected: expected_fingerprint.0,
                found: position.fingerprint.0,
            });
        }
        if position.total_events != events.len() {
            return Err(CheckpointError::TraceMismatch {
                expected: expected_fingerprint.0,
                found: position.fingerprint.0,
            });
        }
        if position.chunk_size != options.chunk_size {
            return Err(CheckpointError::ChunkSizeMismatch {
                expected: options.chunk_size,
                found: position.chunk_size,
            });
        }
        if checkpoint.config != options.config {
            return Err(CheckpointError::ConfigMismatch(format!(
                "checkpoint cutoff={:?} keep_future={} but requested cutoff={:?} keep_future={}",
                checkpoint.config.cutoff,
                checkpoint.config.keep_future_events,
                options.config.cutoff,
                options.config.keep_future_events
            )));
        }
        if position.cursor > events.len() {
            return Err(CheckpointError::CursorOutOfRange {
                cursor: position.cursor,
                total: events.len(),
            });
        }
        let at_end = position.cursor == events.len();
        if !at_end && position.cursor % options.chunk_size != 0 {
            return Err(CheckpointError::NotChunkBoundary {
                cursor: position.cursor,
                chunk_size: options.chunk_size,
            });
        }
        checkpoint.verify_binding()?;
        Ok(Self {
            events,
            options,
            store,
            result: checkpoint.result,
            aggregates: checkpoint.aggregates,
            cursor: position.cursor,
            committed_cursor: position.cursor,
            last_chunk_id: position.chunk_id,
            resumed: true,
        })
    }

    // -- inspection ---------------------------------------------------------

    pub fn events(&self) -> &'a [TraceEvent] {
        self.events
    }
    pub fn options(&self) -> ChunkOptions {
        self.options
    }
    pub fn store(&self) -> &CheckpointStore {
        &self.store
    }
    pub fn path(&self) -> &Path {
        self.store.path()
    }
    pub fn cursor(&self) -> usize {
        self.cursor
    }
    pub fn committed_cursor(&self) -> usize {
        self.committed_cursor
    }
    pub fn last_chunk_id(&self) -> Option<u64> {
        self.last_chunk_id
    }
    pub fn resumed_from_checkpoint(&self) -> bool {
        self.resumed
    }
    pub fn is_complete(&self) -> bool {
        self.cursor >= self.events.len()
    }
    pub fn result(&self) -> &ReplayResult {
        &self.result
    }
    pub fn aggregates(&self) -> &ExactAggregates {
        &self.aggregates
    }

    /// Consume the driver and return the replay state.
    pub fn into_result(self) -> ReplayResult {
        self.result
    }

    /// Total number of chunks for the event slice (at least one when non-empty).
    pub fn chunk_count(&self) -> u64 {
        if self.events.is_empty() {
            0
        } else {
            self.events.len().div_ceil(self.options.chunk_size) as u64
        }
    }

    /// Range of chunk `id`, if it exists.
    pub fn chunk_range(&self, id: u64) -> Option<(usize, usize)> {
        let start = id.checked_mul(self.options.chunk_size as u64)? as usize;
        if start >= self.events.len() {
            return None;
        }
        let end = (start + self.options.chunk_size).min(self.events.len());
        Some((start, end))
    }

    /// The next unconsumed chunk, or `None` at the end of the stream.
    pub fn next_chunk(&self) -> Option<Chunk<'a>> {
        if self.cursor >= self.events.len() {
            return None;
        }
        let (start, end) = (
            self.cursor,
            (self.cursor + self.options.chunk_size).min(self.events.len()),
        );
        let id = (start / self.options.chunk_size) as u64;
        Some(Chunk {
            id,
            start,
            end,
            events: &self.events[start..end],
        })
    }

    /// Apply a chunk. The chunk must start exactly at the current cursor;
    /// applying the same descriptor twice is rejected instead of double-
    /// applying its allocations and frees.
    pub fn apply(&mut self, chunk: &Chunk<'_>) -> CheckpointResult<ChunkApply> {
        if chunk.start != self.cursor {
            return Err(CheckpointError::OutOfOrderChunk {
                expected: (self.cursor / self.options.chunk_size) as u64,
                got: chunk.id,
            });
        }
        if chunk.end != chunk.start + chunk.events.len() || chunk.end > self.events.len() {
            return Err(CheckpointError::InvalidRecord(
                "chunk range is inconsistent".to_owned(),
            ));
        }
        for event in chunk.events {
            self.result.apply_event(event, self.options.config);
            if let crate::model::EventKind::Allocate(allocation) = &event.kind {
                self.aggregates
                    .add_allocation(allocation.size, allocation.probability)?;
            }
        }
        self.cursor = chunk.end;
        Ok(ChunkApply {
            id: chunk.id,
            start: chunk.start,
            end: chunk.end,
            applied_events: chunk.events.len(),
        })
    }

    /// Apply the next chunk at the current cursor.
    pub fn apply_next(&mut self) -> CheckpointResult<ChunkApply> {
        let chunk = self
            .next_chunk()
            .ok_or_else(|| CheckpointError::UnknownChunk {
                id: self.chunk_count(),
            })?;
        self.apply(&chunk)
    }

    /// Build the commit record for the current cursor and atomically persist it.
    /// If the cursor was already committed, this is an idempotent no-op.
    pub fn commit_current(&mut self) -> CheckpointResult<CommitReport> {
        if self.cursor == self.committed_cursor {
            return Ok(CommitReport::AlreadyCommitted {
                chunk_id: self.last_chunk_id,
                cursor: self.cursor,
            });
        }
        let chunk_id = if self.cursor > 0 {
            Some(((self.cursor - 1) / self.options.chunk_size) as u64)
        } else {
            None
        };
        self.aggregates.sync_counts(self.cursor, &self.result.stats);
        let checkpoint = Checkpoint::commit(
            self.events,
            self.options.config,
            self.options.chunk_size,
            chunk_id,
            self.result.clone(),
            self.aggregates.clone(),
        )?;
        self.store.save(&checkpoint)?;
        self.committed_cursor = self.cursor;
        self.last_chunk_id = chunk_id;
        Ok(CommitReport::Committed {
            chunk_id: chunk_id.unwrap_or(u64::MAX),
            cursor: self.cursor,
        })
    }

    /// Submit chunk `id` with apply + commit semantics.
    ///
    /// Re-submitting a chunk id that is already durable returns
    /// [`ChunkCommit::AlreadyCommitted`] without touching the replay state, so a
    /// retried submission can never create a second allocation or free.
    pub fn commit_chunk(&mut self, id: u64) -> CheckpointResult<ChunkCommit> {
        if let Some(last) = self.last_chunk_id {
            if id <= last {
                return Ok(ChunkCommit::AlreadyCommitted {
                    chunk_id: id,
                    cursor: self.cursor,
                });
            }
        }
        let next = self
            .next_chunk()
            .ok_or(CheckpointError::UnknownChunk { id })?;
        if next.id != id {
            return Err(CheckpointError::OutOfOrderChunk {
                expected: next.id,
                got: id,
            });
        }
        let apply = self.apply(&next)?;
        match self.commit_current()? {
            CommitReport::Committed { cursor, .. } => Ok(ChunkCommit::Committed { apply, cursor }),
            CommitReport::AlreadyCommitted { cursor, .. } => {
                // Cannot happen right after applying a fresh chunk, but keep the
                // invariant explicit.
                Ok(ChunkCommit::AlreadyCommitted {
                    chunk_id: id,
                    cursor,
                })
            }
        }
    }

    /// Apply and commit every remaining chunk, returning the final state.
    pub fn run_to_end(&mut self) -> CheckpointResult<&ReplayResult> {
        while let Some(chunk) = self.next_chunk() {
            let id = chunk.id;
            self.commit_chunk(id)?;
        }
        Ok(&self.result)
    }
}

/// Run a complete chunked, checkpointed replay from `checkpoint_path`.
///
/// If a valid checkpoint already exists for `events`/`config`/`chunk_size`,
/// replay resumes from its cursor; otherwise it starts at zero and commits each
/// chunk. The returned state is exactly the one produced by
/// [`crate::lifecycle::replay`] over the same events and config.
pub fn replay_chunked(
    events: &[TraceEvent],
    config: ReplayConfig,
    checkpoint_path: impl AsRef<Path>,
    chunk_size: usize,
) -> CheckpointResult<ReplayResult> {
    let mut replayer = ChunkReplayer::open(
        events,
        ChunkOptions::new(chunk_size, config),
        checkpoint_path,
    )?;
    replayer.run_to_end()?;
    Ok(replayer.into_result())
}

/// Convenience wrapper using the default replay config and chunk size.
pub fn replay_chunks(
    events: &[TraceEvent],
    chunk_size: usize,
    checkpoint_path: impl AsRef<Path>,
) -> CheckpointResult<ReplayResult> {
    replay_chunked(events, ReplayConfig::default(), checkpoint_path, chunk_size)
}

/// Alias emphasizing the recovery entry point.
pub fn resume_replay(
    events: &[TraceEvent],
    checkpoint_path: impl AsRef<Path>,
    chunk_size: usize,
) -> CheckpointResult<ReplayResult> {
    replay_chunks(events, chunk_size, checkpoint_path)
}

/// Alias of [`replay_chunked`] under a name describing the feature.
pub fn replay_with_checkpoint(
    events: &[TraceEvent],
    config: ReplayConfig,
    checkpoint_path: impl AsRef<Path>,
    chunk_size: usize,
) -> CheckpointResult<ReplayResult> {
    replay_chunked(events, config, checkpoint_path, chunk_size)
}

/// Alternative name for the stepwise chunk driver.
pub type ChunkedReplayer<'a> = ChunkReplayer<'a>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{capture_snapshot, diff_snapshots};
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::replay;
    use crate::reference::generate_workload;
    use crate::reference::WorkloadConfig;
    use std::fs;
    use std::path::PathBuf;

    fn temp_ckpt(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("profstack-runner-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("checkpoint.bin")
    }

    fn trace_events(text: &str, window: u64) -> Vec<TraceEvent> {
        let parsed = parse_str(text).unwrap();
        order_events(parsed.events, ReorderConfig { window_ns: window }).events
    }

    const LONG_TRACE: &str = include_str!("../../samples/v2-interleaved.trace");

    #[test]
    fn chunked_replay_matches_one_shot_for_every_chunk_size() {
        let events = trace_events(LONG_TRACE, 0);
        let one_shot = replay(&events, ReplayConfig::default());
        for chunk_size in [1usize, 2, 3, 4, 5, 7, 13, 64, 1000] {
            let path = temp_ckpt(&format!("eq-{chunk_size}"));
            let chunked = replay_chunks(&events, chunk_size, &path).unwrap();
            assert_eq!(chunked, one_shot, "chunk_size {chunk_size}");
            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
    }

    #[test]
    fn interruption_and_resume_matches_one_shot_snapshots_anomalies_diffs() {
        let events = trace_events(LONG_TRACE, 0);
        let expected = replay(&events, ReplayConfig::default());
        let path = temp_ckpt("interrupt");

        // Driver A: commit chunks 0 and 1, then "die" (drop without more).
        {
            let mut driver = ChunkReplayer::open(
                &events,
                ChunkOptions::new(3, ReplayConfig::default()),
                &path,
            )
            .unwrap();
            assert!(!driver.resumed_from_checkpoint());
            driver.commit_chunk(0).unwrap();
            driver.commit_chunk(1).unwrap();
            assert_eq!(driver.cursor(), 6);
            assert_eq!(driver.committed_cursor(), 6);
            // Re-submitting committed chunks is a no-op.
            let again = driver.commit_chunk(0).unwrap();
            assert!(matches!(
                again,
                ChunkCommit::AlreadyCommitted { chunk_id: 0, .. }
            ));
            let again1 = driver.commit_chunk(1).unwrap();
            assert!(matches!(
                again1,
                ChunkCommit::AlreadyCommitted { chunk_id: 1, .. }
            ));
        }

        // Simulate losing an in-flight chunk: apply chunk 2 but never commit.
        {
            let mut driver = ChunkReplayer::open(
                &events,
                ChunkOptions::new(3, ReplayConfig::default()),
                &path,
            )
            .unwrap();
            assert!(driver.resumed_from_checkpoint());
            assert_eq!(driver.cursor(), 6);
            let applied = driver.apply_next().unwrap();
            assert_eq!((applied.id, applied.start, applied.end), (2, 6, 9));
            // Drop without commit => chunk 2 effects are discarded with the driver.
        }

        // Driver B resumes from the durable cursor and runs to the end.
        let recovered = replay_chunks(&events, 3, &path).unwrap();
        assert_eq!(recovered, expected, "full ReplayResult must match");

        // Endpoint-derived snapshots and diffs are identical too.
        for cutoff in [99u64, 100, 120, 130, 140, 200, 220, u64::MAX] {
            let before_one = capture_snapshot(&expected.index, cutoff).unwrap();
            let before_rec = capture_snapshot(&recovered.index, cutoff).unwrap();
            assert_eq!(before_rec, before_one, "snapshot at {cutoff}");
        }
        let d1 = diff_snapshots(
            &capture_snapshot(&expected.index, 120).unwrap(),
            &capture_snapshot(&expected.index, 220).unwrap(),
        )
        .unwrap();
        let d2 = diff_snapshots(
            &capture_snapshot(&recovered.index, 120).unwrap(),
            &capture_snapshot(&recovered.index, 220).unwrap(),
        )
        .unwrap();
        assert_eq!(d2, d1);
        assert_eq!(recovered.anomalies, expected.anomalies);
        assert_eq!(recovered.snapshots, expected.snapshots);

        // The final checkpoint is complete and its bound aggregates are exact.
        let store = CheckpointStore::new(&path);
        let cp = store.load().unwrap().unwrap();
        assert_eq!(cp.position.cursor, events.len());
        assert_eq!(cp.position.chunk_size, 3);
        cp.verify_binding().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn duplicate_chunk_submission_never_double_allocates_or_frees() {
        let text = "v2|ALLOC|1|1|1|0x10|8|1|1|a\n\
                    v2|ALLOC|1|2|2|0x20|9|1|1|b\n\
                    v2|FREE|1|3|3|0x10\n\
                    v2|ALLOC|1|4|4|0x10|5|1|2|c\n";
        let events = trace_events(text, 0);
        let expected = replay(&events, ReplayConfig::default());
        let path = temp_ckpt("dup");

        // Every chunk id is submitted twice in the same driver.
        let mut driver = ChunkReplayer::open(
            &events,
            ChunkOptions::new(2, ReplayConfig::default()),
            &path,
        )
        .unwrap();
        let mut ids = Vec::new();
        while let Some(chunk) = driver.next_chunk() {
            ids.push(chunk.id);
            let first = driver.commit_chunk(chunk.id).unwrap();
            assert!(matches!(first, ChunkCommit::Committed { .. }));
            let second = driver.commit_chunk(chunk.id).unwrap();
            assert!(matches!(second, ChunkCommit::AlreadyCommitted { .. }));
        }
        let result = driver.into_result();
        assert_eq!(result, expected);
        assert_eq!(result.stats.allocations, 3);
        assert_eq!(result.stats.frees, 1);
        // Three ALLOC events open three generations: 0x10 is reused once
        // (two generations) and 0x20 has one.
        assert_eq!(result.index.len(), 3);

        // A second driver re-opens the same checkpoint and retries every chunk.
        let mut driver2 = ChunkReplayer::open(
            &events,
            ChunkOptions::new(2, ReplayConfig::default()),
            &path,
        )
        .unwrap();
        for id in ids {
            let retry = driver2.commit_chunk(id).unwrap();
            assert!(matches!(retry, ChunkCommit::AlreadyCommitted { .. }));
        }
        let result2 = driver2.run_to_end().unwrap();
        assert_eq!(*result2, expected);
        assert_eq!(result2.stats.allocations, 3);
        assert_eq!(result2.stats.frees, 1);

        // Low-level double apply of the same descriptor is rejected.
        let path2 = temp_ckpt("dup-low");
        let mut driver3 = ChunkReplayer::open(
            &events,
            ChunkOptions::new(2, ReplayConfig::default()),
            &path2,
        )
        .unwrap();
        let chunk = driver3.next_chunk().unwrap();
        driver3.apply(&chunk).unwrap();
        assert!(driver3.apply(&chunk).is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(path2.parent().unwrap());
    }

    #[test]
    fn half_written_checkpoint_is_rejected_and_restart_yields_identical_result() {
        let events = trace_events(LONG_TRACE, 0);
        let expected = replay(&events, ReplayConfig::default());
        let path = temp_ckpt("half");

        replay_chunks(&events, 4, &path).unwrap();
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();

        // Strict open must surface the corruption instead of recovering it.
        let error = ChunkReplayer::open(
            &events,
            ChunkOptions::new(4, ReplayConfig::default()),
            &path,
        )
        .unwrap_err();
        assert!(error.is_corruption(), "{error}");

        // Corruption-tolerant open discards the half-file and replays exactly.
        let (mut driver, warning) = ChunkReplayer::open_or_restart(
            &events,
            ChunkOptions::new(4, ReplayConfig::default()),
            &path,
        )
        .unwrap();
        assert!(warning.is_some());
        driver.run_to_end().unwrap();
        let recovered = driver.into_result();
        assert_eq!(recovered, expected);

        // The replaced checkpoint is valid and complete.
        let cp = CheckpointStore::new(&path).load().unwrap().unwrap();
        cp.verify_binding().unwrap();
        assert_eq!(cp.position.cursor, events.len());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn checkpoint_bound_to_other_trace_or_chunk_size_is_refused() {
        let events_a = trace_events("v2|ALLOC|1|1|1|0x10|8|1|1|a\n", 0);
        let events_b = trace_events("v2|ALLOC|1|1|1|0x20|8|1|1|b\n", 0);
        let path = temp_ckpt("mismatch");
        replay_chunks(&events_a, 2, &path).unwrap();

        let error = ChunkReplayer::open(
            &events_b,
            ChunkOptions::new(2, ReplayConfig::default()),
            &path,
        )
        .unwrap_err();
        assert!(
            matches!(error, CheckpointError::TraceMismatch { .. }),
            "{error}"
        );

        let error = ChunkReplayer::open(
            &events_a,
            ChunkOptions::new(3, ReplayConfig::default()),
            &path,
        )
        .unwrap_err();
        assert!(
            matches!(error, CheckpointError::ChunkSizeMismatch { .. }),
            "{error}"
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn large_generated_workload_survives_repeated_interruptions() {
        let text = generate_workload(WorkloadConfig {
            processes: 3,
            objects_per_process: 120,
            reuse_every: 7,
            sampling_denominator: 8,
            seed: 20261207,
        });
        let events = trace_events(&text, 0);
        let expected = replay(&events, ReplayConfig::default());
        let path = temp_ckpt("workload");
        let chunk_size = 37usize;

        // Progress in several short-lived drivers, committing a deterministic
        // number of chunks per incarnation and skipping a commit once.
        let mut committed_total = 0u64;
        for incarnation in 0..6 {
            let mut driver = ChunkReplayer::open(
                &events,
                ChunkOptions::new(chunk_size, ReplayConfig::default()),
                &path,
            )
            .unwrap();
            let mut budget = 2 + incarnation % 3;
            while budget > 0 {
                let Some(chunk) = driver.next_chunk() else {
                    break;
                };
                if incarnation == 3 && budget == 1 {
                    // Apply but do not commit: simulated crash mid-chunk.
                    driver.apply(&chunk).unwrap();
                    break;
                }
                driver.commit_chunk(chunk.id).unwrap();
                committed_total += 1;
                budget -= 1;
            }
            drop(driver);
        }
        assert!(committed_total > 0);

        let recovered = replay_chunks(&events, chunk_size, &path).unwrap();
        assert_eq!(recovered, expected);

        // Exact aggregate bound in the final checkpoint equals a from-index recompute.
        let cp = CheckpointStore::new(&path).load().unwrap().unwrap();
        let recomputed =
            ExactAggregates::from_index(&recovered.index, events.len(), &recovered.stats).unwrap();
        assert_eq!(cp.aggregates.sampled_bytes, recomputed.sampled_bytes);
        assert_eq!(cp.aggregates.estimated_bytes, recomputed.estimated_bytes);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn empty_trace_completes_without_checkpoint() {
        let events: Vec<TraceEvent> = Vec::new();
        let path = temp_ckpt("empty");
        let result = replay_chunks(&events, 4, &path).unwrap();
        assert_eq!(result, ReplayResult::default());
        assert!(!path.exists());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
