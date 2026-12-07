//! Recoverable checkpoints for long, chunked trace replays.
//!
//! The entry points are [`replay_chunks`] (one-call chunked replay with
//! resume), [`ChunkReplayer`] (stepwise driver for interruption tests and
//! embedders), and [`CheckpointStore`]/[`Checkpoint`] (the atomic file format
//! and the three-way binding record).
//!
//! # Guarantees
//!
//! * Every commit point binds the consumed event position (cursor plus a
//!   fingerprint of the ordered stream), the complete address-generation
//!   state, and exact rational aggregate values in one checksummed record.
//! * Checkpoint files are written via temp-file + fsync + atomic rename and
//!   validated with length framing and CRC-32 on load; a half-written file is
//!   rejected with [`CheckpointError`], never restored.
//! * Chunk submission is cursor-gated and idempotent: re-committing an already
//!   committed chunk is a no-op and cannot apply its allocations/frees twice.
//! * Resuming and continuing to the end yields a [`crate::lifecycle::ReplayResult`]
//!   identical to a single [`crate::lifecycle::replay`], so snapshots, anomalies
//!   and diffs match exactly.

mod codec;
mod error;
mod record;
mod runner;
mod store;

pub use error::{CheckpointError, CheckpointResult};
pub use record::{
    Checkpoint, CommitPosition, ExactAggregates, TraceFingerprint, CHECKPOINT_FORMAT_VERSION,
    CHECKPOINT_HEADER_LEN, CHECKPOINT_MAGIC,
};
pub use runner::{
    replay_chunked, replay_chunks, replay_with_checkpoint, resume_replay, Chunk, ChunkApply,
    ChunkCommit, ChunkOptions, ChunkReplayer, ChunkedReplayer, CommitReport, DEFAULT_CHUNK_SIZE,
};
pub use store::{load_checkpoint, save_checkpoint, CheckpointStore};
