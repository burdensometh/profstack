use crate::{ErrorKind, ProfError};
use std::fmt;
use std::io;

/// Errors raised by the recoverable checkpoint subsystem.
///
/// A checkpoint file that is missing is reported as `Ok(None)` by
/// [`crate::checkpoint::CheckpointStore::load`]; every unreadable, truncated,
/// corrupt, or semantically incompatible commit point is an `Err` and is never
/// silently restored as if it were a valid commit.
#[derive(Debug)]
pub enum CheckpointError {
    /// The checkpoint file or its temporary file could not be read/written.
    Io(io::Error),
    /// The file ends before a complete header or body.
    Truncated { what: &'static str },
    /// The leading magic bytes do not identify a ProfStack checkpoint.
    BadMagic,
    /// The checkpoint format version is not supported by this build.
    UnsupportedVersion(u16),
    /// Reserved header flags are set.
    BadFlags(u16),
    /// The declared body length does not match the bytes actually present
    /// (covers half-written files and trailing garbage).
    LengthMismatch { expected: u64, actual: usize },
    /// The CRC-32 over the body does not match the stored checksum.
    ChecksumMismatch,
    /// The binary body could not be decoded.
    Decode(String),
    /// The decoded record fails its internal three-way binding checks.
    InvalidRecord(String),
    /// The checkpoint belongs to a different ordered event stream.
    TraceMismatch { expected: u64, found: u64 },
    /// The replay configuration (cutoff / future handling) differs.
    ConfigMismatch(String),
    /// The chunk size used for the committed boundaries differs.
    ChunkSizeMismatch { expected: usize, found: usize },
    /// The committed cursor is outside the event slice.
    CursorOutOfRange { cursor: usize, total: usize },
    /// The cursor is not a chunk boundary for the configured chunk size.
    NotChunkBoundary { cursor: usize, chunk_size: usize },
    /// A chunk was submitted out of sequence or with a stale start position.
    OutOfOrderChunk { expected: u64, got: u64 },
    /// A chunk id has no range in the current event slice.
    UnknownChunk { id: u64 },
    /// Exact aggregate arithmetic overflowed.
    Arithmetic(String),
}

impl CheckpointError {
    /// True for failures caused by a damaged or half-written checkpoint file.
    /// A caller may choose to discard such a checkpoint and restart from zero;
    /// semantic mismatches (different trace/config/chunk size) are never
    /// considered recoverable by silently reusing the file.
    pub fn is_corruption(&self) -> bool {
        matches!(
            self,
            Self::Truncated { .. }
                | Self::BadMagic
                | Self::UnsupportedVersion(_)
                | Self::BadFlags(_)
                | Self::LengthMismatch { .. }
                | Self::ChecksumMismatch
                | Self::Decode(_)
                | Self::InvalidRecord(_)
        )
    }
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "checkpoint I/O error: {error}"),
            Self::Truncated { what } => write!(f, "checkpoint is truncated while reading {what}"),
            Self::BadMagic => write!(f, "checkpoint magic mismatch (not a ProfStack checkpoint)"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported checkpoint format version {version}")
            }
            Self::BadFlags(flags) => write!(f, "checkpoint header flags {flags:#x} are not supported"),
            Self::LengthMismatch { expected, actual } => write!(
                f,
                "checkpoint length mismatch: header declares {expected} body bytes but file has {actual} bytes total"
            ),
            Self::ChecksumMismatch => write!(f, "checkpoint CRC-32 mismatch (file is corrupt or half-written)"),
            Self::Decode(message) => write!(f, "checkpoint decode failed: {message}"),
            Self::InvalidRecord(message) => write!(f, "checkpoint binding validation failed: {message}"),
            Self::TraceMismatch { expected, found } => write!(
                f,
                "checkpoint trace fingerprint {found:#018x} does not match this event stream {expected:#018x}"
            ),
            Self::ConfigMismatch(detail) => write!(f, "checkpoint replay configuration mismatch: {detail}"),
            Self::ChunkSizeMismatch { expected, found } => write!(
                f,
                "checkpoint chunk size {found} differs from requested chunk size {expected}"
            ),
            Self::CursorOutOfRange { cursor, total } => {
                write!(f, "checkpoint cursor {cursor} is beyond event count {total}")
            }
            Self::NotChunkBoundary { cursor, chunk_size } => write!(
                f,
                "checkpoint cursor {cursor} is not a boundary for chunk size {chunk_size}"
            ),
            Self::OutOfOrderChunk { expected, got } => {
                write!(f, "chunk submission out of order: expected chunk {expected}, got chunk {got}")
            }
            Self::UnknownChunk { id } => write!(f, "chunk {id} does not exist in the event stream"),
            Self::Arithmetic(message) => write!(f, "checkpoint aggregate arithmetic error: {message}"),
        }
    }
}

impl std::error::Error for CheckpointError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for CheckpointError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<CheckpointError> for ProfError {
    fn from(value: CheckpointError) -> Self {
        let kind = match &value {
            CheckpointError::Io(_) => ErrorKind::Io,
            CheckpointError::Arithmetic(_) => ErrorKind::Arithmetic,
            _ => ErrorKind::Parse,
        };
        ProfError::new(kind, value.to_string())
    }
}

pub type CheckpointResult<T> = std::result::Result<T, CheckpointError>;
