//! Atomic checkpoint file storage.
//!
//! Writes go to a unique temporary file in the same directory, are fully
//! flushed and fsynced, and are then renamed over the checkpoint path. The
//! rename is atomic on POSIX, so a crash or killed process can never leave a
//! half-written checkpoint at the canonical path. A file that was truncated or
//! damaged out-of-band is rejected by [`Checkpoint::decode_file`] on load.

use super::error::CheckpointResult;
use super::record::Checkpoint;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct CheckpointStore {
    path: PathBuf,
}

impl CheckpointStore {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True when a checkpoint file exists at the canonical path.
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Load and fully validate the checkpoint.
    ///
    /// Returns `Ok(None)` when no checkpoint file exists. A half-written,
    /// truncated, checksum-invalid or semantically inconsistent file returns
    /// `Err` and is never restored.
    pub fn load(&self) -> CheckpointResult<Option<Checkpoint>> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some(Checkpoint::decode_file(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Atomically persist `checkpoint` at the canonical path.
    pub fn save(&self, checkpoint: &Checkpoint) -> CheckpointResult<()> {
        // Never persist a record that fails its own binding checks.
        checkpoint.verify_binding()?;
        let bytes = checkpoint.encode_file();

        let parent = self
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        fs::create_dir_all(&parent)?;
        let file_name = self
            .path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "checkpoint".to_owned());

        let mut last_error = None;
        for _ in 0..16 {
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_path =
                parent.join(format!(".{file_name}.tmp.{}.{counter}", std::process::id()));
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path);
            let mut file = match opened {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_error = Some(error);
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if let Err(error) = (|| -> std::io::Result<()> {
                file.write_all(&bytes)?;
                file.sync_all()?;
                drop(file);
                fs::rename(&temp_path, &self.path)?;
                // Best-effort directory fsync so the rename itself is durable.
                if let Ok(dir) = OpenOptions::new().read(true).open(&parent) {
                    let _ = dir.sync_all();
                }
                Ok(())
            })() {
                let _ = fs::remove_file(&temp_path);
                last_error = Some(error);
                continue;
            }
            return Ok(());
        }
        Err(last_error
            .unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "could not allocate a unique checkpoint temp file",
                )
            })
            .into())
    }

    /// Delete the canonical checkpoint (ignores a missing file). Any leftover
    /// temporary files from a crashed writer are left for the caller to clean
    /// or are removed by [`CheckpointStore::cleanup_temporaries`].
    pub fn remove(&self) -> CheckpointResult<()> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Remove stale `.<file_name>.tmp.*` siblings left by a writer that died
    /// before its atomic rename.
    pub fn cleanup_temporaries(&self) -> CheckpointResult<usize> {
        let parent = self
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let file_name = self
            .path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "checkpoint".to_owned());
        let prefix = format!(".{file_name}.tmp.");
        let mut removed = 0;
        if let Ok(entries) = fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(&prefix) {
                    if fs::remove_file(entry.path()).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
        Ok(removed)
    }
}

/// Load a checkpoint from `path`; missing file yields `Ok(None)`.
pub fn load_checkpoint(path: impl AsRef<Path>) -> CheckpointResult<Option<Checkpoint>> {
    CheckpointStore::new(path).load()
}

/// Atomically save a checkpoint to `path`.
pub fn save_checkpoint(path: impl AsRef<Path>, checkpoint: &Checkpoint) -> CheckpointResult<()> {
    CheckpointStore::new(path).save(checkpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::record::Checkpoint;
    use crate::checkpoint::CheckpointError;
    use crate::ingest::{order_events, parse_str, ReorderConfig};
    use crate::lifecycle::{replay, ReplayConfig};
    use std::io::Read;

    fn fixture_checkpoint() -> (Vec<crate::model::TraceEvent>, Checkpoint) {
        let parsed = parse_str("v2|ALLOC|1|1|1|0x10|8|1|1|a\nv2|FREE|1|1|2|0x10").unwrap();
        let events = order_events(parsed.events, ReorderConfig::default()).events;
        let result = replay(&events, ReplayConfig::default());
        let aggregates = crate::checkpoint::ExactAggregates::from_index(
            &result.index,
            events.len(),
            &result.stats,
        )
        .unwrap();
        let checkpoint = Checkpoint::commit(
            &events,
            ReplayConfig::default(),
            1,
            Some(1),
            result,
            aggregates,
        )
        .unwrap();
        (events, checkpoint)
    }

    #[test]
    fn atomic_save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("profstack-ckpt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nested").join("ckpt.bin");
        let store = CheckpointStore::new(&path);
        assert!(store.load().unwrap().is_none());

        let (_, checkpoint) = fixture_checkpoint();
        store.save(&checkpoint).unwrap();
        let loaded = store.load().unwrap().expect("checkpoint should exist");
        assert_eq!(loaded, checkpoint);

        // No temp files remain after a successful commit.
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            leftovers.iter().all(|name| name == "ckpt.bin"),
            "leftovers: {leftovers:?}"
        );

        // Re-saving replaces atomically and stays valid.
        store.save(&checkpoint).unwrap();
        assert_eq!(store.load().unwrap().unwrap(), checkpoint);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn half_written_file_is_not_loaded() {
        let dir = std::env::temp_dir().join(format!("profstack-ckpt-half-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ckpt.bin");
        let store = CheckpointStore::new(&path);
        let (_, checkpoint) = fixture_checkpoint();
        store.save(&checkpoint).unwrap();

        let bytes = fs::read(&path).unwrap();
        for cut in [0, 1, 7, 19, 20, bytes.len() / 2, bytes.len() - 1] {
            fs::write(&path, &bytes[..cut]).unwrap();
            let error = store.load().unwrap_err();
            assert!(error.is_corruption(), "prefix {cut}: {error}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_body_fails_checksum_and_is_not_recovered() {
        let dir = std::env::temp_dir().join(format!("profstack-ckpt-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ckpt.bin");
        let store = CheckpointStore::new(&path);
        let (_, checkpoint) = fixture_checkpoint();
        store.save(&checkpoint).unwrap();

        let mut bytes = fs::read(&path).unwrap();
        // Corrupt a body byte (past the 20-byte header).
        let mid = 40.min(bytes.len() - 1);
        bytes[mid] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let error = store.load().unwrap_err();
        assert!(
            matches!(
                error,
                CheckpointError::ChecksumMismatch | CheckpointError::Decode(_)
            ),
            "{error}"
        );

        // A reader that streams the file also sees the framing failure.
        let mut file = fs::File::open(&path).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        assert!(Checkpoint::decode_file(&buf).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
