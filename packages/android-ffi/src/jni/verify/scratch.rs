//! Conservative cleanup for abandoned verification scratch batches.
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const LOCK_NAME: &str = ".verify-scratch.lock";

/// Owns one `kind-pid-sequence` batch directory and its lock.
pub(crate) struct BatchScratchGuard {
    path: PathBuf,
    _file: File,
}

impl BatchScratchGuard {
    /// Adopt an already-created batch directory before any batch work begins.
    pub(crate) fn adopt(path: PathBuf) -> io::Result<Self> {
        if !is_real_dir(&path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a real scratch batch directory",
            ));
        }
        let file = open_lock(&path)?;
        persist_lock::file_lock::try_lock(&file)
            .map_err(|e| io::Error::new(io::ErrorKind::WouldBlock, e.to_string()))?;
        Ok(Self { path, _file: file })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BatchScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_lock(dir: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(LOCK_NAME))
}

fn known_batch_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    // Original batch_scratch_dir format is `{kind}-{pid}-{sequence}`; known
    // kinds only. Numeric suffixes prevent unrelated directories being swept.
    ["bridge-check", "circuit-verify"].iter().any(|kind| {
        name.strip_prefix(&format!("{kind}-"))
            .and_then(|s| s.split_once('-'))
            .is_some_and(|(pid, seq)| {
                !pid.is_empty()
                    && !seq.is_empty()
                    && pid.bytes().all(|b| b.is_ascii_digit())
                    && seq.bytes().all(|b| b.is_ascii_digit())
            })
    })
}

/// Remove only stale, unlocked batch directories matching the known naming scheme.
pub(crate) fn sweep(root: &Path, now: SystemTime) -> io::Result<()> {
    if !is_real_dir(root) {
        return Ok(());
    }
    for entry in fs::read_dir(root)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        if !known_batch_name(&entry.file_name()) || !is_real_dir(&path) {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if age(now, &meta) < MIN_AGE {
            continue;
        }
        let file = match open_lock(&path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        if persist_lock::file_lock::try_lock(&file).is_err() {
            continue;
        }
        let current = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !current.is_dir() || current.file_type().is_symlink() || age(now, &current) < MIN_AGE {
            continue;
        }
        // Never recurse through a child symlink: if any exists, preserve the
        // entire directory rather than risk traversing an unsafe tree.
        let safe = fs::read_dir(&path)?.all(|e| {
            e.ok().is_some_and(|e| {
                fs::symlink_metadata(e.path()).is_ok_and(|m| !m.file_type().is_symlink())
            })
        });
        if safe {
            let _ = fs::remove_dir_all(&path);
        }
    }
    Ok(())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}
fn age(now: SystemTime, metadata: &fs::Metadata) -> Duration {
    now.duration_since(metadata.modified().unwrap_or(now))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sweeps_stale_unlocked_known_batch_and_retains_live_and_unrelated() {
        let root = tempdir().unwrap();
        let stale = root.path().join("bridge-check-123-4");
        fs::create_dir(&stale).unwrap();
        let file = stale.join("old");
        fs::write(&file, b"x").unwrap();
        // Directory timestamps are platform-dependent; advance deterministic
        // sweep time sufficiently beyond the freshly-created entry.
        let live = root.path().join("bridge-check-123-5");
        fs::create_dir(&live).unwrap();
        let owner = BatchScratchGuard::adopt(live.clone()).unwrap();
        let unrelated = root.path().join("notes");
        fs::create_dir(&unrelated).unwrap();
        sweep(root.path(), SystemTime::now() + MIN_AGE * 2).unwrap();
        assert!(!stale.exists());
        assert!(live.exists());
        assert!(unrelated.exists());
        drop(owner);
    }
}
