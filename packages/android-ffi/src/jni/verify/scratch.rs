//! Conservative cleanup for abandoned verification scratch batches.
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const LOCK_NAME: &str = ".verify-scratch.lock";
const KINDS: [&str; 2] = ["bridge-check", "circuit-verify"];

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
        // Publish the marker before locking. A sweeper refuses recent markers,
        // closing the interval between marker creation and lock acquisition.
        let file = open_lock_create(&path)?;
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

fn open_lock_create(dir: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(LOCK_NAME))
}

fn open_existing_lock(dir: &Path) -> io::Result<File> {
    let path = dir.join(LOCK_NAME);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid scratch lock",
        ));
    }
    std::fs::OpenOptions::new().write(true).open(path)
}

fn known_batch_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    KINDS.iter().any(|kind| {
        name.strip_prefix(&format!("{kind}-"))
            .and_then(|s| s.split_once('-'))
            .is_some_and(|(pid, seq)| all_digits(pid) && all_digits(seq))
    })
}

/// Remove stale `<kind>-<pid>` directories that older builds left directly under
/// `verify-scratch`; nothing creates that name any more.
pub(crate) fn sweep_legacy(root: &Path, now: SystemTime) -> io::Result<()> {
    if !is_real_dir(root) {
        return Ok(());
    }
    for entry in fs::read_dir(root)?.flatten() {
        let path = entry.path();
        let legacy = entry.file_name().to_str().is_some_and(|name| {
            KINDS.iter().any(|kind| {
                name.strip_prefix(&format!("{kind}-"))
                    .is_some_and(all_digits)
            })
        });
        if legacy && is_stale_dir(&path, now) {
            let _ = fs::remove_dir_all(&path);
        }
    }
    Ok(())
}

fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn is_stale_dir(path: &Path, now: SystemTime) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && age(now, &m) >= MIN_AGE)
}

/// Remove stale, unlocked batch directories matching the known naming scheme.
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
        let marker = path.join(LOCK_NAME);
        let marker_meta = match fs::symlink_metadata(&marker) {
            // Left by a build without markers: a live batch gets its marker at once.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = fs::remove_dir_all(&path);
                continue;
            }
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => m,
            _ => continue,
        };
        // Important for an adopter that has created the marker but not locked it yet.
        if age(now, &marker_meta) < MIN_AGE {
            continue;
        }
        let file = match open_existing_lock(&path) {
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
        let current_marker = match fs::symlink_metadata(&marker) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => m,
            _ => continue,
        };
        if !current.is_dir()
            || current.file_type().is_symlink()
            || age(now, &current) < MIN_AGE
            || age(now, &current_marker) < MIN_AGE
        {
            continue;
        }
        // Never recurse through a child symlink: preserve the entire directory.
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
    fn sweeps_stale_batches_and_retains_live_and_unrelated() {
        let root = tempdir().unwrap();
        let stale = root.path().join("bridge-check-123-4");
        fs::create_dir(&stale).unwrap();
        let marker = open_lock_create(&stale).unwrap();
        drop(marker);
        // Directory timestamps are platform-dependent; advance deterministic
        // sweep time sufficiently beyond the freshly-created entry.
        fs::write(stale.join("old"), b"x").unwrap();

        let unowned = root.path().join("bridge-check-123-6");
        fs::create_dir(&unowned).unwrap();
        let live = root.path().join("bridge-check-123-5");
        fs::create_dir(&live).unwrap();
        let owner = BatchScratchGuard::adopt(live.clone()).unwrap();
        let unrelated = root.path().join("notes");
        fs::create_dir(&unrelated).unwrap();
        sweep(root.path(), SystemTime::now() + MIN_AGE * 2).unwrap();
        assert!(!stale.exists());
        assert!(live.exists());
        assert!(!unowned.exists(), "unmarked leftover of an older build");
        assert!(unrelated.exists());
        drop(owner);
    }

    #[test]
    fn sweeps_only_stale_legacy_directories() {
        let root = tempdir().unwrap();
        let legacy = root.path().join("circuit-verify-123");
        let parent = root.path().join("bridge-check");
        fs::create_dir(&legacy).unwrap();
        fs::create_dir(&parent).unwrap();
        sweep_legacy(root.path(), SystemTime::now()).unwrap();
        assert!(legacy.exists(), "too recent");
        sweep_legacy(root.path(), SystemTime::now() + MIN_AGE * 2).unwrap();
        assert!(!legacy.exists());
        assert!(parent.exists());
    }
}
