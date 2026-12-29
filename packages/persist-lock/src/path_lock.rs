//! Cross-process advisory write lock for whole-file read-modify-write
//! transactions on the bridge persistence files (`<stem>.alive-bridges.log`,
//! `<stem>.candidates.log`).
//!
//! Writers compute their mutation from a `load` snapshot and publish it with
//! an atomic temp-file rename; two overlapping read-modify-write cycles (e.g.
//! angel writer vs a `tor-socks5 bridges fetch` CLI process) can still
//! publish over each other's snapshot and silently drop a mutation. Holding
//! this lock across load→mutate→save serializes them: the loser waits and
//! builds on the winner's published state.
//!
//! The lock file is a sibling (`<target>.lock`) because saves replace the
//! target by rename — a lock on the old inode would protect nothing. Lock
//! files are never deleted: unlinking a held lock file would let a late
//! opener lock a fresh inode alongside the existing holder.
//!
//! Taken through [`crate::file_lock`]. Locks are advisory and owned by the open file
//! handle: they contend across processes and across handles within one
//! process, and the kernel releases them when the holder dies.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::file_lock;

/// How often [`PathLock::acquire_bounded`] re-polls `try_lock`.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Default wait bound for [`PathLock::acquire`]. The holder
/// is expected to be another live process mid-transaction, so a bounded wait
/// is still applied: if the lock does not free up within this window the
/// acquire fails with a clear busy error instead of hanging forever.
const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(15);

#[cfg(test)]
thread_local! {
    static FORCED_ELAPSED: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn force_elapsed(d: Option<Duration>) {
    FORCED_ELAPSED.with(|c| c.set(d));
}

fn effective_elapsed(since: Instant) -> Duration {
    #[cfg(test)]
    if let Some(d) = FORCED_ELAPSED.with(|c| c.get()) {
        return d;
    }
    since.elapsed()
}

/// Wait bound for CLI-side store transactions. A healthy angel holds the
/// lock only for the length of one publish; an angel stuck retrying a
/// failing publish holds it longer, and a CLI must fail with a clear error
/// instead of hanging indefinitely behind it.
pub const CLI_LOCK_WAIT: Duration = Duration::from_secs(60);

/// Wait bound for candidate-pool transactions. A drain holds the pool lock
/// across its bounded probe and admission phase; competing transactions fail
/// with a clear error once this limit expires.
pub const POOL_LOCK_WAIT: Duration = Duration::from_secs(120);

/// An exclusive advisory lock on the sibling `.lock` file of a target path.
/// Held for the whole read-modify-write cycle; dropping it releases the lock.
pub struct PathLock {
    // The lock lives in this open handle; closing it releases what is left.
    file: File,
}

impl PathLock {
    /// Sibling lock file for `target`.
    pub fn lock_path(target: &Path) -> PathBuf {
        // A trailing separator must not name another lock file.
        let target: PathBuf = target.components().collect();
        let mut name = target.into_os_string();
        name.push(".lock");
        PathBuf::from(name)
    }

    fn open(target: &Path) -> io::Result<File> {
        let lock_path = Self::lock_path(target);
        if let Some(dir) = lock_path.parent() {
            if !dir.as_os_str().is_empty() {
                // Same best-effort policy as the persistence writers.
                fs::create_dir_all(dir).ok();
            }
        }
        // Owner-only creation: lock files live forever and must not be
        // writable by other local users. On reuse the mode is tightened so
        // a lock file created earlier under a broad umask does not stay
        // broad; a failed tightening is a real error.
        #[cfg(unix)]
        let file = {
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&lock_path)?;
            // mode() applies only at creation; enforce on reuse too.
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
            f
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        Ok(file)
    }

    /// Acquire, blocking without any time bound via [`crate::file_lock::lock`]
    /// (flock-based, so it works on Android where `std` locks fail silently).
    /// Used by auth init, which must not lose an init transaction to a busy
    /// sibling process.
    pub fn acquire_unbounded(target: &Path) -> Result<Self> {
        let lock_path = Self::lock_path(target);
        let file = Self::open(target).with_context(|| format!("open {}", lock_path.display()))?;
        file_lock::lock(&file).with_context(|| format!("lock {}", lock_path.display()))?;
        Ok(Self { file })
    }

    /// Acquire with a bounded wait (15s): the holder is a live process
    /// mid-transaction and normally frees the lock after one publish, but an
    /// acquire that cannot succeed in time must fail with a clear error
    /// instead of hanging — run it off the async runtime either way.
    pub fn acquire(target: &Path) -> Result<Self> {
        Self::acquire_bounded(target, DEFAULT_LOCK_WAIT)
    }

    /// Acquire, giving up after `wait` with an error naming the lock file.
    /// For CLI-side transactions: a bounded wait beats hanging behind a
    /// angel that keeps failing (and retrying) its own publish.
    pub fn acquire_bounded(target: &Path, wait: Duration) -> Result<Self> {
        let lock_path = Self::lock_path(target);
        let file = Self::open(target).with_context(|| format!("open {}", lock_path.display()))?;
        let started = Instant::now();
        loop {
            match file_lock::try_lock(&file) {
                Ok(()) => return Ok(Self { file }),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) => {
                    return Err(e).with_context(|| format!("lock {}", lock_path.display()))
                }
            }
            let elapsed = effective_elapsed(started);
            if elapsed >= wait {
                return Err(anyhow::Error::new(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "{} is busy: another process holds the write lock (waited {wait:?})",
                        lock_path.display()
                    ),
                )));
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    /// Non-blocking probe used by tests to prove two handles contend.
    #[cfg(test)]
    fn try_acquire(target: &Path) -> Result<Option<Self>> {
        let lock_path = Self::lock_path(target);
        let file = Self::open(target).with_context(|| format!("open {}", lock_path.display()))?;
        match file_lock::try_lock(&file) {
            Ok(()) => Ok(Some(Self { file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => {
                Err(e).with_context(|| format!("lock {}", lock_path.display()))
            }
        }
    }
}

impl Drop for PathLock {
    fn drop(&mut self) {
        // Best effort: the kernel also releases the lock when the handle
        // closes (or the process exits), so a failed unlock must not panic.
        let _ = file_lock::unlock(&self.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir() -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tor-socks5-pathlock-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn lock_path_is_a_sibling_with_a_lock_suffix() {
        assert_eq!(
            PathLock::lock_path(Path::new("/data/tor-socks5.ktav")).file_name(),
            Some(std::ffi::OsStr::new("tor-socks5.ktav.lock"))
        );
    }

    #[test]
    fn second_handle_cannot_take_the_lock_while_it_is_held() {
        let dir = tmp_dir();
        let target = dir.join("store.log");
        let first = PathLock::acquire(&target).expect("first acquire");
        assert!(
            PathLock::try_acquire(&target).expect("try").is_none(),
            "a second handle must be excluded while the lock is held"
        );
        drop(first);
        assert!(
            PathLock::try_acquire(&target).expect("try").is_some(),
            "the lock must be acquirable again after release"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The permanent `.lock` sibling is owner-only, both when
    /// freshly created and when re-created by an earlier process under a
    /// broad umask (tightened on the open handle).
    #[cfg(unix)]
    #[test]
    fn lock_file_is_owner_only_on_create_and_reuse() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tmp_dir();
        let target = dir.join("store.log");
        {
            let _lock = PathLock::acquire(&target).expect("acquire");
            let mode = fs::metadata(PathLock::lock_path(&target))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "fresh .lock must be owner-only");
        }
        // Simulate a lock file left broad by an older binary/umask.
        fs::set_permissions(
            PathLock::lock_path(&target),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        {
            let _lock = PathLock::acquire(&target).expect("re-acquire");
            let mode = fs::metadata(PathLock::lock_path(&target))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "reused .lock must be tightened");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A bounded acquire that exhausts its wait budget must fail with a
    /// `WouldBlock` io error naming the wait duration.
    #[test]
    fn bounded_acquire_fails_with_would_block_after_wait_budget() {
        let dir = tmp_dir();
        let target = dir.join("store.log");
        let held = PathLock::acquire(&target).expect("first acquire");
        force_elapsed(Some(Duration::MAX));
        let error = PathLock::acquire(&target).err().unwrap();
        force_elapsed(None);
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(
            error.to_string().contains("waited 15s"),
            "unexpected error message: {error}"
        );
        drop(held);
        assert!(
            PathLock::try_acquire(&target).expect("try").is_some(),
            "the lock must be acquirable again after release"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
