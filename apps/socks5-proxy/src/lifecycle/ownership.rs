//! Single-owner lock: the source of truth for "is an instance running".
//!
//! The lock is an OS file lock (through the workspace `persist-lock` crate,
//! re-exported by the `tor_socks5` facade) held via an open file handle, so
//! the kernel releases it when the owning process exits *or dies* — the
//! mechanism cannot be defeated by a hung PID, and PID reuse is irrelevant.
//! The PID is recorded only as display metadata; it is never signalled and
//! never used to decide anything.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use std::fs::TryLockError;

use super::state_dir;
use super::state_file;

/// Shared controller transition lock; kept as `start.lock` for compatibility
/// with older starters that already serialize through this path.
pub(super) const TRANSITION_FILE: &str = "start.lock";

/// Serializes controller start/stop/restart operations for one config.
pub(crate) struct TransitionIntent {
    _lock: File,
}

impl TransitionIntent {
    /// Try the per-config transition lock. `None` means another controller
    /// currently owns the transition.
    pub(crate) fn try_acquire(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(TRANSITION_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        match ::tor_socks5::persist::file_lock::try_lock(&file) {
            Ok(()) => Ok(Some(Self { _lock: file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(e) => Err(e).context("locking lifecycle transition"),
        }
    }

    #[cfg(test)]
    pub(crate) fn into_file(self) -> File {
        self._lock
    }
}

#[cfg(test)]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// How long a new owner waits out a lock held only by a probe.
const PROBE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Debug)]
pub(crate) struct OwnerSession {
    /// Controller replies match both the owner and attempt token.
    attempt: AtomicU64,
    /// Readiness published by the current attempt, not just persisted state.
    published: Mutex<Option<(u64, String)>>,
    /// Test-only one-shot failure state: 0 disarmed, 1 armed, 2 consumed.
    #[cfg(test)]
    publication_failure: AtomicU8,
    /// Held open for the lifetime of the session; dropping it releases the
    /// OS lock.
    _lock: File,
    pub(super) dir: PathBuf,
}

impl OwnerSession {
    /// Try to become the single owner for this config. `Err` when another
    /// live process already holds the lock.
    pub(crate) fn acquire(config_override: Option<&Path>) -> Result<OwnerSession> {
        let (dir, canonical) = state_dir::ensure_state_dir(config_override)?;
        let lock_path = dir.join(state_dir::LOCK_FILE);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("opening {}", lock_path.display()))?;
        // A controller's liveness probe holds the lock for a moment; only an
        // owner keeps it.
        let probe_deadline = std::time::Instant::now() + PROBE_GRACE;
        loop {
            match ::tor_socks5::persist::file_lock::try_lock(&file) {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if std::time::Instant::now() < probe_deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(TryLockError::WouldBlock) => bail!(
                    "another tor-socks5 instance already owns this config \
                     (lock: {})",
                    lock_path.display()
                ),
                Err(e) => return Err(e).context("locking owner lock"),
            }
        }
        // Record the owner pid inside the lock file as display metadata.
        use std::io::Write;
        file.set_len(0).context("truncating owner lock")?;
        writeln!(file, "pid = {}", std::process::id()).context("writing owner lock")?;
        file.sync_all().ok();
        state_file::write_starting(&dir, std::process::id(), &canonical.to_string_lossy())?;
        Ok(OwnerSession {
            _lock: file,
            dir,
            attempt: AtomicU64::new(1),
            published: Mutex::new(None),
            #[cfg(test)]
            publication_failure: AtomicU8::new(0),
        })
    }

    /// Block until this process can become the owner (used by a restart's
    /// replacement while the previous owner finishes exiting).
    pub(crate) fn await_acquire(
        config_override: Option<&Path>,
        timeout: std::time::Duration,
    ) -> Result<OwnerSession> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match OwnerSession::acquire(config_override) {
                Ok(session) => return Ok(session),
                Err(err) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(err.context("previous owner did not exit in time"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }

    pub(crate) fn begin_attempt(&self) -> Result<u64> {
        let mut published = self.published.lock().unwrap_or_else(|p| p.into_inner());
        let attempt = state_file::begin_attempt(&self.dir)?;
        self.attempt.store(attempt, Ordering::SeqCst);
        *published = None;
        Ok(attempt)
    }

    /// Publish this generation while holding the session fence across the
    /// state-file update, so a newer attempt cannot interleave publication.
    pub(crate) fn publish_running_attempt(&self, attempt: u64, address: &str) -> Result<()> {
        let mut published = self.published.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            self.attempt.load(Ordering::SeqCst) == attempt,
            "readiness attempt was superseded"
        );
        #[cfg(test)]
        if self
            .publication_failure
            .compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            anyhow::bail!("injected readiness publication failure");
        }
        state_file::write_running_attempt(&self.dir, attempt, address)?;
        *published = Some((attempt, address.to_owned()));
        Ok(())
    }

    pub(crate) fn clear_readiness_attempt(&self, attempt: u64) -> Result<bool> {
        let mut published = self.published.lock().unwrap_or_else(|p| p.into_inner());
        if self.attempt.load(Ordering::SeqCst) != attempt {
            return Ok(false);
        }
        *published = None;
        state_file::write_attempt_starting(&self.dir, attempt)?;
        Ok(true)
    }

    /// Withdraw readiness and advance the attempt fence.
    pub(crate) fn withdraw_attempt(&self, attempt: u64) -> Result<bool> {
        let mut published = self.published.lock().unwrap_or_else(|p| p.into_inner());
        if self.attempt.load(Ordering::SeqCst) != attempt {
            return Ok(false);
        }
        let next = attempt
            .checked_add(1)
            .context("attempt counter exhausted")?;
        self.attempt.store(next, Ordering::SeqCst);
        *published = None;
        state_file::withdraw_attempt(&self.dir, attempt)?;
        Ok(true)
    }

    pub(crate) fn readiness_is_published(&self, attempt: u64, address: &str) -> bool {
        self.attempt.load(Ordering::SeqCst) == attempt
            && self
                .published
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .is_some_and(|(generation, published)| {
                    *generation == attempt && published == address
                })
    }

    /// Current attempt token for assertions against real server attempts.
    #[cfg(test)]
    pub(crate) fn test_attempt(&self) -> u64 {
        self.attempt.load(Ordering::SeqCst)
    }

    /// Arm a one-shot failure before the next running-state write.
    #[cfg(test)]
    pub(crate) fn fail_next_publication(&self) {
        self.publication_failure.store(1, Ordering::SeqCst);
    }

    /// Whether an injected publication failure has been consumed.
    #[cfg(test)]
    pub(crate) fn publication_failed(&self) -> bool {
        self.publication_failure.load(Ordering::SeqCst) == 2
    }

    /// Whether the start controller is waiting for an existing owner's
    /// readiness in a test.
    #[cfg(test)]
    pub(crate) fn test_start_waiting(&self) -> bool {
        std::fs::remove_file(self.dir.join("start-waiting")).is_ok()
    }

    /// Stop a test owner without waiting for the current test process to exit.
    #[cfg(test)]
    pub(crate) async fn stop_test_listener(&self) {
        let reply = super::ipc::transact(&self.dir, "STOP", std::time::Duration::from_secs(5))
            .await
            .expect("stop test listener");
        assert_eq!(reply, "OK stopped");
    }

    /// Record readiness (proxy bound and serving) for the current attempt.
    #[cfg(test)]
    pub(crate) fn publish_running(&self, address: &str) -> Result<()> {
        let attempt = self.attempt.load(Ordering::SeqCst);
        self.publish_running_attempt(attempt, address)
    }
}

/// Whether some live process holds the owner lock — the *only* liveness
/// oracle. Never inspects a PID.
pub(crate) fn owner_is_live(dir: &Path) -> anyhow::Result<bool> {
    let lock_path = dir.join(state_dir::LOCK_FILE);
    let file = match OpenOptions::new().read(true).write(true).open(&lock_path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err).with_context(|| format!("opening {}", lock_path.display())),
    };
    match ::tor_socks5::persist::file_lock::try_lock(&file) {
        Ok(()) => {
            // Released now: closing alone may free it later on Windows.
            ::tor_socks5::persist::file_lock::unlock(&file).context("releasing owner probe")?;
            Ok(false)
        }
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(err) => Err(err).context("checking owner lock"),
    }
}
