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

#[derive(Debug)]
pub(crate) struct OwnerSession {
    /// Held open for the lifetime of the session; dropping it releases the
    /// OS lock. Never read directly — its only role is being alive until the
    /// session drops, hence the underscore (no dead-field warning).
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
        match ::tor_socks5::persist::file_lock::try_lock(&file) {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => bail!(
                "another tor-socks5 instance already owns this config \
                 (lock: {})",
                lock_path.display()
            ),
            Err(e) => return Err(e).context("locking owner lock"),
        }
        // Record the owner pid inside the lock file as display metadata.
        use std::io::Write;
        file.set_len(0).context("truncating owner lock")?;
        writeln!(file, "pid = {}", std::process::id()).context("writing owner lock")?;
        file.sync_all().ok();
        state_file::write_starting(&dir, std::process::id(), &canonical.to_string_lossy())?;
        Ok(OwnerSession { _lock: file, dir })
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

    /// Record readiness (proxy bound and serving).
    pub(crate) fn publish_running(&self, address: &str) -> Result<()> {
        state_file::write_running(&self.dir, address)
    }
}

/// Whether some live process holds the owner lock — the *only* liveness
/// oracle. Never inspects a PID.
pub(crate) fn owner_is_live(dir: &Path) -> bool {
    let lock_path = dir.join(state_dir::LOCK_FILE);
    let Ok(file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return false;
    };
    matches!(
        ::tor_socks5::persist::file_lock::try_lock(&file),
        Err(TryLockError::WouldBlock)
    )
}
