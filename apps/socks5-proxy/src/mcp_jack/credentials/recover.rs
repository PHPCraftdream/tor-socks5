//! Starting again after a crash or a power loss.
//!
//! The durable store refuses to open while the marker of a dead owner exists,
//! and requests admitted before the crash must not run twice. A signature is
//! good for the window on both sides of its time, so twice the window after
//! the last admission none of them is accepted any more. Until then the
//! listener stays closed; after that a new history is as safe as the lost one.

use std::time::Duration;

use super::*;

/// The history of the dead owner, kept until the quiet pause has been served.
/// Stores the pause deadline in Unix epoch seconds so a retry after a failed
/// start still enforces the remaining pause.
const CRASHED: &str = "nonces.bin.crashed";
const REPLAYABLE: Duration = Duration::from_secs(2 * DEFAULT_WINDOW_SECONDS as u64 + 1);

/// Replaces the history an owner that did not close left behind. Returns how
/// long the listener has to stay closed and the crash marker path (if still
/// present) to remove once the pause has been fully served.
pub(crate) fn recover(cfg: &Config) -> Result<(Duration, Option<PathBuf>)> {
    recover_with_clock(cfg, SystemTime::now(), now)
}

pub(super) fn recover_with_clock(
    cfg: &Config,
    at: SystemTime,
    clock: fn() -> i64,
) -> Result<(Duration, Option<PathBuf>)> {
    let place = cfg.mcp_jack_dir();
    if !exists(&place.join(format!("{NONCES}.owner")))? && !exists(&place.join(CRASHED))? {
        return Ok((Duration::ZERO, None));
    }
    let dir = directory(cfg, false)?;
    // Held by every owner for its whole life: whoever left the marker is gone.
    let _lock = deployment_lock_wait_sync(
        &dir,
        SERVER_LOCK_WAIT,
        SERVER_LOCK_POLL_INITIAL,
        SERVER_LOCK_POLL_MAX,
    )?;
    let (store, crashed) = (dir.join(NONCES), dir.join(CRASHED));
    let marker = dir.join(format!("{NONCES}.owner"));

    let has_owner = exists(&marker)?;
    let has_crashed = exists(&crashed)?;
    let has_store = exists(&store)?;

    // If a previous start already created a fresh store and left a pending
    // pause deadline in `nonces.bin.crashed`, read the remaining pause from it.
    if has_crashed && !has_owner && has_store {
        check_file(&crashed)?;
        let raw =
            fs::read_to_string(&crashed).with_context(|| format!("read {}", crashed.display()))?;
        let remaining = match raw.trim().parse::<u64>().ok() {
            Some(deadline_secs) => {
                let now = at.duration_since(UNIX_EPOCH).unwrap_or_default();
                Duration::from_secs(deadline_secs).saturating_sub(now)
            }
            // Legacy/interrupted crash history without a deadline: fall back to
            // full replayable window from its mtime.
            None => {
                let last_admission = fs::metadata(&crashed)?.modified()?;
                let passed = at.duration_since(last_admission).unwrap_or_default();
                REPLAYABLE.saturating_sub(passed)
            }
        };
        if remaining.is_zero() {
            fs::remove_file(&crashed)?;
            #[cfg(unix)]
            File::open(&dir)?.sync_all()?;
            Ok((Duration::ZERO, None))
        } else {
            // Rewrite deadline with current wall clock if we fell back to mtime.
            if raw.trim().parse::<u64>().is_err() {
                write_deadline(&crashed, at, remaining)?;
            }
            Ok((remaining, Some(crashed)))
        }
    } else {
        // Fresh crash recovery: rename the dead owner's store to `crashed`,
        // remove the owner marker, initialize a new store, and persist the
        // pause deadline in `crashed` until the pause has been served.
        let mut last_admission = None;
        for path in [&store, &crashed] {
            if exists(path)? {
                check_file(path)?;
                last_admission = last_admission.max(Some(fs::metadata(path)?.modified()?));
            }
        }
        let last_admission = last_admission.context("the mcp-jack nonce history is missing")?;

        if has_store && (has_owner || !has_crashed) {
            fs::rename(&store, &crashed)?;
        }
        if has_owner {
            check_file(&marker)?;
            fs::remove_file(&marker)?;
        }
        if !exists(&store)? {
            SharedDurableNonceStore::initialize_unused(&store, &options(cfg), Box::new(clock))
                .map_err(|e| anyhow!("initialize mcp-jack durable nonces: {e:?}"))?;
        }
        // A clock that went back proves nothing: wait in full.
        let passed = at.duration_since(last_admission).unwrap_or_default();
        let remaining = REPLAYABLE.saturating_sub(passed);
        if remaining.is_zero() {
            fs::remove_file(&crashed)?;
            #[cfg(unix)]
            File::open(&dir)?.sync_all()?;
            Ok((Duration::ZERO, None))
        } else {
            write_deadline(&crashed, at, remaining)?;
            #[cfg(unix)]
            File::open(&dir)?.sync_all()?;
            Ok((remaining, Some(crashed)))
        }
    }
}

fn write_deadline(crashed: &Path, at: SystemTime, remaining: Duration) -> Result<()> {
    let total = at
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_add(remaining);
    // Whole seconds, rounded up: never shorter than what is left.
    let deadline = total
        .as_secs()
        .saturating_add(u64::from(total.subsec_nanos() != 0));
    fs::write(crashed, format!("{deadline}\n"))
        .with_context(|| format!("write {}", crashed.display()))
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("stat {}", path.display())),
    }
}
