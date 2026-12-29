//! Starting again after a crash or a power loss.
//!
//! The durable store refuses to open while the marker of a dead owner exists,
//! and requests admitted before the crash must not run twice. A signature is
//! good for the window on both sides of its time, so twice the window after
//! the last admission none of them is accepted any more. Until then the
//! listener stays closed; after that a new history is as safe as the lost one.

use std::time::Duration;

use super::*;

/// The history of the dead owner, kept until the new one exists.
const CRASHED: &str = "nonces.bin.crashed";
const REPLAYABLE: Duration = Duration::from_secs(2 * DEFAULT_WINDOW_SECONDS as u64 + 1);

/// Replaces the history an owner that did not close left behind. Returns how
/// long the listener has to stay closed.
pub(crate) fn recover(cfg: &Config) -> Result<Duration> {
    recover_with_clock(cfg, SystemTime::now(), now)
}

pub(super) fn recover_with_clock(
    cfg: &Config,
    at: SystemTime,
    clock: fn() -> i64,
) -> Result<Duration> {
    let place = cfg.mcp_jack_dir();
    if !exists(&place.join(format!("{NONCES}.owner")))? && !exists(&place.join(CRASHED))? {
        return Ok(Duration::ZERO);
    }
    let dir = directory(cfg, false)?;
    // Held by every owner for its whole life: whoever left the marker is gone.
    let _lock = deployment_lock(&dir)?;
    let (store, crashed) = (dir.join(NONCES), dir.join(CRASHED));
    let marker = dir.join(format!("{NONCES}.owner"));

    // Every admission rewrites the store before it is answered.
    let mut last_admission = None;
    for path in [&store, &crashed] {
        if exists(path)? {
            check_file(path)?;
            last_admission = last_admission.max(Some(fs::metadata(path)?.modified()?));
        }
    }
    let last_admission = last_admission.context("the mcp-jack nonce history is missing")?;

    // An interruption at any point leaves the marker or the old history, so
    // the next start comes here again.
    if exists(&store)? && (exists(&marker)? || !exists(&crashed)?) {
        fs::rename(&store, &crashed)?;
    }
    if exists(&marker)? {
        check_file(&marker)?;
        fs::remove_file(&marker)?;
    }
    if !exists(&store)? {
        SharedDurableNonceStore::initialize_unused(&store, &options(cfg), Box::new(clock))
            .map_err(|e| anyhow!("initialize mcp-jack durable nonces: {e:?}"))?;
    }
    fs::remove_file(&crashed)?;
    #[cfg(unix)]
    File::open(&dir)?.sync_all()?;
    // A clock that went back proves nothing: wait in full.
    let passed = at.duration_since(last_admission).unwrap_or_default();
    Ok(REPLAYABLE.saturating_sub(passed))
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("stat {}", path.display())),
    }
}
