//! Free-function mutation entry points for the bridge health store.
//!
//! [`apply`] keeps its historical contract (always persist the mutated
//! snapshot). [`apply_if_changed`] lets a caller whose mutation may be a
//! no-op (for example an observation drain with nothing to record) skip
//! the disk write: the closure returns `true` when the store changed and
//! the snapshot must be published, `false` when the loaded store already
//! matches what should be on disk. The store is still loaded and validated
//! first, so an unreadable/corrupt history file keeps returning `Err`.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use bridge_store::BridgeStore;

use persist_lock::{PathLock, CLI_LOCK_WAIT};

use super::{global, run_writer};

/// Apply a mutation through the single writer for `config_path` (the
/// server-run writer takes precedence over the app's global writer);
/// otherwise fall back to a locked whole-file RMW on the blocking pool.
pub(crate) async fn apply(
    config_path: &Path,
    apply: impl FnOnce(&mut BridgeStore) + Send + 'static,
) -> Result<()> {
    apply_if_changed(config_path, move |store| {
        apply(store);
        true
    })
    .await
}

/// Like [`apply`], but the closure returns `true` if the store was
/// modified and must be published, `false` if nothing changed. On `false`
/// the history file is still loaded and validated (so an unreadable file
/// still returns `Err`), but no save/disk write is performed.
pub async fn apply_if_changed<F>(config_path: &Path, apply: F) -> Result<()>
where
    F: FnOnce(&mut BridgeStore) -> bool + Send + 'static,
{
    let resolved = BridgeStore::resolve_path(config_path);
    match (run_writer::run_current(), global()) {
        (Some(w), _) | (None, Some(w)) if w.path() == resolved => w.apply_if_changed(apply).await,
        _ => crate::workers::run_fallible_blocking(move || {
            #[cfg(any(test, feature = "test-seams"))]
            crate::test_seams::park_if_armed(crate::test_seams::Site::PreAcquire, &resolved);
            let lock = PathLock::acquire_bounded(&resolved, CLI_LOCK_WAIT)
                .context("bridge health store write lock")?;
            let mut store = BridgeStore::load(resolved.clone())?;
            #[cfg(any(test, feature = "test-seams"))]
            crate::test_seams::park_if_armed(crate::test_seams::Site::PostLoad, &resolved);
            let changed = apply(&mut store);
            let saved = if changed { store.save() } else { Ok(()) };
            drop(store);
            drop(lock);
            saved
        })
        .await
        .map_err(|join_error| anyhow!("bridge health store write task failed: {join_error}"))?,
    }
}
