//! The bridge pool configuration (`lines`, `sources`, thresholds) lives in
//! its own file next to the main config: `<stem>.bridges.ktav`, the same
//! sibling convention as `<stem>.users.ktav`. The program rewrites this file
//! as the pool changes, so the hand-edited main config is left alone; only
//! the values that changed are edited, so comments in the file stay.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};

use crate::{BridgesConfig, Config, SAVE_SEQ};
use persist_lock::{PathLock, CLI_LOCK_WAIT};

/// Ktav comments are `##` lines (a single `#` is content).
pub(crate) const HEADER: &str =
    "## Bridge pool of tor-socks5: lines, sources and health thresholds.\n\
## The program rewrites this file as the pool changes; comments are preserved where possible.\n";
/// Header older versions generated. A file that still starts with it exactly
/// gets [`HEADER`] on the next save; any other text, including hand-edited
/// headers, is left alone. Also matched verbatim by the interrupted-migration
/// resume check of `config migrate`.
pub(crate) const OLD_HEADER: &str =
    "## Bridge pool of tor-socks5: lines, sources and health thresholds.\n\
## The program rewrites this file as the pool changes; comments are not kept.\n";

impl Config {
    /// Path of the bridges file that belongs to the main config at
    /// `config_path`: same directory, same stem, `.bridges.ktav` suffix.
    pub fn bridges_path(config_path: &Path) -> PathBuf {
        let dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        let stem = config_path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "tor-socks5".to_owned());
        dir.join(format!("{stem}.bridges.ktav"))
    }

    /// Write only the bridges file of the main config at `config_path`.
    /// Everything that changes the bridge pool at run time goes through
    /// this, so the main config is never rewritten behind the operator's
    /// back. Atomic like [`Config::write`].
    pub fn write_bridges(&self, config_path: &Path) -> Result<()> {
        let path = Self::bridges_path(config_path);
        let old = fs::read_to_string(&path).ok();
        let old = old.map(|text| match text.strip_prefix(OLD_HEADER) {
            Some(rest) => format!("{HEADER}{rest}"),
            None => text,
        });
        let body = persist_lock::render_update_with_defaults(
            old.as_deref(),
            &self.bridges,
            &BridgesConfig::default(),
            HEADER,
        )
        .context("serialise bridges config to Ktav")?;
        write_atomic(&path, &body)
    }

    /// The text [`Config::write_bridges`] puts in a bridges file that does not
    /// exist yet.
    pub(crate) fn bridges_text(&self) -> Result<String> {
        let body = ktav::to_string(&self.bridges).context("serialise bridges config to Ktav")?;
        Ok(format!("{HEADER}{body}"))
    }

    /// Create the default configuration at `path` if the main config file
    /// is missing, and return the configuration now on disk. Used by
    /// `service install` and the default-file fallback of
    /// [`Config::load_with_override`] so a fresh install also gets the
    /// sibling bridges file, not just the main config. The existing main
    /// config is left alone (it is re-read and returned); the existing
    /// bridges pool is always preserved.
    pub fn create_default(path: &Path) -> Result<Self> {
        let _lock = PathLock::acquire_bounded(path, CLI_LOCK_WAIT)
            .context("config write lock while creating the default config")?;
        if path.try_exists()? {
            return Self::from_file(path)
                .with_context(|| format!("loading config from {}", path.display()));
        }
        let config = Config {
            bridges: load(path)?,
            onion_services: crate::onion_file::load(path)?,
            onion_services_loaded: true,
            // Both helpers fall back to their built-in defaults when the
            // sibling file is missing, so this is safe for a fresh install.
            ..Self::default()
        };
        let bridges_path = Self::bridges_path(path);
        if !bridges_path.try_exists()? {
            write_atomic(&bridges_path, &config.bridges_text()?)
                .with_context(|| format!("creating bridges file {}", bridges_path.display()))?;
        }
        config
            .write_main(path)
            .with_context(|| format!("creating default config at {}", path.display()))?;
        Ok(config)
    }
}

/// Read the bridges file of the main config at `config_path`. A missing file
/// is not an error: it means "built-in defaults" (no lines, default sources).
pub(crate) fn load(config_path: &Path) -> Result<BridgesConfig> {
    let path = Config::bridges_path(config_path);
    match fs::read_to_string(&path) {
        Ok(src) => {
            ktav::from_str(&src).with_context(|| format!("parsing bridges file {}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BridgesConfig::default()),
        Err(error) => {
            Err(error).with_context(|| format!("reading bridges file {}", path.display()))
        }
    }
}

/// Atomic text write through [`persist_lock::TempFileGuard`]: a sibling temp
/// held under an advisory lock for the whole create→rename span, then an
/// atomic rename, so readers see the old or the new full file, never a torn
/// one.
pub(crate) fn write_atomic(path: &Path, body: &str) -> Result<()> {
    let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut guard = persist_lock::TempFileGuard::create(path, seq)?;
    guard.write_all(body.as_bytes())?;
    guard.finish()?;
    Ok(())
}

#[cfg(test)]
#[path = "bridges_file_tests.rs"]
mod tests;
