//! The config files as text, for an administrator who edits them whole. A new
//! text is loaded together with the other files before it replaces the old one.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use persist_lock::{PathLock, CLI_LOCK_WAIT};

use crate::{bridges_file, legacy, onion_file, Config};

/// One of the files that make up a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFile {
    /// The main config.
    Main,
    /// Bridge lines, their sources and thresholds.
    Bridges,
    /// Onion services with their secret keys.
    Onion,
}

impl ConfigFile {
    /// The file that belongs to the main config at `config_path`.
    pub fn path(self, config_path: &Path) -> PathBuf {
        match self {
            Self::Main => config_path.to_path_buf(),
            Self::Bridges => Config::bridges_path(config_path),
            Self::Onion => Config::onion_path(config_path),
        }
    }

    /// The text as it is, secrets included; empty when the file is missing,
    /// which means built-in defaults.
    pub fn read(self, config_path: &Path) -> Result<String> {
        match fs::read_to_string(self.path(config_path)) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(String::new()),
            read => read.context("read the config file"),
        }
    }

    /// Replaces the text. `check` sees the configuration as it would load with
    /// it; nothing is written when it does not load or `check` fails.
    pub fn write(
        self,
        config_path: &Path,
        text: &str,
        check: impl FnOnce(&Config) -> Result<()>,
    ) -> Result<()> {
        let _main =
            PathLock::acquire_bounded(config_path, CLI_LOCK_WAIT).context("config write lock")?;
        let _onion = PathLock::acquire_bounded(&Config::onion_path(config_path), CLI_LOCK_WAIT)
            .context("onion services file lock")?;
        self.write_locked(config_path, text, check)
    }

    pub(crate) fn write_locked(
        self,
        config_path: &Path,
        text: &str,
        check: impl FnOnce(&Config) -> Result<()>,
    ) -> Result<()> {
        self.check_locked(config_path, text, check)?;
        let path = self.path(config_path);
        match self {
            Self::Onion => onion_file::write_private_atomic(&path, text),
            Self::Main | Self::Bridges => bridges_file::write_atomic(&path, text),
        }
    }

    pub(crate) fn check_locked(
        self,
        config_path: &Path,
        text: &str,
        check: impl FnOnce(&Config) -> Result<()>,
    ) -> Result<()> {
        check(&self.compose(config_path, text)?)
    }

    /// The configuration on disk, with `text` in place of this file.
    fn compose(self, config_path: &Path, text: &str) -> Result<Config> {
        let main = match self {
            Self::Main => text.to_owned(),
            _ => Self::Main.read(config_path)?,
        };
        legacy::check(&main, config_path)?;
        let mut cfg: Config = ktav::from_str(&main).context("parse the main config")?;
        cfg.set_config_dir(config_path)?;
        cfg.bridges = match self {
            Self::Bridges => ktav::from_str(text).context("parse the bridges file")?,
            _ => bridges_file::load(config_path)?,
        };
        cfg.onion_services = match self {
            Self::Onion => onion_file::parse(text).context("parse the onion services file")?,
            _ => onion_file::load(config_path)?,
        };
        cfg.onion_services_loaded = true;
        Ok(cfg)
    }
}

#[cfg(test)]
#[path = "tests/config_text.rs"]
mod tests;
