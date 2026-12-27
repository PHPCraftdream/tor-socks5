//! Per-user default config path derivation, split out of `lib.rs`.
//!
//! Pure path computation: from the platform configuration home
//! (XDG/APPDATA) to the per-user default file
//! ([`Config::user_default_config_path`]). The resolution logic shared by
//! [`Config::load_with_override`](crate::Config::load_with_override) and
//! [`Config::resolve_path`](crate::Config::resolve_path) for the
//! no-override case also lives here, so the two always select the same
//! path.

use std::path::PathBuf;
use std::{env, fs};

use anyhow::{Context, Result};

pub(crate) const ENV_VAR: &str = "TOR_SOCKS5_CONFIG";
pub(crate) const DEFAULT_FILE: &str = "tor-socks5.ktav";
/// Subdirectory of the OS per-user configuration home that holds the
/// per-user default config ([`Config::user_default_config_path`]).
const USER_CONFIG_DIR: &str = "tor-socks5";

/// Pure derivation of the per-user configuration home from the platform
/// variables, so tests can pin the inputs without touching the process
/// environment. Mirrors the XDG spec: an empty or relative
/// `$XDG_CONFIG_HOME` counts as unset.
pub(crate) fn user_config_home_from(
    xdg_config_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if cfg!(windows) {
        // Windows has no HOME/XDG split: only the APPDATA slot is read.
        let _ = home;
        let dir = PathBuf::from(xdg_config_home?);
        (!dir.as_os_str().is_empty()).then_some(dir)
    } else {
        if let Some(xdg) = xdg_config_home {
            let dir = PathBuf::from(xdg);
            if !dir.as_os_str().is_empty() && dir.is_absolute() {
                return Some(dir);
            }
        }
        let dir = PathBuf::from(home?);
        (!dir.as_os_str().is_empty()).then(|| dir.join(".config"))
    }
}

/// The per-user configuration home the per-user default lives under:
/// `$XDG_CONFIG_HOME` (absolute, non-empty) or `$HOME/.config` on Unix,
/// `%APPDATA%` on Windows; `None` when the platform variable is unset.
fn user_config_home() -> Option<PathBuf> {
    if cfg!(windows) {
        user_config_home_from(env::var_os("APPDATA").as_deref(), None)
    } else {
        user_config_home_from(
            env::var_os("XDG_CONFIG_HOME").as_deref(),
            env::var_os("HOME").as_deref(),
        )
    }
}

impl crate::Config {
    /// Per-user default file below an already-resolved configuration home
    /// (`Some` result of [`user_config_home_from`]); exposed for tests so
    /// they can pin the inputs instead of the process environment.
    pub(crate) fn user_default_config_path_anchor(config_home: Option<PathBuf>) -> Option<PathBuf> {
        config_home.map(|dir| dir.join(USER_CONFIG_DIR).join(DEFAULT_FILE))
    }

    /// The single per-user default config file used when neither the CLI
    /// override, the env var nor a CWD `tor-socks5.ktav` applies:
    /// `<config-home>/tor-socks5/tor-socks5.ktav`. Pure path computation
    /// (no disk access); `None` when the OS configuration home cannot be
    /// determined.
    pub fn user_default_config_path() -> Option<PathBuf> {
        Self::user_default_config_path_anchor(user_config_home())
    }

    /// The default path once neither the CLI override nor the env var
    /// applies: an existing CWD `tor-socks5.ktav`, else the per-user
    /// default ([`Self::user_default_config_path`]), else the CWD path
    /// (the historical template location). Single source of truth shared
    /// by [`load_with_override`](crate::Config::load_with_override) and
    /// [`resolve_path`](crate::Config::resolve_path), so the two always
    /// select the same file.
    fn resolve_default_path() -> PathBuf {
        let cwd_path = PathBuf::from(DEFAULT_FILE);
        if cwd_path.exists() {
            // An existing CWD config keeps priority over the per-user default.
            cwd_path
        } else {
            Self::user_default_config_path().unwrap_or(cwd_path)
        }
    }

    /// Load configuration following the resolution order described in the
    /// module docs. Side-effect: when the resolved default file is missing
    /// (the per-user default, or the CWD `tor-socks5.ktav` when no per-user
    /// location is available), write out a fresh default and continue with
    /// that path — so the user gets a template they can edit instead of
    /// silently running on built-in defaults.
    #[allow(dead_code)]
    pub fn load() -> Result<crate::Loaded> {
        Self::load_with_override(None)
    }

    /// Like [`load`](Self::load), but a CLI `--config` path takes
    /// precedence over both the env var and the default-file fallback.
    pub fn load_with_override(cli_override: Option<&std::path::Path>) -> Result<crate::Loaded> {
        if let Some(path) = cli_override {
            let config = Self::from_file(path)
                .with_context(|| format!("loading config from {}", path.display()))?;
            return Ok(crate::Loaded::FromFile {
                path: path.to_path_buf(),
                config,
            });
        }
        if let Some(path) = env::var_os(ENV_VAR) {
            let path = PathBuf::from(path);
            let config = Self::from_file(&path)
                .with_context(|| format!("loading config from {}", path.display()))?;
            return Ok(crate::Loaded::FromFile { path, config });
        }

        let default_path = Self::resolve_default_path();
        if !default_path.exists() {
            if let Some(dir) = default_path.parent() {
                if !dir.as_os_str().is_empty() {
                    fs::create_dir_all(dir)
                        .with_context(|| format!("creating config directory {}", dir.display()))?;
                }
            }
            Self::create_default(&default_path).with_context(|| {
                format!("creating default config at {}", default_path.display())
            })?;
        }

        let config = Self::from_file(&default_path)
            .with_context(|| format!("loading config from {}", default_path.display()))?;
        Ok(crate::Loaded::FromFile {
            path: default_path,
            config,
        })
    }

    /// The config file a load with this CLI override would read: the
    /// override, else the `TOR_SOCKS5_CONFIG` env var, else an existing
    /// `tor-socks5.ktav` in the current directory, else the per-user
    /// default ([`Self::user_default_config_path`]; the CWD path when no
    /// per-user location exists). Does not create anything on disk; the
    /// only disk access is the existence check of the CWD default file.
    pub fn resolve_path(cli_override: Option<&std::path::Path>) -> PathBuf {
        if let Some(path) = cli_override {
            return path.to_path_buf();
        }
        if let Some(path) = env::var_os(ENV_VAR) {
            return PathBuf::from(path);
        }
        Self::resolve_default_path()
    }
}

#[cfg(test)]
#[path = "tests/user_default_path.rs"]
mod user_default_path_tests;
