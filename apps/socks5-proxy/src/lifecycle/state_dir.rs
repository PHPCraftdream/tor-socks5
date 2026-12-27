//! Owner-private on-disk state directory, one per canonical config file.
//!
//! Layout (all names [`pub`-crate internal](self)):
//!
//! ```text
//! <base>/<lc-<hash16>/
//!     owner.lock      OS file lock; its holder is the single owner
//!     state.txt       readiness/status record (pid, address, started, config)
//!     command.sock    Unix control socket (Unix only; Windows uses a
//!                     named pipe outside the directory, see `ipc.rs`)
//!     logs/           named logs of detached replacement spawns
//! ```
//!
//! The directory name is a hash of the *canonicalised* config path so two
//! different config files never share state. The hash is not a security
//! boundary: the full canonical path is stored inside `state.txt` and
//! re-verified on every read, so a hash collision or a copied directory
//! cannot make one config's controller drive another's instance.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

pub(super) const LOCK_FILE: &str = "owner.lock";
pub(super) const STATE_FILE: &str = "state.txt";
/// Unix only: Windows IPC uses a named pipe outside the directory (see
/// `ipc.rs`), so the path name would be dead code there.
#[cfg(unix)]
pub(super) const SOCKET_FILE: &str = "command.sock";
pub(super) const LOGS_DIR: &str = "logs";

/// Hash of the canonical config path, rendered as `lc-<16 hex digits>`.
pub(super) fn dir_name_for(canonical_config: &Path) -> String {
    let mut hasher = DefaultHasher::new();
    canonical_config.hash(&mut hasher);
    format!("lc-{:016x}", hasher.finish())
}

/// User-scoped base directory for lifecycle state.
fn base_dir() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
            return Ok(PathBuf::from(runtime).join("tor-socks5").join("lifecycle"));
        }
        if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
            return Ok(PathBuf::from(data).join("tor-socks5").join("lifecycle"));
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .context("neither XDG_RUNTIME_DIR, XDG_DATA_HOME nor HOME is set")?;
        Ok(home.join(".local/share/tor-socks5/lifecycle"))
    }
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .context("LOCALAPPDATA is not set")?;
        Ok(local.join("tor-socks5").join("lifecycle"))
    }
}

/// State directory for a canonical config path (not created).
pub(super) fn state_dir_for(canonical_config: &Path) -> Result<PathBuf> {
    Ok(base_dir()?.join(dir_name_for(canonical_config)))
}

/// Canonicalise the effective config path without touching its contents.
///
/// If the path no longer exists (`NotFound`), a stable absolute path is
/// still derived: the nearest existing ancestor is canonicalised and the
/// missing trailing components are appended onto it (on Windows the
/// resulting path therefore carries the identical `\\?\` prefix a
/// canonical path would). This lets `enabled`/`disable` address an
/// autostart entry whose config file was deleted, instead of stranding
/// the registration. Every other error propagates unchanged.
pub(crate) fn canonical_config_for(config_override: Option<&Path>) -> Result<PathBuf> {
    let resolved = crate::config::Config::resolve_path(config_override);
    match std::fs::canonicalize(&resolved) {
        Ok(canonical) => {
            if canonical.as_os_str().is_empty() {
                bail!("canonical config path is empty");
            }
            Ok(canonical)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => canonical_for_missing(&resolved)
            .with_context(|| format!("resolving config path {}", resolved.display())),
        Err(e) => {
            Err(anyhow::Error::new(e)
                .context(format!("resolving config path {}", resolved.display())))
        }
    }
}

/// Derive a stable absolute path for a config that does not exist:
/// canonicalise the nearest existing ancestor and append the missing
/// components back onto it, preserving the canonical (e.g. `\\?\` on
/// Windows) prefix of the canonical ancestor.
fn canonical_for_missing(resolved: &Path) -> Result<PathBuf> {
    let resolved = std::path::absolute(resolved)?;
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = resolved.clone();
    loop {
        if probe.as_os_str().is_empty() {
            bail!("no existing ancestor to canonicalise from");
        }
        if probe.try_exists()? {
            break;
        }
        let component = probe
            .file_name()
            .map(|c| c.to_owned())
            .with_context(|| format!("no existing ancestor for {}", resolved.display()))?;
        missing.push(component);
        if !probe.pop() {
            bail!("no existing ancestor to canonicalise from");
        }
    }
    let canonical = probe
        .canonicalize()
        .with_context(|| format!("canonicalising ancestor {}", probe.display()))?;
    let mut canonical = canonical;
    for component in missing.iter().rev() {
        canonical.push(component);
    }
    anyhow::ensure!(
        !canonical.as_os_str().is_empty(),
        "canonical config path is empty"
    );
    Ok(canonical)
}

/// Canonicalise the config and create (or harden) the owner-private state
/// directory for it. On Unix the directory is forced to `0700` on every use,
/// so a directory created by an older/looser version is tightened too.
pub(super) fn ensure_state_dir(config_override: Option<&Path>) -> Result<(PathBuf, PathBuf)> {
    let canonical = canonical_config_for(config_override)?;
    let dir = state_dir_for(&canonical)?;
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating state directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(&dir, perms)
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    std::fs::create_dir_all(dir.join(LOGS_DIR))?;
    validate_private_dir(&dir)?;
    Ok((dir, canonical))
}

/// Fail-closed check that a state directory is still owner-private before
/// anything trusts it (binding a socket into it, connecting to it, or
/// believing its records). On Unix this verifies the directory exists as a
/// real directory (not a symlink planted in place of one) and has no
/// group/other access bits; a `0700` directory is usable only by whoever
/// owns it, and a directory owned by anyone else cannot be written by this
/// process, so ownership is enforced by the filesystem itself.
///
/// Windows has no equivalent check with the manifest's dependency set
/// (creating or inspecting DACLs needs `Win32_Security`); the state
/// directory there relies on per-user profile inheritance, and IPC is
/// disabled entirely for that reason (see `ipc.rs`).
#[cfg(unix)]
pub(super) fn validate_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(dir).context("inspecting state directory")?;
    anyhow::ensure!(
        meta.is_dir(),
        "state directory {} is not a real directory",
        dir.display()
    );
    let mode = meta.permissions().mode();
    anyhow::ensure!(
        mode & 0o077 == 0,
        "state directory {} is not owner-private (mode {:o})",
        dir.display(),
        mode & 0o777,
    );
    Ok(())
}

/// Windows: the owner-private guarantee for the *directory* rests on
/// per-user profile inheritance; its ACL is not re-verified here (only the
/// command pipe carries an explicit owner-only DACL, see `ipc.rs`), so
/// nothing in this build claims directory-ACL hardening it does not
/// perform.
#[cfg(windows)]
pub(super) fn validate_private_dir(_dir: &Path) -> Result<()> {
    Ok(())
}
