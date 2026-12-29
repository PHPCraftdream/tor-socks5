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

/// Maximum Unix socket path size, including the trailing NUL. This is below
/// the smallest common `sockaddr_un::sun_path` limit (104 bytes).
#[cfg(unix)]
const UNIX_SOCKET_PATH_MAX: usize = 100;

#[cfg(unix)]
pub(super) fn effective_uid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: `geteuid` has no preconditions and returns the caller's uid.
    unsafe { geteuid() }
}

/// Resolve the short socket path under the fixed, trusted system temp root.
#[cfg(unix)]
pub(super) fn socket_path_in(dir: &Path, temp: &Path, create_short_dir: bool) -> Result<PathBuf> {
    let ordinary = dir.join(SOCKET_FILE);
    if ordinary.as_os_str().as_encoded_bytes().len() < UNIX_SOCKET_PATH_MAX {
        return Ok(ordinary);
    }
    validate_trusted_temp_root(temp)?;
    let short_dir = temp.join(format!(".tor-socks5-{}", effective_uid()));
    socket_path_in_short_dir(dir, &short_dir, create_short_dir)
}

#[cfg(unix)]
pub(super) fn socket_path_in_short_dir(
    dir: &Path,
    short_dir: &Path,
    create_short_dir: bool,
) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let uid = effective_uid();
    if create_short_dir {
        match std::fs::DirBuilder::new().mode(0o700).create(short_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err).context("creating short command-socket directory"),
        }
    }
    let meta = std::fs::symlink_metadata(short_dir)
        .context("inspecting short command-socket directory")?;
    anyhow::ensure!(
        meta.file_type().is_dir(),
        "short command-socket directory is not a real directory"
    );
    anyhow::ensure!(
        meta.uid() == uid,
        "short command-socket directory is not owned by the current user"
    );
    let mode = meta.permissions().mode() & 0o7777;
    anyhow::ensure!(
        mode == 0o700,
        "short command-socket directory is not exactly owner-private (mode {:o})",
        mode
    );
    let short = short_dir.join(format!("{}.sock", dir_name_for(dir)));
    anyhow::ensure!(
        short.as_os_str().as_encoded_bytes().len() < UNIX_SOCKET_PATH_MAX,
        "short command-socket path exceeds the Unix socket byte limit"
    );
    Ok(short)
}

/// Validate the fixed system temp root; do not trust process `TMPDIR`.
#[cfg(unix)]
pub(super) fn validate_trusted_temp_root(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(path).context("inspecting fixed system temp directory")?;
    anyhow::ensure!(
        meta.file_type().is_dir() && meta.uid() == 0,
        "fixed system temp directory is not a root-owned real directory"
    );
    anyhow::ensure!(
        meta.permissions().mode() & 0o7777 == 0o1777,
        "fixed system temp directory must have sticky mode 1777"
    );
    Ok(())
}

/// Unix command socket path. Long roots use a short, per-uid directory in
/// fixed `/tmp` (canonicalised on macOS). Short roots use their state directory.
#[cfg(unix)]
pub(super) fn socket_path(dir: &Path, create_short_dir: bool) -> Result<PathBuf> {
    socket_path_with_temp(dir, create_short_dir, || {
        Path::new("/tmp")
            .canonicalize()
            .context("canonicalising fixed system temp directory for short command socket")
    })
}

/// Resolve `/tmp` only when the ordinary socket path will not fit. Keeping the
/// resolver injectable makes the short-path no-lookup guarantee testable.
#[cfg(unix)]
pub(super) fn socket_path_with_temp<F>(
    dir: &Path,
    create_short_dir: bool,
    resolve_temp: F,
) -> Result<PathBuf>
where
    F: FnOnce() -> Result<PathBuf>,
{
    let ordinary = dir.join(SOCKET_FILE);
    if ordinary.as_os_str().as_encoded_bytes().len() < UNIX_SOCKET_PATH_MAX {
        return Ok(ordinary);
    }
    let temp = resolve_temp()?;
    socket_path_in(dir, &temp, create_short_dir)
}

/// Hash of the canonical config path, rendered as `lc-<16 hex digits>`.
pub(super) fn dir_name_for(canonical_config: &Path) -> String {
    let mut hasher = DefaultHasher::new();
    canonical_config.hash(&mut hasher);
    format!("lc-{:016x}", hasher.finish())
}

#[cfg(all(unix, not(test)))]
pub(super) fn base_dir_for(
    data_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    if let Some(data) = data_home {
        let data_path = PathBuf::from(data);
        anyhow::ensure!(data_path.is_absolute(), "XDG_DATA_HOME must be absolute");
        return Ok(data_path.join("tor-socks5").join("lifecycle"));
    }
    let home = home.context("neither XDG_DATA_HOME nor HOME is set")?;
    let home_path = PathBuf::from(home);
    anyhow::ensure!(home_path.is_absolute(), "HOME must be absolute");
    Ok(home_path.join(".local/share/tor-socks5/lifecycle"))
}

#[cfg(not(test))]
fn base_dir() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        let data_home = std::env::var_os("XDG_DATA_HOME");
        let home = std::env::var_os("HOME");
        base_dir_for(data_home.as_deref(), home.as_deref())
    }
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .context("LOCALAPPDATA is not set")?;
        Ok(local.join("tor-socks5").join("lifecycle"))
    }
}

/// Unit tests keep lifecycle state beneath each canonical config's temporary
/// parent, which is both isolated from user state and stable across re-exec.
/// Non-test builds retain the normal per-user lifecycle root.
fn base_dir_for_config(canonical_config: &Path) -> Result<PathBuf> {
    #[cfg(test)]
    {
        let parent = canonical_config
            .parent()
            .context("canonical config path has no parent")?;
        Ok(parent.join(".tor-socks5-lifecycle-test"))
    }
    #[cfg(not(test))]
    {
        let _ = canonical_config;
        base_dir()
    }
}

/// State directory for a canonical config path (not created).
pub(super) fn state_dir_for(canonical_config: &Path) -> Result<PathBuf> {
    Ok(base_dir_for_config(canonical_config)?.join(dir_name_for(canonical_config)))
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
    let base = base_dir_for_config(&canonical)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::create_dir_all(&base)
            .with_context(|| format!("creating lifecycle base directory {}", base.display()))?;
        let meta = std::fs::symlink_metadata(&base)
            .with_context(|| format!("inspecting lifecycle base directory {}", base.display()))?;
        anyhow::ensure!(
            meta.file_type().is_dir() && meta.uid() == effective_uid(),
            "lifecycle base {} is not a current-user-owned real directory",
            base.display()
        );
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting lifecycle base {}", base.display()))?;
        let restricted = std::fs::symlink_metadata(&base)
            .with_context(|| format!("re-inspecting lifecycle base {}", base.display()))?;
        anyhow::ensure!(
            restricted.file_type().is_dir()
                && restricted.uid() == effective_uid()
                && restricted.permissions().mode() & 0o7777 == 0o700,
            "lifecycle base {} is not an owner-private real directory",
            base.display()
        );
    }
    let dir = base.join(dir_name_for(&canonical));
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("creating state directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(&dir)
            .with_context(|| format!("inspecting state directory {}", dir.display()))?;
        anyhow::ensure!(
            meta.file_type().is_dir() && meta.uid() == effective_uid(),
            "state directory {} is not a current-user-owned real directory",
            dir.display()
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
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
/// group/other access bits and belongs to the effective user. A directory
/// owned by another account is rejected even if the process can inspect it.
///
/// Windows has no equivalent check with the manifest's dependency set
/// (creating or inspecting DACLs needs `Win32_Security`); the state
/// directory there relies on per-user profile inheritance.
#[cfg(unix)]
pub(super) fn validate_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(dir).context("inspecting state directory")?;
    anyhow::ensure!(
        meta.is_dir(),
        "state directory {} is not a real directory",
        dir.display()
    );
    anyhow::ensure!(
        meta.uid() == effective_uid(),
        "state directory {} is not owned by the current user",
        dir.display()
    );
    let mode = meta.permissions().mode() & 0o7777;
    anyhow::ensure!(
        mode == 0o700,
        "state directory {} is not exactly owner-private (mode {:o})",
        dir.display(),
        mode,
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
