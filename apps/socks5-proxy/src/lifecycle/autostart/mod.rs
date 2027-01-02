//! Per-user autostart registration for the desktop binary: launch the
//! proxy at desktop logon for the *current user only*, with no
//! administrator rights and no start/stop process control of its own.
//!
//! # Platform mechanism (per OS)
//!
//! * **Windows**: an `HKCU` value under
//!   `Software\Microsoft\Windows\CurrentVersion\Run` (per-user logon Run
//!   key; no admin, no service, no scheduled task).
//! * **Linux**: an XDG autostart entry
//!   (`$XDG_CONFIG_HOME/autostart/tor-socks5-lc-<hash>.desktop`). XDG
//!   autostart is chosen over `systemd --user` because it is a plain
//!   per-user file, needs no session bus or unit manager to be running,
//!   and carries no start/stop semantics this module would have to
//!   exercise.
//! * **macOS**: a LaunchAgent
//!   (`$HOME/Library/LaunchAgents/app.tor-socks5.lc-<hash>.plist` with
//!   `RunAtLoad`).
//!
//! Every mechanism stores *only* the pinned program arguments: the
//! absolute (canonicalised) path of [`std::env::current_exe`], the
//! canonical `--config <path>` (`enable` requires the config file to exist;
//! `enabled`/`disable` tolerate a deleted file, mirroring
//! [`super::state_dir::canonical_config_for`]), and at most the safe
//! upstream egress overrides (`--upstream HOST:PORT` / `--no-upstream`).
//!
//! # Security model
//!
//! * **No secrets are ever persisted.** `--upstream-user` /
//!   `--upstream-pass` are rejected *explicitly, before any write*.
//! * **Only safe overrides are carried.** `--angel` / `--pid-file`
//!   change the launch mode of the spawned process and are rejected; the
//!   logon launcher itself already starts the process outside a
//!   terminal.
//! * **Config-scoped.** The registration name embeds the lifecycle hash
//!   of the canonical config path (same hash as the state directory), so
//!   two configs never fight over one entry; `enable` refreshes its own
//!   entry in place (idempotent), `disable` removes exactly that entry
//!   and treats an absent entry as success.
//! * **Validated escaping.** The upstream override is validated
//!   (`host:port`, no quotes/backslashes/control characters) before it
//!   may reach any launcher string; per-platform encoding lives in the
//!   platform submodules (Run-key command-line quoting, `Exec=` Desktop
//!   Entry quoting, plist XML escaping). Paths that are not valid UTF-16
//!   losslessly are rejected rather than lossily stored (Windows).
//! * **Honest `enabled`.** `enabled` reports `true` only when the stored
//!   entry matches this binary and config — either with no overrides or
//!   with exactly the safe egress options (`--no-upstream`, or
//!   `--upstream HOST:PORT` that passes validation); a stale or foreign
//!   entry reports `false` (and `enable` overwrites it).
//!
//! No registry writes, process launches or service control happen
//! outside the platform `enable`/`disable` writers; no Cargo, test-shell
//! or workspace changes are part of this module.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

#[cfg(target_os = "macos")]
#[path = "launchd.rs"]
mod launchd;
#[cfg(windows)]
#[path = "windows.rs"]
mod windows;
#[cfg(all(unix, not(target_os = "macos")))]
#[path = "xdg.rs"]
mod xdg;

/// Is autostart registered for this canonical config with exactly this
/// binary and at most the safe egress overrides (`--no-upstream`, or a
/// validated `--upstream HOST:PORT`)? A stale or foreign entry (different
/// exe path, different config, or any other command line) is `false`.
pub(crate) fn enabled(config: &Path) -> Result<bool> {
    let canonical = canonical_config(config)?;
    let Some(stored) = platform()?.stored_argv(&canonical)? else {
        return Ok(false);
    };
    Ok(registration_matches(&stored, &canonical))
}

/// Does `stored` name this binary and this config, followed by at most
/// one safe egress override form?
fn registration_matches(stored: &[String], canonical_config: &Path) -> bool {
    let Ok(argv) = expected_argv(canonical_config, &[]) else {
        return false;
    };
    let Some(tail) = stored.strip_prefix(argv.as_slice()) else {
        return false;
    };
    match tail {
        [] => true,
        [flag] => flag == "--no-upstream",
        [flag, upstream] => flag == "--upstream" && validate_upstream(upstream).is_ok(),
        _ => false,
    }
}

/// Register (or refresh) logon autostart for this canonical config,
/// carrying the given CLI's safe overrides only. Idempotent: writing the
/// same registration twice leaves an identical entry.
pub(crate) fn enable(config: &Path, cli: &crate::cli::Cli) -> Result<()> {
    // Secrets are rejected before anything else, so no write can ever
    // begin while a secret-bearing override is present.
    if cli.upstream_user.is_some() || cli.upstream_pass.is_some() {
        bail!(
            "refusing to persist autostart with secret-bearing overrides \
             (--upstream-user / --upstream-pass): secrets are never written to disk; \
             place them in the config file instead"
        );
    }
    if cli.angel || cli.pid_file.is_some() {
        bail!(
            "--angel / --pid-file are lifecycle launch-mode flags and are not \
             carried into logon autostart"
        );
    }
    require_existing_config(config)?;
    let canonical = canonical_config(config)?;
    let mut overrides: Vec<String> = Vec::new();
    if let Some(upstream) = cli.upstream.as_deref() {
        validate_upstream(upstream)?;
        overrides.push("--upstream".into());
        overrides.push(upstream.into());
    }
    if cli.no_upstream {
        overrides.push("--no-upstream".into());
    }
    let argv = expected_argv(&canonical, &overrides)?;
    platform()?.install(&canonical, &argv)
}

/// Remove the autostart entry for this canonical config. Idempotent: an
/// absent entry is a successful no-op. Never touches any other config's
/// entry and never starts or stops a process.
pub(crate) fn disable(config: &Path) -> Result<()> {
    let canonical = canonical_config(config)?;
    platform()?.remove(&canonical)
}

/// Canonical config path resolution. `enabled` and `disable` use the
/// tolerant resolution ([`super::canonical_config_for`]) so a deleted
/// config file does not strand its registration; `enable` additionally
/// requires the file to exist (a typo must not silently register).
fn canonical_config(config: &Path) -> Result<PathBuf> {
    super::canonical_config_for(Some(config))
}

/// Require the config file to exist before any registration is written.
fn require_existing_config(config: &Path) -> Result<()> {
    anyhow::ensure!(
        std::fs::metadata(config).is_ok(),
        "config file {} must exist to enable autostart",
        config.display()
    );
    Ok(())
}

/// Absolute path of the running binary, canonicalised. Symbolic links in
/// the path are resolved so the stored entry names the real image.
fn program_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("resolving the current executable path")?;
    let canonical = exe
        .canonicalize()
        .with_context(|| format!("resolving executable path {}", exe.display()))?;
    anyhow::ensure!(
        !canonical.as_os_str().is_empty(),
        "canonical executable path is empty"
    );
    Ok(canonical)
}

/// The exact command line any launcher must store: the absolute binary,
/// the canonical `--config`, then the validated safe overrides.
fn expected_argv(canonical_config: &Path, overrides: &[String]) -> Result<Vec<String>> {
    let program_path = program_path()?;
    let program = program_path
        .to_str()
        .context("executable path is not valid Unicode; refusing to store a lossy path")?;
    let config = canonical_config
        .to_str()
        .context("config path is not valid Unicode; refusing to store a lossy path")?;
    let mut argv = vec![program.to_owned(), "--config".into(), config.to_owned()];
    argv.extend(overrides.iter().cloned());
    Ok(argv)
}

/// Validate a `--upstream HOST:PORT` override before it may be persisted:
/// non-empty `host:port` with a numeric port, and none of the characters
/// that could escape quoting on any target launcher (quotes, backslash,
/// control characters, shell metacharacters).
pub(crate) fn validate_upstream(upstream: &str) -> Result<()> {
    anyhow::ensure!(
        !upstream.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '\\' | '$' | '`' | '|' | '&' | ';' | '<' | '>' | '@' | '/'
                )
        }),
        "upstream override {upstream:?} contains characters that cannot be safely quoted \
         (credential, path-separator or whitespace characters are never persisted)"
    );
    let Some((host, port)) = upstream.rsplit_once(':') else {
        bail!("upstream override must be HOST:PORT, got {upstream:?}");
    };
    anyhow::ensure!(!host.is_empty(), "upstream host must not be empty");
    port.parse::<u16>()
        .with_context(|| format!("upstream port must be numeric, got {port:?}"))?;
    Ok(())
}

/// Lifecycle-scoped entry name: the same canonical-config hash the state
/// directory uses, so registrations are strictly config-scoped.
fn entry_id(canonical_config: &Path) -> String {
    super::state_dir::dir_name_for(canonical_config)
}

/// Per-platform registration backend (file-scoped, never starts or
/// stops anything).
trait Platform {
    /// The argv stored for this canonical config, when an entry exists.
    fn stored_argv(&self, canonical_config: &Path) -> Result<Option<Vec<String>>>;
    fn install(&self, canonical_config: &Path, argv: &[String]) -> Result<()>;
    fn remove(&self, canonical_config: &Path) -> Result<()>;
}

#[cfg(target_os = "macos")]
fn platform() -> Result<&'static dyn Platform> {
    Ok(&launchd::LaunchAgent)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform() -> Result<&'static dyn Platform> {
    Ok(&xdg::XdgAutostart)
}

#[cfg(windows)]
fn platform() -> Result<&'static dyn Platform> {
    Ok(&windows::HkcuRun)
}

#[cfg(not(any(unix, windows)))]
fn platform() -> Result<&'static dyn Platform> {
    bail!("logon autostart is not supported on this platform")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_recognises_safe_override_forms() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("node.ktav");
        std::fs::write(&config, b"").expect("config file");
        let canonical = config.canonicalize().expect("canonical");
        let base = expected_argv(&canonical, &[]).expect("argv");
        assert!(registration_matches(&base, &canonical));
        let mut no_upstream = base.clone();
        no_upstream.push("--no-upstream".into());
        assert!(registration_matches(&no_upstream, &canonical));
        let mut upstream = base.clone();
        upstream.extend(["--upstream".into(), "127.0.0.1:9050".into()]);
        assert!(registration_matches(&upstream, &canonical));
        let mut foreign = base;
        foreign.push("--angel".into());
        assert!(!registration_matches(&foreign, &canonical));
    }

    #[test]
    fn upstream_accepts_plain_and_ipv6_forms() {
        validate_upstream("127.0.0.1:9050").expect("plain upstream is safe");
        validate_upstream("[::1]:9050").expect("bracketed IPv6 upstream is safe");
    }

    #[test]
    fn upstream_rejects_quoting_and_metacharacters() {
        for bad in [
            "127.0.0.1:9050; rm -rf /",
            "host:9050 & calc",
            "host'name:9050",
            "host\"name:9050",
            "host\\name:9050",
            "host:9050\n",
            "127.0.0.1",
            ":9050",
            "host:notaport",
        ] {
            assert!(validate_upstream(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn argv_pins_absolute_program_and_canonical_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("node.ktav");
        std::fs::write(&config, b"").expect("config file");
        let argv = expected_argv(&config.canonicalize().expect("canonical"), &[]).expect("argv");
        assert_eq!(argv[1], "--config");
        let stored: &Path = Path::new(&argv[2]);
        assert!(stored.is_absolute(), "config must be absolute: {stored:?}");
        assert!(
            Path::new(&argv[0]).is_absolute(),
            "program must be absolute"
        );
    }

    #[test]
    fn argv_carries_only_the_given_overrides() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("node.ktav");
        std::fs::write(&config, b"").expect("config file");
        let overrides = vec!["--upstream".to_owned(), "127.0.0.1:9050".to_owned()];
        let argv =
            expected_argv(&config.canonicalize().expect("canonical"), &overrides).expect("argv");
        assert_eq!(&argv[3..], &overrides[..]);
    }

    #[test]
    fn entry_id_is_scoped_to_the_canonical_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.ktav");
        let b = dir.path().join("b.ktav");
        std::fs::write(&a, b"").expect("a");
        std::fs::write(&b, b"").expect("b");
        assert_ne!(
            entry_id(&a.canonicalize().expect("a")),
            entry_id(&b.canonicalize().expect("b")),
            "different configs must get different entries"
        );
    }

    #[test]
    fn canonical_config_survives_a_deleted_config_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("gone.ktav");
        std::fs::write(&config, b"").expect("config file");
        let before = config.canonicalize().expect("canonical while present");
        std::fs::remove_file(&config).expect("delete");
        let after = super::super::canonical_config_for(Some(&config)).expect("canonical");
        assert_eq!(
            after, before,
            "deleted config must resolve to the same stable absolute path"
        );
        // enable must still refuse: the file is gone.
        assert!(require_existing_config(&config).is_err());
        // A fresh file resolves identically, so the entry re-attaches.
        std::fs::write(&config, b"").expect("recreate");
        let again = canonical_config(&config).expect("canonical");
        assert_eq!(again, before);
    }
}
