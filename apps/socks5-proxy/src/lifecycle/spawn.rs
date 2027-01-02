//! Detached child spawn with a named log, and the in-memory launch spec.
//!
//! A [`LaunchSpec`] is captured once, when the process starts, and lives
//! only in memory: it carries the exact original argv (including any
//! secret overrides such as prompted passwords) that a restart hands to the
//! replacement child at spawn time. It is never written to disk — the only
//! thing persisted about a restart is its log file name.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

/// Maximum number of `start-*.log` / `restart-*.log` files retained in `logs/`.
const KEEP_SPAWN_LOGS: usize = 5;
/// Stable rotating log file used for detached stdout/stderr tracing output.
const BACKGROUND_LOG_FILE: &str = "background.log";
/// Environment variable read by `tor_socks5_runtime::host::logging` to redirect
/// stdout/stderr tracing into a rotating file for detached starts/restarts.
/// Must match `tor_socks5_runtime::host::logging::BACKGROUND_LOG_ENV`.
const BACKGROUND_LOG_ENV: &str = "TOR_SOCKS5_BACKGROUND_LOG";
/// Environment variable read by the detached instance to bound its own
/// per-launch stdout/stderr log file in place.
/// Must match `tor_socks5_runtime::host::logging::SPAWN_LOG_ENV`.
const SPAWN_LOG_ENV: &str = "TOR_SOCKS5_SPAWN_LOG";

/// Current byte length of `path` if it is a regular file (never follows
/// symlinks); `0` if absent or non-regular.
pub(super) fn regular_file_len(path: &Path) -> u64 {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => m.len(),
        _ => 0,
    }
}

/// The logs to name after a launch: its stdout/stderr file and, when the
/// instance writes one, the background log beside it.
#[cfg(not(target_os = "android"))]
pub(crate) fn describe_logs(spawn_log: &Path) -> String {
    let background = spawn_log.with_file_name(BACKGROUND_LOG_FILE);
    if background.is_file() {
        format!(
            "{}, background log: {}",
            spawn_log.display(),
            background.display()
        )
    } else {
        spawn_log.display().to_string()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct LaunchSpec {
    pub(super) exe: PathBuf,
    pub(super) args: Vec<OsString>,
}

/// Capture the current process's original argv as a [`LaunchSpec`].
pub(crate) fn current_launch_spec() -> Result<LaunchSpec> {
    LaunchSpec::current()
}

impl LaunchSpec {
    /// Capture the current process's executable and full original argv
    /// (argv[0] excluded). Call this at owner start-up, before anything can
    /// mutate the process's notion of its own configuration.
    pub(super) fn current() -> Result<LaunchSpec> {
        let exe = std::env::current_exe().context("resolving current executable")?;
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        Ok(LaunchSpec { exe, args })
    }

    /// Spawn a detached copy of this spec (same exe, same original argv,
    /// secrets still in the argv/env they arrived in — this is
    /// memory-to-memory handoff, never a file). With `mark_replacement` the
    /// child is marked with [`super::REPLACE_ENV_VAR`] so its start-up
    /// blocks on the owner lock before serving. Returns the child pid
    /// (informational).
    pub(super) fn spawn_detached(&self, state_dir: &Path, mark_replacement: bool) -> Result<u32> {
        let (child, _log_path) = self.spawn_detached_logged(state_dir, mark_replacement)?;
        Ok(child.id())
    }

    /// Like [`LaunchSpec::spawn_detached`], but keeps the [`Child`] handle
    /// and returns the log path so the controller can observe an early exit
    /// and point the user at the log. The child is left running: this API
    /// never signals it.
    pub(super) fn spawn_detached_logged(
        &self,
        state_dir: &Path,
        mark_replacement: bool,
    ) -> Result<(std::process::Child, PathBuf)> {
        let (child, log_path, _bg_log, _bg_offset) =
            self.spawn_detached_logged_with_sink(state_dir, mark_replacement)?;
        Ok((child, log_path))
    }

    /// Like [`LaunchSpec::spawn_detached_logged`], but also returns the
    /// background log path and its pre-spawn byte length so the controller
    /// can report anything the detached instance appended.
    pub(super) fn spawn_detached_logged_with_sink(
        &self,
        state_dir: &Path,
        mark_replacement: bool,
    ) -> Result<(std::process::Child, PathBuf, PathBuf, u64)> {
        let logs = state_dir.join(super::state_dir::LOGS_DIR);
        std::fs::create_dir_all(&logs).context("creating logs directory")?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let prefix = if mark_replacement { "restart" } else { "start" };
        let bg_log = logs.join(BACKGROUND_LOG_FILE);
        let bg_offset = regular_file_len(&bg_log);
        let log_path = next_spawn_log_path(&logs, prefix, stamp)?;
        let current_name = log_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let log = std::fs::OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("opening spawn log {}", log_path.display()))?;
        prune_spawn_logs(&logs, KEEP_SPAWN_LOGS, &current_name);

        let mut cmd = Command::new(&self.exe);
        cmd.args(&self.args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(
                log.try_clone().context("cloning log handle")?,
            ))
            .stderr(std::process::Stdio::from(log));
        cmd.env(BACKGROUND_LOG_ENV, &bg_log);
        cmd.env(SPAWN_LOG_ENV, &log_path);
        if mark_replacement {
            cmd.env(super::REPLACE_ENV_VAR, state_dir.as_os_str());
        }

        #[cfg(windows)]
        {
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            // The owner may live inside a KILL_ON_JOB_CLOSE Job Object (see
            // `tor_sdk_runtime::host::bind_child_processes_to_self`). A plain
            // child inherits that job and would be killed together with the
            // dying owner — which breaks restart: the replacement must
            // outlive its predecessor. CREATE_BREAKAWAY_FROM_JOB lets the
            // child escape the enclosing job, but only if the job explicitly
            // allows it (JOB_OBJECT_LIMIT_BREAKAWAY_OK); if it does not, spawn
            // fails loudly instead of silently weakening child lifetime
            // policy. Applied to the replacement only: every other child
            // (ordinary starts) stays bound to whatever job policy encloses
            // this process.
            const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
            use std::os::windows::process::CommandExt;
            keep_own_handles();
            let flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
            cmd.creation_flags(if mark_replacement {
                flags | CREATE_BREAKAWAY_FROM_JOB
            } else {
                flags
            });
        }
        #[cfg(unix)]
        {
            // Own process group: no terminal, no signal fan-out from the
            // dying owner; the child outlives it purely by detachment.
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let child = cmd.spawn().context("spawning detached child")?;
        Ok((child, log_path, bg_log, bg_offset))
    }

    /// Resolve the owner's own upstream overrides from its captured argv,
    /// using the same CLI parser as startup, and hand them to `f`. Returns
    /// defaults when the captured argv does not parse as a `tor-socks5`
    /// invocation (for example the libtest harness running a fixture child)
    /// or carries no upstream flags.
    pub(super) fn with_upstream_overrides<T>(
        &self,
        f: impl FnOnce(tor_socks5_server::UpstreamOverrides<'_>) -> T,
    ) -> T {
        use clap::Parser as _;
        let parsed = crate::cli::Cli::try_parse_from(
            std::iter::once(OsString::from("tor-socks5")).chain(self.args.iter().cloned()),
        );
        match parsed {
            Ok(cli) => f(cli.upstream_overrides()),
            Err(_) => f(tor_socks5_server::UpstreamOverrides::default()),
        }
    }

    /// The same launch with the configuration fixed to `config`, so that the
    /// replacement cannot resolve another file than the one just validated.
    /// An argv that is not a `tor-socks5` command line (the libtest harness
    /// running a fixture child) is kept as it is: it takes no `--config`.
    pub(super) fn pinned_to(&self, config: &Path) -> LaunchSpec {
        use clap::Parser as _;
        let own_command_line = crate::cli::Cli::try_parse_from(
            std::iter::once(OsString::from("tor-socks5")).chain(self.args.iter().cloned()),
        )
        .is_ok();
        if !own_command_line {
            return LaunchSpec {
                exe: self.exe.clone(),
                args: self.args.clone(),
            };
        }
        let mut args = vec![OsString::from("--config"), config.as_os_str().to_owned()];
        let mut rest = self.args.iter();
        while let Some(arg) = rest.next() {
            if arg == "--config" {
                rest.next();
            } else if !arg.to_str().is_some_and(|a| a.starts_with("--config=")) {
                args.push(arg.clone());
            }
        }
        LaunchSpec {
            exe: self.exe.clone(),
            args,
        }
    }

    /// Spawn the restart replacement (marked to wait for lock release).
    ///
    /// Launch-mode flags (`--angel` / `-a`, `--pid-file` in both the
    /// `--pid-file PATH` and `--pid-file=PATH` forms) are stripped from the
    /// forwarded argv: the replacement must serve in the foreground, or a
    /// restart started with `--angel` would fork yet another detached copy
    /// every time (fork cascades), and a stale pid-file would be rewritten.
    /// All other arguments — including overrides such as
    /// `--upstream-pass=--angel`, whose *value* merely looks like a flag —
    /// are preserved verbatim.
    pub(super) fn spawn_detached_replacement(&self, state_dir: &Path) -> Result<u32> {
        let spec = LaunchSpec {
            exe: self.exe.clone(),
            args: without_launch_mode_flags(&self.args),
        };
        spec.spawn_detached(state_dir, true)
    }
}

/// Millisecond stamp parsed from a spawn log name of the exact form
/// `start-<digits>.log` or `restart-<digits>.log`; anything else is `None`.
fn spawn_log_stamp(name: &str) -> Option<u128> {
    let digits = name
        .strip_prefix("start-")
        .or_else(|| name.strip_prefix("restart-"))?
        .strip_suffix(".log")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// First `logs/<prefix>-<stamp>.log` path that does not exist yet (including a
/// broken symlink), incrementing the stamp on collision.
fn next_spawn_log_path(logs: &Path, prefix: &str, mut stamp: u128) -> Result<PathBuf> {
    loop {
        let path = logs.join(format!("{prefix}-{stamp}.log"));
        match std::fs::symlink_metadata(&path) {
            Ok(_) => stamp = stamp.saturating_add(1),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(path),
            Err(e) => {
                return Err(e).with_context(|| format!("inspecting spawn log {}", path.display()))
            }
        }
    }
}

/// Keep only the `keep` newest start/restart spawn logs in `logs/`; unrelated
/// names are never touched.
fn prune_spawn_logs(logs: &Path, keep: usize, keep_name: &str) {
    let Ok(entries) = std::fs::read_dir(logs) else {
        return;
    };
    let mut found: Vec<(u128, std::ffi::OsString, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(stamp) = file_name.to_str().and_then(spawn_log_stamp) else {
            continue;
        };
        found.push((stamp, file_name, entry.path()));
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let other_limit = keep.saturating_sub(1);
    let mut kept_other = 0usize;
    for (_, name, path) in found {
        if name.to_str() == Some(keep_name) {
            continue;
        }
        if kept_other < other_limit {
            kept_other += 1;
            continue;
        }
        if let Err(e) = std::fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "warning: could not remove old spawn log {}: {e}",
                    path.display()
                );
            }
        }
    }
}

/// Windows hands every inheritable handle to a child. Without this the server
/// would hold the caller's output pipe open, and whoever reads the output of
/// `tor-socks5 start` would wait until the server exits.
#[cfg(windows)]
fn keep_own_handles() {
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: both calls only read their arguments; a missing or closed
        // handle makes SetHandleInformation return an error, which leaves
        // nothing to undo.
        unsafe {
            SetHandleInformation(GetStdHandle(which), HANDLE_FLAG_INHERIT, 0);
        }
    }
}

/// Drop the angel launch-mode flags from an argv, preserving everything else
/// (order included). Only exact-flag matches are removed, so an argument like
/// `--upstream-pass=--angel` survives untouched.
fn without_launch_mode_flags(args: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--angel" || arg == "-a" {
            i += 1;
            continue;
        }
        if arg == "--pid-file" {
            i += 1;
            // Skip the separate value token, unless it looks like another
            // flag (a missing value is a parse error the child would
            // surface anyway; we must not eat a following flag).
            if i < args.len() && !args[i].to_string_lossy().starts_with('-') {
                i += 1;
            }
            continue;
        }
        if arg.to_string_lossy().starts_with("--pid-file=") {
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_spec_strips_launch_mode_flags_and_keeps_upstream_args() {
        let args: Vec<OsString> = [
            "--config",
            "/etc/tor-socks5.toml",
            "--angel",
            "-a",
            "--pid-file",
            "/run/tor-socks5.pid",
            "--pid-file=/run/other.pid",
            "--upstream-pass=--angel",
            "--upstream",
            "127.0.0.1:9050",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        let kept: Vec<String> = without_launch_mode_flags(&args)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            kept,
            vec![
                "--config".to_string(),
                "/etc/tor-socks5.toml".to_string(),
                "--upstream-pass=--angel".to_string(),
                "--upstream".to_string(),
                "127.0.0.1:9050".to_string(),
            ]
        );
    }

    #[test]
    fn upstream_overrides_follow_parsed_argv_and_ignore_libtest_args() {
        let spec = LaunchSpec {
            exe: PathBuf::new(),
            args: [
                "--upstream",
                "127.0.0.1:9050",
                "--upstream-user",
                "u",
                "--upstream-pass",
                "p",
                "--no-upstream",
            ]
            .iter()
            .map(OsString::from)
            .collect(),
        };
        spec.with_upstream_overrides(|o| {
            assert_eq!(o.address, Some("127.0.0.1:9050"));
            assert_eq!(o.user, Some("u"));
            assert_eq!(o.pass, Some("p"));
            assert!(o.no_upstream);
        });

        let libtest = LaunchSpec {
            exe: PathBuf::new(),
            args: ["--exact", "lifecycle::tests::transitions::fixture"]
                .iter()
                .map(OsString::from)
                .collect(),
        };
        libtest.with_upstream_overrides(|o| {
            assert_eq!(o.address, None);
            assert_eq!(o.user, None);
            assert_eq!(o.pass, None);
            assert!(!o.no_upstream);
        });
    }

    #[test]
    fn start_message_names_the_background_log_when_it_exists() {
        let dir = tempfile::tempdir().unwrap();
        let spawn_log = dir.path().join("start-1.log");
        assert_eq!(describe_logs(&spawn_log), spawn_log.display().to_string());

        let background = dir.path().join("background.log");
        std::fs::write(&background, b"x").unwrap();
        assert_eq!(
            describe_logs(&spawn_log),
            format!(
                "{}, background log: {}",
                spawn_log.display(),
                background.display()
            )
        );
    }

    #[test]
    fn many_starts_and_restarts_keep_only_five_newest_spawn_logs() {
        let dir = tempfile::tempdir().unwrap();
        let unrelated = [
            "background.log",
            "background.log.1",
            "notes.txt",
            "start-.log",
            "start-x.log",
        ];
        for name in unrelated {
            std::fs::write(dir.path().join(name), b"unrelated").unwrap();
        }
        let mut created = Vec::new();
        for (i, stamp) in (1000u128..1012).enumerate() {
            let prefix = if i % 2 == 0 { "start" } else { "restart" };
            let path = next_spawn_log_path(dir.path(), prefix, stamp).unwrap();
            std::fs::write(&path, b"x").unwrap();
            prune_spawn_logs(
                dir.path(),
                KEEP_SPAWN_LOGS,
                path.file_name().unwrap().to_str().unwrap(),
            );
            created.push(path);
        }
        let mut expected: Vec<PathBuf> = created
            .iter()
            .skip(created.len() - KEEP_SPAWN_LOGS)
            .cloned()
            .collect();
        expected.sort();
        let mut remaining_spawn_logs: Vec<PathBuf> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .and_then(spawn_log_stamp)
                    .is_some()
            })
            .collect();
        remaining_spawn_logs.sort();
        assert_eq!(remaining_spawn_logs, expected);
        for name in unrelated {
            assert!(dir.path().join(name).exists(), "missing {name}");
        }
    }

    #[test]
    fn spawn_log_path_avoids_existing_stamp_collision() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("start-500.log"), b"x").unwrap();
        let path = next_spawn_log_path(dir.path(), "start", 500).unwrap();
        assert!(path.ends_with("start-501.log"));
    }

    #[test]
    fn prune_keeps_newly_created_spawn_log() {
        let dir = tempfile::tempdir().unwrap();
        for stamp in 100u128..105 {
            std::fs::write(dir.path().join(format!("start-{stamp}.log")), b"x").unwrap();
        }
        let new_path = next_spawn_log_path(dir.path(), "start", 200).unwrap();
        std::fs::write(&new_path, b"x").unwrap();
        prune_spawn_logs(
            dir.path(),
            KEEP_SPAWN_LOGS,
            new_path.file_name().unwrap().to_str().unwrap(),
        );
        assert!(dir.path().join("start-200.log").exists());
        assert!(!dir.path().join("start-100.log").exists());
        let remaining = std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_str()
                    .and_then(spawn_log_stamp)
                    .is_some()
            })
            .count();
        assert_eq!(remaining, KEEP_SPAWN_LOGS);
    }

    #[test]
    fn next_spawn_log_path_propagates_non_not_found_error() {
        let err = next_spawn_log_path(Path::new("bad\0dir"), "start", 1).unwrap_err();
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn prune_keeps_current_log_even_when_clock_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        for stamp in 5000u128..5005 {
            std::fs::write(dir.path().join(format!("start-{stamp}.log")), b"x").unwrap();
        }
        std::fs::write(dir.path().join("start-0900.log"), b"old").unwrap();
        std::fs::write(dir.path().join("start-1000.log"), b"current").unwrap();
        prune_spawn_logs(dir.path(), KEEP_SPAWN_LOGS, "start-1000.log");
        assert!(dir.path().join("start-1000.log").exists());
        assert!(!dir.path().join("start-0900.log").exists());
        assert!(!dir.path().join("start-5000.log").exists());
        for stamp in 5001u128..5005 {
            assert!(dir.path().join(format!("start-{stamp}.log")).exists());
        }
        let remaining = std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_str()
                    .and_then(spawn_log_stamp)
                    .is_some()
            })
            .count();
        assert_eq!(remaining, KEEP_SPAWN_LOGS);
    }
}
