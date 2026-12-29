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
        let logs = state_dir.join(super::state_dir::LOGS_DIR);
        std::fs::create_dir_all(&logs).context("creating logs directory")?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let log_path = logs.join(if mark_replacement {
            format!("restart-{stamp}.log")
        } else {
            format!("start-{stamp}.log")
        });
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("opening spawn log {}", log_path.display()))?;

        let mut cmd = Command::new(&self.exe);
        cmd.args(&self.args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(
                log.try_clone().context("cloning log handle")?,
            ))
            .stderr(std::process::Stdio::from(log));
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
        Ok((child, log_path))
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
}
