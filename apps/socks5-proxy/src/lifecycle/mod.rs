//! Local lifecycle core for the `tor-socks5` desktop binary: per-config
//! owner-private state, single-owner lock, status/readiness records, a
//! command channel for `stop`/`restart`, and detached replacement spawn.
//!
//! # Integration contract (main / process / CLI are owned elsewhere)
//!
//! This module is desktop-only and must be declared in `main.rs` as
//!
//! ```ignore
//! #[cfg(not(target_os = "android"))]
//! #[path = "lifecycle/mod.rs"]
//! mod lifecycle;
//! ```
//!
//! Nothing else in the tree references it yet; the CLI subcommands and the
//! owner-side wiring (`serve_commands`) are integrated separately.
//!
//! # Security model
//!
//! * The state directory is derived from the *canonicalised* config path and
//!   is owner-private: on Unix it lives under `XDG_RUNTIME_DIR` (tmpfs, per
//!   user) when available, else `XDG_DATA_HOME`, and is chmod'ed `0700` on
//!   every use. On Windows it lives under the per-user `%LOCALAPPDATA%`
//!   profile, whose inherited ACLs already restrict access to that user (and
//!   administrators). No custom DACL is applied to the directory: the
//!   per-user profile inheritance is the boundary there, and this module
//!   claims no further ACL hardening for the directory itself (the command
//!   pipe, in contrast, carries its own explicit owner-only DACL, see
//!   `ipc.rs`).
//! * **No secrets and no launch overrides are ever persisted.** The original
//!   launch overrides (including secrets such as prompted passwords) live
//!   only in the owning process's memory as a [`LaunchSpec`]; a restart
//!   hands them to the replacement child directly at spawn time.
//! * **Liveness is the OS file lock, never the PID.** The recorded PID is
//!   informational (display in `status` output) and is never signalled,
//!   never polled, and never trusted to prove liveness: PID reuse and stale
//!   records cannot produce a false "running". The lock is held through an
//!   open file handle, so the OS releases it when the owner exits or dies —
//!   on every supported platform.
//! * The command channel is created inside the owner-private directory: on
//!   Unix a domain socket inside the `0700` state directory, re-validated
//!   (real dir, no group/other bits) immediately before bind/connect; on
//!   Windows a named pipe created with an explicit protected DACL containing
//!   exactly one allow ACE for the current user's token SID (generic
//!   read/write), first-instance ownership (a second creator fails) and
//!   remote clients rejected. The descriptor is hand-built from the current
//!   process token; every construction step is checked and any failure
//!   leaves the channel unavailable — there is **no fallback to a default
//!   or inherited DACL**. No authentication secret is persisted or
//!   exchanged.
//! * Honesty about exits: `stop`/`restart` return after the owner's
//!   graceful-stop hook completes *and* the owner's exit is observed
//!   directly (on Windows via an `OpenProcess(SYNCHRONIZE)` wait on the
//!   owner PID; on Unix via the OS lock, which the kernel releases only at
//!   process exit — a safe, signal-free observation). The PID is never
//!   signalled.
//! * No reload: a restart is always graceful-stop-then-new-process. The
//!   controller *validates the canonical config first* (parse-only, no
//!   default-file side effects); the replacement re-loads the same config
//!   through the normal start-up path after it owns the lock (integration's
//!   responsibility, and the ordinary `run` path already does this).

use anyhow::Context;

#[path = "ctl.rs"]
mod ctl;
#[path = "ipc.rs"]
mod ipc;
#[path = "ownership.rs"]
mod ownership;
#[path = "spawn.rs"]
mod spawn;
#[path = "state_dir.rs"]
mod state_dir;
#[path = "state_file.rs"]
mod state_file;

/// Launch-at-login/boot registration for a canonical config path, owned by
/// a separate implementation module: `enabled(config)`, `enable(config, cli)`
/// and `disable(config)` — idempotent, and persisting no secrets (the launch
/// overrides live only in the CLI invocation, never on disk).
pub(crate) mod autostart;

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;

pub(crate) use ctl::{
    publish_running, restart, serve_commands, start, status, stop, Outcome, OwnerHooks,
    StartOutcome, StartReport, StatusReport,
};
pub(crate) use ownership::OwnerSession;
pub(crate) use spawn::current_launch_spec;

/// Canonical config path resolution shared with the autostart module.
/// For an absent config this still derives a stable absolute path (see
/// [`state_dir::canonical_config_for`]) so `autostart::enabled`/`disable`
/// can address an entry whose config file was deleted.
pub(crate) use state_dir::canonical_config_for;

/// Environment variable set on a replacement process spawned by a restart.
/// Its value is the owning state directory; the replacement must call
/// `replacement_acquire` (which blocks on [`OwnerSession::await_acquire`])
/// before starting the server so it waits until the old owner has released
/// the lock by actually exiting.
pub(crate) const REPLACE_ENV_VAR: &str = "TOR_SOCKS5_LIFECYCLE_REPLACE";

/// Replacement start-up: block until the previous owner's lock is released
/// and acquire it. Called by integration before building the server when
/// [`REPLACE_ENV_VAR`] is present in the environment. Fails after `timeout`
/// if the old owner never exits.
pub(crate) fn replacement_acquire(
    config_override: Option<&std::path::Path>,
) -> anyhow::Result<OwnerSession> {
    let dir = std::env::var_os(REPLACE_ENV_VAR)
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .context("replacement marker absent or empty")?;
    let canonical = state_dir::canonical_config_for(config_override)?;
    let expected = state_dir::state_dir_for(&canonical)?;
    anyhow::ensure!(
        dir == expected,
        "replacement marker points at a different state directory than this config"
    );
    OwnerSession::await_acquire(config_override, REPLACE_WAIT)
        .context("waiting for previous owner to exit")
}

/// How long a replacement waits for the old owner to release the lock.
const REPLACE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
