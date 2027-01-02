//! Public-facing lifecycle API: owner session, command listener plumbing,
//! and controller operations (`start` / `status` / `stop` / `restart`).
//!
//! Owner side (integrated in `main`/`process`):
//! * [`OwnerSession::acquire`] — at start-up, before binding the proxy.
//! * [`serve_commands`] — spawns the listener task on a shared
//!   `Arc<OwnerSession>` so the server can publish readiness concurrently
//!   via [`publish_running`]. The listener retries transient accept errors
//!   with backoff; its STOP/RESTART handling calls the
//!   integration-provided [`OwnerHooks::graceful_stop`], which must return
//!   only after the embedded server has actually finished.
//! * `replacement_acquire` — on a replacement spawned
//!   by a restart, before serving.
//!
//! Controller side (integrated in the CLI, desktop only): [`start`],
//! [`status`], [`stop`], [`restart`]. Windows note: `status`/`start`/`stop`/
//! `restart` all work; the command channel on Windows is a named pipe created
//! with an explicit owner-only DACL (current user's token SID),
//! first-instance ownership and remote clients rejected; channel
//! construction fails closed on any error (see `ipc.rs`).
//!
//! Exit-reporting honesty: `stop`/`restart` return after the owner's actual
//! exit has been observed, not merely inferred: on Windows the recorded
//! owner PID is opened with `OpenProcess(SYNCHRONIZE)` and waited on
//! directly (never signalled); on Unix the OS file lock is polled — the
//! kernel releases it only when the owning process exits or dies, so the
//! release is a safe, no-signal observation of exit. The claim is "server
//! exited (owner-confirmed graceful stop) and the owner process exit was
//! observed".

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use super::ipc;
use super::ownership::{owner_is_live, OwnerSession, TRANSITION_FILE};
use super::spawn::LaunchSpec;
use super::state_dir;
use super::state_file;

/// How long a controller waits for the owner to finish a STOP/RESTART.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
/// How long `restart` waits for the replacement to publish readiness.
const RESTART_SETTLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Integration-provided graceful shutdown for the embedded server: an
/// alias of the listener's hook trait, so the wiring reads naturally.
pub(crate) use ipc::GracefulStop as OwnerHooks;

/// Outcome of the command listener, for the owner's main loop.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Graceful stop completed; exit the process (releasing the lock).
    Stopped,
    /// Graceful stop completed and a detached replacement was spawned;
    /// exit the process so the replacement can acquire the lock.
    RestartRequested,
}

/// Spawn the owner's command listener; returns its task handle. The session
/// is shared (`Arc`), so the server can call [`publish_running`] while the
/// listener serves STOP/RESTART. The lock releases when the process exits
/// and the Arc is dropped.
pub(crate) fn serve_commands(
    session: Arc<OwnerSession>,
    spec: LaunchSpec,
    hooks: Arc<dyn OwnerHooks>,
) -> Result<tokio::task::JoinHandle<Outcome>> {
    // Create the command channel synchronously so the caller learns of any
    // bind failure before the task ever runs.
    let listener = ipc::prepare(&session.dir)?;
    Ok(tokio::spawn(async move {
        match ipc::listen(listener, session, spec, hooks.clone()).await {
            Ok(ipc::Outcome::Stopped) => Outcome::Stopped,
            Ok(ipc::Outcome::RestartRequested) => Outcome::RestartRequested,
            Err(err) => {
                tracing::warn!("lifecycle command listener failed: {err:#}");
                hooks.graceful_stop().await;
                Outcome::Stopped
            }
        }
    }))
}

/// Record readiness once the proxy is bound and serving. Safe to call while
/// the command listener runs (the session is shared).
#[cfg(test)]
pub(crate) fn publish_running(session: &OwnerSession, address: &str) -> Result<()> {
    session.publish_running(address)
}

// ------------------------------------------------------------------- start

/// How long `start` waits for the spawned owner to publish readiness.
const START_SETTLE_TIMEOUT: Duration = Duration::from_secs(90);
/// How much of the child log is quoted back on a failed start.
const LOG_TAIL_BYTES: u64 = 2048;

/// Result of a `start` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartOutcome {
    /// A fresh detached owner was spawned and published readiness.
    Launched { address: Option<String> },
    /// An owner was already live; nothing was spawned (idempotent).
    AlreadyRunning { address: Option<String> },
}

/// What `start` reports to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartReport {
    /// Owner pid (informational; liveness is always the OS lock).
    pub pid: u32,
    /// Log file of the spawned instance; `None` when nothing was spawned
    /// (an already-running instance's log name is not recorded on disk).
    pub log_path: Option<PathBuf>,
    pub outcome: StartOutcome,
}

/// `start` controller: serialize with all lifecycle transitions. A live owner
/// is an idempotent success once its current attempt has passed the command
/// channel probe; config validation is reserved for a genuinely fresh spawn.
pub(crate) fn start(
    config_override: Option<&Path>,
    extra_args: &[OsString],
) -> Result<StartReport> {
    let (dir, canonical) = state_dir::ensure_state_dir(config_override)?;
    start_serialized(
        &dir,
        || wait_existing_ready(&dir, &canonical),
        || {
            crate::config::Config::load_with_override(Some(&canonical))
                .context("validating config before start")?;
            spawn_and_settle(&dir, &canonical, extra_args)
        },
    )
}

/// Serialize the live-owner check with every other controller transition.
/// The owner is deliberately checked only after the intent is held: a stop
/// may have completed while this start waited, in which case we must spawn.
pub(super) fn start_serialized<T>(
    dir: &Path,
    existing: impl FnOnce() -> Result<Option<T>>,
    spawn: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let _intent = wait_for_transition(dir, START_SETTLE_TIMEOUT)?;
    if owner_is_live(dir)? {
        if let Some(report) = existing()? {
            return Ok(report);
        }
    }
    spawn()
}

fn wait_for_transition(
    dir: &Path,
    timeout: Duration,
) -> Result<super::ownership::TransitionIntent> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(intent) = super::ownership::TransitionIntent::try_acquire(dir)? {
            return Ok(intent);
        }
        if std::time::Instant::now() >= deadline {
            bail!("another lifecycle transition did not settle in time");
        }
        #[cfg(test)]
        std::fs::write(dir.join("transition-waiting"), b"")?;
        std::thread::sleep(Duration::from_millis(50));
    }
}

async fn wait_for_transition_async(
    dir: &Path,
    timeout: Duration,
) -> Result<super::ownership::TransitionIntent> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(intent) = super::ownership::TransitionIntent::try_acquire(dir)? {
            return Ok(intent);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("another lifecycle transition did not settle in time");
        }
        #[cfg(test)]
        std::fs::write(dir.join("transition-waiting"), b"")?;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Hold the transition intent before checking whether an owner exists.
/// `None` means absence; other errors remain visible to callers.
pub(super) async fn lock_live_owner_with(
    dir: &Path,
    canonical: &Path,
) -> Result<Option<(super::ownership::TransitionIntent, u32)>> {
    let intent = wait_for_transition_async(dir, COMMAND_TIMEOUT).await?;
    if !owner_is_live(dir)? {
        return Ok(None);
    }
    let owner_pid = read_record_checked(dir, &canonical.to_string_lossy())?
        .context("live owner has no state record")?
        .pid;
    Ok(Some((intent, owner_pid)))
}

/// Take the exclusive start-intent lock; `Ok(None)` means another transition
/// currently holds it.
#[cfg(test)]
pub(super) fn try_start_intent(dir: &Path) -> Result<Option<std::fs::File>> {
    Ok(super::ownership::TransitionIntent::try_acquire(dir)?.map(|intent| intent.into_file()))
}

/// Spawn a fresh detached owner and wait for it to publish readiness. The
/// caller must already hold the transition lock (`_intent` pins it).
fn spawn_and_settle(dir: &Path, canonical: &Path, extra_args: &[OsString]) -> Result<StartReport> {
    let mut args: Vec<OsString> = Vec::new();
    args.push(OsString::from("--config"));
    args.push(canonical.as_os_str().to_owned());
    // Forward the caller's other flags verbatim, in memory only.
    args.extend(extra_args.iter().cloned());
    let exe = std::env::current_exe().context("resolving current executable")?;
    let spec = LaunchSpec { exe, args };
    let (child, log_path, bg_log_path, bg_offset) = spec
        .spawn_detached_logged_with_sink(dir, false)
        .context("spawning detached instance")?;
    let pid = child.id();
    wait_for_start_readiness(dir, canonical, child, &log_path, &bg_log_path, bg_offset)?;
    let address = record_address(dir, canonical, pid);
    Ok(StartReport {
        pid,
        log_path: Some(log_path),
        outcome: StartOutcome::Launched { address },
    })
}

/// Wait until the spawned child (now the owner) publishes readiness. Fails
/// with the exit status, log path and log tail if the child exits first.
fn wait_for_start_readiness(
    dir: &Path,
    canonical: &Path,
    mut child: std::process::Child,
    log_path: &Path,
    fallback_log_path: &Path,
    fallback_offset: u64,
) -> Result<()> {
    let canonical = canonical.to_string_lossy().into_owned();
    let deadline = std::time::Instant::now() + START_SETTLE_TIMEOUT;
    loop {
        if let Some(exit) = child.try_wait().context("inspecting spawned instance")? {
            let (shown_path, tail) = match log_tail(log_path).filter(|t| !t.is_empty()) {
                Some(tail) => (log_path, tail),
                None => match log_tail_from(fallback_log_path, fallback_offset) {
                    Some(tail) => (fallback_log_path, tail),
                    None => (log_path, String::new()),
                },
            };
            bail!(
                "spawned instance exited early ({exit}); log: {}{}",
                shown_path.display(),
                if tail.is_empty() {
                    String::new()
                } else {
                    format!("\n--- log tail ---\n{tail}")
                }
            );
        }
        if let Ok(Some(record)) = read_record_checked(dir, &canonical) {
            if record.state == state_file::STATE_RUNNING && record.pid == child.id() {
                let probe = ipc::probe_attempt(dir, child.id(), record.attempt);
                if probe {
                    if let Ok(Some(current)) = read_record_checked(dir, &canonical) {
                        if current.pid == child.id()
                            && current.attempt == record.attempt
                            && current.state == state_file::STATE_RUNNING
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "spawned instance did not report readiness in time and may still be starting; \
                 check it with `tor-socks5 status`, cancel it with `tor-socks5 stop`; \
                 log: {}, background log: {}",
                log_path.display(),
                fallback_log_path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn record_address(dir: &Path, canonical: &Path, pid: u32) -> Option<String> {
    let canonical = canonical.to_string_lossy();
    let record = read_record_checked(dir, &canonical)
        .ok()
        .flatten()
        .filter(|rec| rec.state == state_file::STATE_RUNNING && rec.pid == pid)?;
    if !ipc::probe_attempt(dir, pid, record.attempt) {
        return None;
    }
    read_record_checked(dir, &canonical)
        .ok()
        .flatten()
        .filter(|current| {
            current.state == state_file::STATE_RUNNING
                && current.pid == pid
                && current.attempt == record.attempt
        })
        .and_then(|current| current.address)
}

/// Last [`LOG_TAIL_BYTES`] of a log file, lossy-decoded, for failure
/// reporting only (logs carry no secrets by construction — they hold the
/// child's stdout/stderr, which redacts secrets like the foreground run).
fn log_tail(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    let start = meta.len().saturating_sub(LOG_TAIL_BYTES);
    let mut file = std::fs::File::open(path).ok()?;
    use std::io::{Read, Seek};
    file.seek(std::io::SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let text = text.trim_start_matches(char::is_whitespace);
    Some(text.to_owned())
}

/// Last [`LOG_TAIL_BYTES`] of `path` starting at `offset` (or from 0 if the
/// file is shorter than `offset`, e.g. after rotation or truncation).
/// Returns `None` if `path` is not a regular file or has no new bytes.
fn log_tail_from(path: &Path, offset: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    let start = if len < offset { 0 } else { offset };
    if len <= start {
        return None;
    }
    let read_from = start.max(len.saturating_sub(LOG_TAIL_BYTES));
    let to_read = len - read_from;
    let mut file = std::fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(read_from)).ok()?;
    let mut buf = Vec::with_capacity(to_read as usize);
    file.take(to_read).read_to_end(&mut buf).ok()?;
    if buf.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

// ------------------------------------------------------------------ status

/// What the controller reports for `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusReport {
    /// Owner lock held; readiness from the state record.
    Running {
        pid: u32,
        address: Option<String>,
        uptime_secs: u64,
    },
    /// Owner lock held but the proxy has not reported readiness yet.
    Starting { pid: u32 },
    /// No live owner for this config.
    NotRunning,
}

/// Wait until the currently live owner has published readiness, and build
/// the idempotent "already running" report from its record. `Ok(None)`
/// means the owner vanished while still starting (crashed mid-start): its
/// lock is free again, so the caller may proceed with its own spawn.
fn wait_existing_ready(dir: &Path, canonical: &Path) -> Result<Option<StartReport>> {
    let canonical = canonical.to_string_lossy().into_owned();
    let deadline = std::time::Instant::now() + START_SETTLE_TIMEOUT;
    loop {
        if !owner_is_live(dir)? {
            return Ok(None);
        }
        match read_record_checked(dir, &canonical) {
            Ok(Some(rec)) if rec.state == state_file::STATE_RUNNING => {
                let probe = ipc::probe_attempt(dir, rec.pid, rec.attempt);
                match read_record_checked(dir, &canonical) {
                    Ok(Some(current))
                        if current.attempt == rec.attempt
                            && current.pid == rec.pid
                            && current.state == state_file::STATE_RUNNING
                            && probe =>
                    {
                        return Ok(Some(StartReport {
                            pid: rec.pid,
                            log_path: None,
                            outcome: StartOutcome::AlreadyRunning {
                                address: current.address,
                            },
                        }));
                    }
                    Ok(_) => {}
                    Err(err) => return Err(err),
                }
            }
            Ok(_) => {}
            Err(err) => {
                return Err(err.context("reading state record while waiting for readiness"));
            }
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "existing tor-socks5 instance is starting but did not \
                 report readiness in time"
            );
        }
        #[cfg(test)]
        std::fs::write(dir.join("start-waiting"), b"")?;
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn read_record_checked(dir: &Path, canonical_config: &str) -> Result<Option<state_file::Record>> {
    state_file::read_checked(dir, Some(canonical_config))
}

/// `status` controller: lock-derived liveness, record-derived readiness.
/// Never signals or polls the recorded PID. Fails closed if the state
/// directory is not verifiably owner-private.
pub(crate) fn status(config_override: Option<&Path>) -> Result<StatusReport> {
    let canonical = state_dir::canonical_config_for(config_override)?;
    let dir = state_dir::state_dir_for(&canonical)?;
    match std::fs::symlink_metadata(&dir) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StatusReport::NotRunning)
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting state directory {}", dir.display()))
        }
    }
    state_dir::validate_private_dir(&dir)?;
    if !owner_is_live(&dir)? {
        return Ok(StatusReport::NotRunning);
    }
    let record = read_record_checked(&dir, &canonical.to_string_lossy())?
        .context("owner lock held but no state record found")?;
    let pid = record.pid;
    let probe = ipc::probe_attempt(&dir, pid, record.attempt);
    let current = read_record_checked(&dir, &canonical.to_string_lossy())?
        .context("owner lock held but no state record found")?;
    if record.attempt == current.attempt
        && record.pid == current.pid
        && record.state == state_file::STATE_RUNNING
        && current.state == state_file::STATE_RUNNING
        && probe
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(StatusReport::Running {
            pid,
            address: current.address,
            uptime_secs: now.saturating_sub(record.started),
        })
    } else {
        Ok(StatusReport::Starting { pid })
    }
}

// -------------------------------------------------------------------- stop

/// Nobody ever started or owned this config: there is nothing to wait for,
/// and `stop` must not create files. A start takes its intent first.
fn never_used(dir: &Path) -> Result<bool> {
    Ok(!dir.join(TRANSITION_FILE).try_exists()? && !dir.join(state_dir::LOCK_FILE).try_exists()?)
}

/// Stop is idempotent when the state location or owner is absent. Otherwise,
/// transition intent is acquired before the live-owner check to avoid hiding
/// a concurrent start. Returns true only after a live owner stopped.
pub(crate) async fn stop(config_override: Option<&Path>) -> Result<bool> {
    let canonical = state_dir::canonical_config_for(config_override)?;
    let dir = state_dir::state_dir_for(&canonical)?;
    match std::fs::symlink_metadata(&dir) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting state directory {}", dir.display()))
        }
    }
    state_dir::validate_private_dir(&dir)?;
    if never_used(&dir)? {
        return Ok(false);
    }
    // The owner is only looked at under the transition intent, so a start or
    // restart in progress is waited out.
    let Some((_intent, owner_pid)) = lock_live_owner_with(&dir, &canonical).await? else {
        return Ok(false);
    };
    // Windows: open the wait-only handle before IPC so it cannot miss exit.
    let exit_watch = exit_watch(owner_pid);
    let reply = ipc::transact(&dir, "STOP", COMMAND_TIMEOUT).await?;
    ensure_ok(&reply, "stopped")?;
    wait_for_owner_exit(&dir, &canonical.to_string_lossy(), owner_pid, exit_watch).await?;
    Ok(true)
}

/// Windows-only wait handle for the owner process: opened with
/// `OpenProcess(PROCESS_SYNCHRONIZE)` (wait-only access, no termination
/// rights) and only ever awaited for signalling — never signalled itself.
/// On Unix this is an empty placeholder; the OS file lock is the oracle.
struct ExitWatch {
    #[cfg(windows)]
    handle: Option<std::os::windows::io::OwnedHandle>,
}

/// Open the wait-only handle for `pid`; `None` inside means the process
/// could not be opened (already gone or inaccessible) and the lock oracle
/// alone is used.
#[cfg(windows)]
fn exit_watch(pid: u32) -> ExitWatch {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::System::Threading::OpenProcess;
    // PROCESS_SYNCHRONIZE — wait-only access, no termination rights.
    const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let raw = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        let handle = if raw.is_null() {
            None
        } else {
            // SAFETY: `raw` is a freshly opened, owned handle.
            Some(std::os::windows::io::OwnedHandle::from_raw_handle(
                raw as std::os::windows::io::RawHandle,
            ))
        };
        ExitWatch { handle }
    }
}

#[cfg(not(windows))]
fn exit_watch(_pid: u32) -> ExitWatch {
    ExitWatch {}
}

impl ExitWatch {
    /// Poll whether the watched process object is signalled (terminated).
    /// Never signals and never blocks; a `None` handle reports `false` so
    /// the lock oracle decides.
    #[cfg(windows)]
    fn signaled(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        const WAIT_OBJECT_0: u32 = 0;
        match &self.handle {
            Some(handle) => unsafe {
                WaitForSingleObject(handle.as_raw_handle() as _, 0) == WAIT_OBJECT_0
            },
            None => false,
        }
    }

    /// Whether a process handle was successfully opened.
    #[cfg(windows)]
    fn has_handle(&self) -> bool {
        self.handle.is_some()
    }

    #[cfg(not(windows))]
    fn has_handle(&self) -> bool {
        false
    }

    #[cfg(not(windows))]
    fn signaled(&self) -> bool {
        false
    }
}

/// Wait until the owner process has actually exited, observed without any
/// signalling, by these oracles:
///
/// * The OS owner lock (every platform): the kernel releases it only when
///   the owning process exits or dies, because the lock lives in an open
///   file handle. `!owner_is_live` is therefore a direct exit observation.
/// * Windows additionally awaits a wait-only handle opened *before* the
///   IPC round trip (see [`exit_watch`]): `WAIT_OBJECT_0` means the process
///   object is terminated. The PID is never signalled.
/// * A checked state record naming a *different* PID means a successor took
///   over, which is only possible after the kernel released the lock — the
///   old owner necessarily exited (no transient unlock window is relied on;
///   the successor's own record PID is the proof).
///
/// `pid` is the owner PID from the checked state record captured while the
/// lock was verifiably held.
async fn wait_for_owner_exit(
    dir: &Path,
    canonical_config: &str,
    pid: u32,
    watch: ExitWatch,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + COMMAND_TIMEOUT;
    loop {
        // When the wait-only process handle is available, its signal state is
        // the sole Windows exit oracle: the lock can be released by a
        // successor before this process is fully gone, so `!owner_is_live`
        // must not short-circuit the wait.
        if watch.signaled() {
            return Ok(());
        }
        if !watch.has_handle() && !owner_is_live(dir)? {
            return Ok(());
        }
        if !watch.has_handle() {
            if let Ok(Some(record)) = read_record_checked(dir, canonical_config) {
                if record.pid != pid {
                    // A different PID owns the session now: the old owner
                    // must have exited for the lock to have been released
                    // to it. Only consulted without a process handle: on
                    // Windows the handle wait is the sole exit oracle.
                    return Ok(());
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("owner confirmed shutdown but its process exit was not observed in time");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn ensure_ok(reply: &str, expected: &str) -> Result<()> {
    if reply.trim() == format!("OK {expected}") {
        return Ok(());
    }
    bail!("lifecycle command rejected: {reply}");
}

// ----------------------------------------------------------------- restart

fn replacement_is_ready(dir: &Path, canonical: &str, replacement_pid: u32) -> Result<bool> {
    let Some(record) = read_record_checked(dir, canonical)? else {
        return Ok(false);
    };
    if record.state != state_file::STATE_RUNNING || record.pid != replacement_pid {
        return Ok(false);
    }

    // State records are hints only. Probe the current owner and attempt before
    // rereading the record so a stale `running` record cannot satisfy restart.
    if !ipc::probe_attempt(dir, replacement_pid, record.attempt) {
        return Ok(false);
    }
    let Some(current) = read_record_checked(dir, canonical)? else {
        return Ok(false);
    };
    Ok(current.state == state_file::STATE_RUNNING
        && current.pid == replacement_pid
        && current.attempt == record.attempt)
}

#[cfg(test)]
pub(super) fn replacement_is_ready_for_test(
    dir: &Path,
    canonical: &Path,
    replacement_pid: u32,
) -> Result<bool> {
    replacement_is_ready(dir, &canonical.to_string_lossy(), replacement_pid)
}

/// `restart` controller: validate the canonical config (parse only — no
/// default-file side effects), then ask the live owner to gracefully stop
/// and spawn a detached replacement carrying the *original* launch overrides
/// from the owner's memory (secrets never touch disk). Returns only after
/// the replacement has taken ownership and published readiness (or the
/// timeout elapses). The old owner's exit is observed directly (see
/// [`wait_for_owner_exit`]): the controller never depends on catching the
/// transient window in which the lock is unlocked between the old owner's
/// exit and the replacement acquiring it — a different PID in the lock, or
/// the old PID observed terminated, both prove the hand-over. There is no
/// reload path by design.
///
/// The validation uses the canonicalised `Config::load_with_override` — the
/// same load path the server runs at startup, and the replacement re-runs it
/// against the same file (the detached child inherits this process's
/// environment and working directory, so config resolution is identical).
/// The config can still change on disk between validation and the
/// replacement's own load; the replacement's load is the authoritative
/// check and the controller's check exists to refuse bouncing a live
/// instance onto an already-broken config.
/// Returns false when no instance of this config runs. `check` and the config
/// load run only for a live one.
pub(crate) async fn restart(
    config_override: Option<&Path>,
    check: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let canonical = state_dir::canonical_config_for(config_override)?;
    let dir = state_dir::state_dir_for(&canonical)?;
    match std::fs::symlink_metadata(&dir) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting state directory {}", dir.display()))
        }
    }
    state_dir::validate_private_dir(&dir)?;
    if never_used(&dir)? {
        return Ok(false);
    }
    let Some((_intent, old_pid)) = lock_live_owner_with(&dir, &canonical).await? else {
        return Ok(false);
    };
    // Refuse to bounce a live instance onto a broken config.
    check()?;
    crate::config::Config::load_with_override(Some(&canonical))
        .context("validating config before restart")?;
    let canonical_str = canonical.to_string_lossy().into_owned();
    let exit_watch = exit_watch(old_pid);

    let reply = ipc::transact(&dir, "RESTART", COMMAND_TIMEOUT).await?;
    // `OK restarting pid=N` names the replacement the owner actually
    // spawned; require that exact PID to become ready below. Any other
    // reply (including `ERR restart failed: ...`, after which the owner
    // exits and releases the lock) fails the restart honestly.
    let replacement_pid = reply
        .trim()
        .strip_prefix("OK restarting pid=")
        .map(|rest| rest.trim().parse::<u32>())
        .transpose()
        .with_context(|| format!("bad replacement pid in restart reply: {reply}"))?
        .with_context(|| format!("restart rejected: {reply}"))?;
    wait_for_owner_exit(&dir, &canonical_str, old_pid, exit_watch)
        .await
        .context("old owner exiting")?;

    // Wait for the replacement (the PID the owner reported) to own the
    // lock and publish readiness. Only that PID's `running` record counts:
    // this proves the hand-over without ever depending on observing the
    // transient unlock window.
    let deadline = tokio::time::Instant::now() + RESTART_SETTLE_TIMEOUT;
    loop {
        if owner_is_live(&dir)? && replacement_is_ready(&dir, &canonical_str, replacement_pid)? {
            return Ok(true);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("replacement (pid {replacement_pid}) did not publish readiness in time");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod spawn_log_tail_tests {
    use super::log_tail_from;
    use std::io::Write;

    #[test]
    fn log_tail_from_reads_only_bytes_after_offset() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bg.log");
        std::fs::write(&p, b"old launch output\n").unwrap();
        let offset = 18;
        assert!(log_tail_from(&p, offset).is_none());
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"new failure\n").unwrap();
        assert_eq!(log_tail_from(&p, offset).as_deref(), Some("new failure\n"));
    }

    #[test]
    fn log_tail_from_reads_from_start_when_file_shrank() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bg.log");
        std::fs::write(&p, b"fresh after rotate\n").unwrap();
        assert_eq!(
            log_tail_from(&p, 5000).as_deref(),
            Some("fresh after rotate\n")
        );
    }

    #[cfg(unix)]
    #[test]
    fn log_tail_from_refuses_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        let link = dir.path().join("link");
        std::fs::write(&victim, b"secret").unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(log_tail_from(&link, 0).is_none());
    }
}
