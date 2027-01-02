//! Host-side logging: the tracing fmt layer built from a
//! [`LogConfig`](proxy_config::LogConfig), plus the colour-propagation and
//! writer-resolution helpers moved verbatim from the binary's
//! `process/logging.rs`. Unlike the binary's `init_tracing`, [`log_layer`]
//! does **not** install a global subscriber: the host composes the returned
//! layer into its own registry (e.g. together with
//! `arti_observability::observation_layer`).

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use tracing_appender::non_blocking::{NonBlocking, WorkerGuard};

use crate::config::{LogConfig, LogOutput};

/// Build the tracing fmt layer for the configured log settings, and return
/// it together with the non-blocking writer's [`WorkerGuard`].
///
/// The user's `RUST_LOG` overrides the config file's level/target settings
/// for this layer (`EnvFilter::try_from_default_env`, falling back to
/// `LogConfig::to_filter()`).
///
/// Logging is **non-blocking**: records are handed to a dedicated writer
/// thread, so a slow or full sink (a file on a busy disk, a piped
/// terminal) never stalls a request-handling task. The returned guard
/// must be kept alive for the lifetime of the program — dropping it
/// flushes and stops the writer thread, so bind it to a variable that
/// lives until shutdown.
///
/// This does **not** install a global subscriber: the host composes the
/// returned layer into its own registry (e.g. alongside the
/// `observation_layer`), then registers that subscriber itself.
pub fn log_layer(
    log: &LogConfig,
) -> (
    impl tracing_subscriber::Layer<tracing_subscriber::Registry> + use<>,
    WorkerGuard,
) {
    use tracing_subscriber::filter::EnvFilter;

    log_layer_with_filter(
        log,
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log.to_filter())),
    )
}

/// Internal, test-deterministic variant: the caller supplies the user filter
/// directly instead of reading `RUST_LOG` from the process environment
/// (shared mutable state parallel tests must not depend on).
fn log_layer_with_filter(
    log: &LogConfig,
    user_filter: tracing_subscriber::filter::EnvFilter,
) -> (
    impl tracing_subscriber::Layer<tracing_subscriber::Registry> + use<>,
    WorkerGuard,
) {
    use tracing_subscriber::Layer;

    let (writer, guard, ansi) = make_writer(log);

    // Propagate the same stderr colour decision to the pluggable-transport
    // child process (run later via the busybox dispatch): its own
    // independent tracing layer always writes to the inherited stderr, so
    // without this it would emit raw ANSI escapes into a redirected log
    // file even though our own layer has already gone plain.
    propagate_color_preference_to_pt_child(log);

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_ansi(ansi)
        .with_writer(writer)
        .with_filter(user_filter);

    (fmt_layer, guard)
}

/// Environment variable naming a background log file: when it holds a
/// non-empty path and the configured sink is stdout/stderr (or
/// `log.output: file` with an empty `file`), the layer writes there through
/// the same [`RotatingLogFile`] (10 MiB threshold, 6 archives) instead of the
/// standard streams. An explicit non-empty `log.output: file` path wins.
pub const BACKGROUND_LOG_ENV: &str = "TOR_SOCKS5_BACKGROUND_LOG";

/// Build the non-blocking writer for the configured sink, reading the
/// [`BACKGROUND_LOG_ENV`] override from the process environment. Returns the
/// writer, its flush guard, and whether ANSI colour should be enabled —
/// resolved by [`resolve_ansi`] from the configured flag and the *actual*
/// destination's TTY status. Any failure to open a file degrades to
/// stderr with a message on the original stderr (the subscriber is not
/// up yet, so `tracing` is not available here).
fn make_writer(log: &LogConfig) -> (NonBlocking, WorkerGuard, bool) {
    let background = std::env::var_os(BACKGROUND_LOG_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    make_writer_with(
        log,
        background.as_deref(),
        LOG_ROTATE_THRESHOLD,
        LOG_ROTATE_ARCHIVES,
    )
}

/// Non-blocking writer over stderr, with the stderr TTY colour rule (bytes
/// land on stderr, whatever the configured sink was).
fn stderr_writer(
    log: &LogConfig,
    stdout_tty: bool,
    stderr_tty: bool,
) -> (NonBlocking, WorkerGuard, bool) {
    let (nb, guard) = tracing_appender::non_blocking(std::io::stderr());
    let ansi = resolve_ansi(log.ansi, LogOutput::Stderr, stdout_tty, stderr_tty);
    (nb, guard, ansi)
}

/// Open `path` as a rotating log file (colour always off); on failure report
/// on stderr and fall back to the stderr writer.
fn rotating_or_stderr(
    path: &std::path::Path,
    log: &LogConfig,
    threshold: u64,
    max_archives: u32,
    stdout_tty: bool,
    stderr_tty: bool,
) -> (NonBlocking, WorkerGuard, bool) {
    match RotatingLogFile::open(path.to_path_buf(), threshold, max_archives) {
        Ok(file) => {
            let (nb, guard) = tracing_appender::non_blocking(file);
            // Real file output: colour is always off.
            let ansi = resolve_ansi(log.ansi, LogOutput::File, stdout_tty, stderr_tty);
            (nb, guard, ansi)
        }
        Err(e) => {
            eprintln!("could not open log file {path:?}: {e} — falling back to stderr");
            stderr_writer(log, stdout_tty, stderr_tty)
        }
    }
}

/// Injectable core of [`make_writer`]: `background_log` is the env-derived
/// fallback path and `threshold`/`max_archives` the rotation parameters, so
/// tests never touch the process environment or the production sizes.
fn make_writer_with(
    log: &LogConfig,
    background_log: Option<&std::path::Path>,
    threshold: u64,
    max_archives: u32,
) -> (NonBlocking, WorkerGuard, bool) {
    // Probe the real TTY status of each standard stream once. A static
    // config flag cannot tell whether stdout/stderr is an actual terminal
    // or has been redirected to a file/pipe (e.g. `> log.err` or a
    // `Start-Process -RedirectStandardError` launch); `is_terminal()`
    // reflects the live handle, so colour is only enabled when the bytes
    // truly go to a console.
    let stdout_tty = std::io::stdout().is_terminal();
    let stderr_tty = std::io::stderr().is_terminal();
    let rotating = |path: &std::path::Path| {
        rotating_or_stderr(path, log, threshold, max_archives, stdout_tty, stderr_tty)
    };
    match log.output {
        LogOutput::Stdout | LogOutput::Stderr => {
            if let Some(path) = background_log {
                return rotating(path);
            }
            if matches!(log.output, LogOutput::Stdout) {
                let (nb, guard) = tracing_appender::non_blocking(std::io::stdout());
                let ansi = resolve_ansi(log.ansi, LogOutput::Stdout, stdout_tty, stderr_tty);
                (nb, guard, ansi)
            } else {
                stderr_writer(log, stdout_tty, stderr_tty)
            }
        }
        LogOutput::File => {
            if log.file.trim().is_empty() {
                if let Some(path) = background_log {
                    return rotating(path);
                }
                eprintln!("log.output = file but log.file is empty — falling back to stderr");
                return stderr_writer(log, stdout_tty, stderr_tty);
            }
            rotating(std::path::Path::new(&log.file))
        }
    }
}

/// Soft per-record size threshold at which the active log rotates. Fixed on
/// purpose (bounds disk for a high-volume single day while keeping the active
/// name stable); not configurable.
const LOG_ROTATE_THRESHOLD: u64 = 10 * 1024 * 1024;

/// Retained archives: `<log.file>.1` (newest) … `<log.file>.N` (oldest), so
/// at most N + 1 files per configured path. The shift deletes nothing:
/// `std::fs::rename` replaces an existing regular-file destination on Unix
/// and Windows alike (MoveFileEx with MOVEFILE_REPLACE_EXISTING), so the
/// oldest slot is overwritten in place. Nothing outside `<log.file>.N`,
/// `1..=N` is ever touched.
const LOG_ROTATE_ARCHIVES: u32 = 6;

/// Environment variable naming the detached child's per-launch stdout/stderr
/// log file (`start-<ms>.log` / `restart-<ms>.log`). The detached instance
/// checks its size at startup and periodically, truncating it to zero when
/// it exceeds [`SPAWN_LOG_CAP`].
pub const SPAWN_LOG_ENV: &str = "TOR_SOCKS5_SPAWN_LOG";

/// Maximum size (bytes) of the detached stdout/stderr log file before the
/// detached instance truncates it in place.
pub const SPAWN_LOG_CAP: u64 = LOG_ROTATE_THRESHOLD;

/// How often the detached instance checks [`SPAWN_LOG_ENV`] for truncation
/// after the initial startup check.
pub const SPAWN_LOG_TRIM_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// If `path` is a regular file (checked via `symlink_metadata` — never
/// follows symlinks and never touches directories or special files) and its
/// length exceeds `cap`, truncate it to zero in place. Because the
/// process's stdout/stderr handles are opened in append mode, subsequent
/// writes land at offset 0.
pub fn trim_log_if_oversized(path: &std::path::Path, cap: u64) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() => return Ok(false),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    let Some(file) = open_for_trim(path)? else {
        return Ok(false);
    };
    if file.metadata()?.len() <= cap {
        return Ok(false);
    }
    file.set_len(0)?;
    Ok(true)
}

/// Open `path` for truncation without reaching another file through a symlink
/// swapped in after the caller's check: `None` when what was opened is not the
/// regular file the path names.
fn open_for_trim(path: &std::path::Path) -> std::io::Result<Option<std::fs::File>> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open a link itself, not its target.
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // The open follows links: compare with the entry the path names now.
        let named = std::fs::symlink_metadata(path)?;
        if !named.is_file() || (named.dev(), named.ino()) != (opened.dev(), opened.ino()) {
            return Ok(None);
        }
    }
    Ok(Some(file))
}

/// If [`SPAWN_LOG_ENV`] is set to a non-empty path, check it once
/// immediately and spawn a background Tokio task that re-checks every
/// [`SPAWN_LOG_TRIM_INTERVAL`]. Returns `None` when the variable is unset
/// or empty.
pub fn spawn_log_trimmer_from_env() -> Option<tokio::task::JoinHandle<()>> {
    let path = std::env::var_os(SPAWN_LOG_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)?;
    let _ = trim_log_if_oversized(&path, SPAWN_LOG_CAP);
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(SPAWN_LOG_TRIM_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            let p = path.clone();
            let _ =
                tokio::task::spawn_blocking(move || trim_log_if_oversized(&p, SPAWN_LOG_CAP)).await;
        }
    }))
}

/// Append-only log file with size-based rotation, the inner writer of the
/// tracing `non_blocking` sink. The active file always keeps the configured
/// `log.file` name, so tail/search tooling (and the mcp-jack tools, which open
/// exactly this path) keep working. Assumed to have a **single writer** (one
/// process, the non-blocking worker thread); no cross-process coordination,
/// and records are not atomic to external readers.
///
/// On rotation failure the write errors (the worker then drops the record —
/// disk stays bounded, never silently unbounded) and the failure is reported
/// once per failure streak on stderr (best-effort, panic-free). Every write
/// retries the pending rotation, resuming at `next_archive`, so already-moved
/// archives are never re-aged and transient causes recover automatically.
struct RotatingLogFile {
    path: PathBuf,
    max_archives: u32,
    threshold: u64,
    /// Active handle, taken (`None`) while rotating: the owned file is closed
    /// before any rename (Windows refuses to rename an open file).
    file: Option<std::fs::File>,
    /// Bytes in the active file, seeded from its real metadata and advanced
    /// per write (saturating); avoids a `stat` per record.
    written: u64,
    /// Rotation progress: the destination slot of the *next* shift step.
    /// `None` = idle; `Some(max_archives)` = fresh shift starting; `Some(1)`
    /// = shift done, active → `.1` pending; `Some(0)` = renames done, only
    /// the fresh active reopen remains. Advanced past each finished step and
    /// cleared **only** after a successful reopen, so a retry never skips or
    /// redoes completed work and a completed rotation never leaves a stale
    /// pending state (which would make later rotations no-op).
    next_archive: Option<u32>,
    /// Unix permission bits sampled from the actually opened file (re-sampled
    /// before each rotation close) and applied at creation of each replacement
    /// via `OpenOptionsExt::mode` — no chmod-after window. `None` on non-Unix.
    active_mode: Option<u32>,
    streak_reported: bool,
}

impl RotatingLogFile {
    /// Open (creating if absent) the active log file; a pre-existing path is
    /// validated via `symlink_metadata` first: a symlink, FIFO, socket or
    /// directory is refused up front (never opened, never followed).
    fn open(path: PathBuf, threshold: u64, max_archives: u32) -> std::io::Result<Self> {
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => {
                return Err(std::io::Error::other(format!(
                    "log path {path:?} is not a regular file; refusing to open"
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let file = Self::open_active(path.as_path())?;
        // Verify the *actually opened* file (post-open metadata): it must be
        // a regular file, and its mode is sampled for rotation replacements.
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::other(format!(
                "opened log path {path:?} is not a regular file; refusing"
            )));
        }
        let active_mode = mode_of(&meta);
        Ok(Self {
            path,
            max_archives,
            threshold,
            file: Some(file),
            written: meta.len(),
            next_archive: None,
            active_mode,
            streak_reported: false,
        })
    }

    /// Append-open the active path (validated absent-or-regular by the
    /// caller); performed only inside the documented trusted log directory.
    fn open_active(path: &std::path::Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    }

    /// Re-create the fresh active file at the end of a rotation: `create_new`
    /// only (never follows an existing name), with the previously sampled
    /// permission bits applied at creation. Any file that reappeared at the
    /// path while the handle was closed fails the rotation (fail closed).
    fn reopen_active(&self) -> std::io::Result<std::fs::File> {
        let mut fresh = std::fs::OpenOptions::new();
        fresh.append(true).create_new(true);
        apply_mode(&mut fresh, self.active_mode);
        fresh.open(&self.path)
    }

    fn archive_path(&self, n: u32) -> PathBuf {
        // Built from the configured path's OsStr: no lossy round-trip.
        let mut p = self.path.clone().into_os_string();
        p.push(format!(".{n}"));
        PathBuf::from(p)
    }

    /// Report the start of a failure streak on stderr, best-effort and
    /// panic-free (a closed stderr must not abort the worker thread).
    fn report_failure(&mut self, e: &std::io::Error) {
        if !self.streak_reported {
            self.streak_reported = true;
            let msg =
                format!("log rotation failed: {e} — dropping log records until it succeeds\n");
            let _ = std::io::stderr().write_all(msg.as_bytes());
            let _ = std::io::stderr().flush();
        }
    }

    /// Prevalidate an archive *source* slot (before any renames run): it must
    /// be absent or a regular file (checked via `symlink_metadata`, so a
    /// symlink to elsewhere is also refused). Anything else fails the
    /// rotation instead of being deleted or renamed over.
    fn regular_or_absent(&self, n: u32) -> std::io::Result<bool> {
        match std::fs::symlink_metadata(self.archive_path(n)) {
            Ok(m) if m.is_file() => Ok(true),
            Ok(_) => Err(std::io::Error::other(format!(
                "archive slot {:?} is not a regular file; refusing to rotate",
                self.archive_path(n)
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Like [`Self::regular_or_absent`], for a rename *destination*: rename
    /// replaces an existing regular file, but fails obscurely on anything
    /// else, so validate it up front to match the documented behaviour.
    fn destination_replacable(&self, n: u32) -> std::io::Result<()> {
        match std::fs::symlink_metadata(self.archive_path(n)) {
            Ok(m) if m.is_file() => Ok(()),
            Ok(_) => Err(std::io::Error::other(format!(
                "archive destination {:?} is not a regular file; refusing to rotate",
                self.archive_path(n)
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Classify the active path via `symlink_metadata`: `Ok(Some)` = regular
    /// file, `Ok(None)` = absent (deleted while open; rotation recreates it),
    /// `Err` = symlink/special file or other IO error (fail closed).
    fn active_regular(&self) -> std::io::Result<Option<std::fs::Metadata>> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(m) if m.is_file() => Ok(Some(m)),
            Ok(_) => Err(std::io::Error::other(format!(
                "log path {:?} is not a regular file; refusing to rotate",
                self.path
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Resume (and finish) the pending rotation, starting at `next_archive`.
    /// Missing slots are skipped (a young log has no `.6` yet); each step
    /// advances `next_archive` as soon as it succeeds, so a failure never
    /// discards or redoes completed work, and the pending state is cleared
    /// only after the fresh active file is open. An absent active file
    /// (deleted while open) is not an error: the rename is skipped and the
    /// fresh active file is recreated in place.
    fn rotate(&mut self) -> std::io::Result<()> {
        let mut slot = match self.next_archive {
            Some(slot) => slot,
            None => return Ok(()), // nothing pending: keep the writer open
        };
        // Re-sample permissions from the open handle before closing it, so a
        // chmod tightened since startup still carries forward even if the
        // active path was subsequently deleted.
        if let Some(f) = self.file.as_ref() {
            if let Ok(m) = f.metadata() {
                self.active_mode = mode_of(&m).or(self.active_mode);
            }
        }
        // The owned handle must be closed before any rename (Windows).
        drop(self.file.take());
        // While the active rename is pending (slot > 0), the active path must
        // not be a planted symlink/special file; a missing file is fine.
        if slot > 0 {
            let _ = self.active_regular()?;
        }
        while slot > 1 {
            let n = slot - 1;
            if self.regular_or_absent(n)? {
                self.destination_replacable(slot)?;
                std::fs::rename(self.archive_path(n), self.archive_path(slot))?;
            }
            slot -= 1;
            self.next_archive = Some(slot);
        }
        if slot == 1 {
            self.destination_replacable(1)?;
            // Re-check the active path just before the rename and sample its
            // mode there: a retried rotation has no open handle, and a chmod
            // tightened meanwhile must carry forward.
            if let Some(meta) = self.active_regular()? {
                self.active_mode = mode_of(&meta).or(self.active_mode);
                std::fs::rename(&self.path, self.archive_path(1))?;
            }
            // Absent active file: nothing to rename, reopen creates it fresh.
            self.next_archive = Some(0);
        }
        // Fresh active file: the normal end of a rotation, and the recovery
        // path when a previous run renamed the active file but failed to
        // reopen (create_new re-materialises it with the sampled mode).
        self.file = Some(self.reopen_active()?);
        self.written = 0;
        self.next_archive = None;
        self.streak_reported = false;
        Ok(())
    }

    /// Rotate only when needed: an already-pending rotation is always
    /// resumed; otherwise a fresh rotation starts *only* if `incoming` would
    /// push the active file past the threshold — one decision, per record.
    fn rotate_if_full(&mut self, incoming: u64) -> std::io::Result<()> {
        if self.next_archive.is_none()
            && !(self.written > 0 && self.written.saturating_add(incoming) > self.threshold)
        {
            return Ok(());
        }
        if self.next_archive.is_none() {
            self.next_archive = Some(self.max_archives);
        }
        if let Err(e) = self.rotate() {
            self.report_failure(&e);
            return Err(e);
        }
        Ok(())
    }

    /// Re-derive the size counter from the file's real metadata; used after a
    /// failed (possibly short) write, where the counted size would drift.
    fn refresh_written(&mut self) {
        if let Some(f) = self.file.as_ref() {
            if let Ok(m) = f.metadata() {
                self.written = m.len();
            }
        }
    }

    fn handle(&mut self) -> std::io::Result<&mut std::fs::File> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("log file handle unavailable"))
    }
}

impl Write for RotatingLogFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.rotate_if_full(buf.len() as u64)?;
        let n = self.handle()?.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    /// One rotation decision per record: the whole record lands in a single
    /// file even if the underlying write is short. The default `write_all`
    /// would call [`Write::write`] per chunk and could rotate mid-record,
    /// splitting one record across the active file and an archive.
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.rotate_if_full(buf.len() as u64)?;
        match self.handle()?.write_all(buf) {
            Ok(()) => {}
            Err(e) => {
                // Short/partial write: re-sync the counter with reality so
                // the next rotation decision uses the true size.
                self.refresh_written();
                return Err(e);
            }
        }
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.handle()?.flush()
    }
}

/// Read the permission bits off required metadata (Unix only).
#[cfg(unix)]
fn mode_of(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_of(_meta: &std::fs::Metadata) -> Option<u32> {
    None
}

/// Apply the sampled permission bits at *creation* time (Unix only).
#[cfg(unix)]
fn apply_mode(opts: &mut std::fs::OpenOptions, mode: Option<u32>) {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(m) = mode {
        opts.mode(m);
    }
}

#[cfg(not(unix))]
fn apply_mode(_opts: &mut std::fs::OpenOptions, _mode: Option<u32>) {}

/// Decide whether ANSI colour escapes should be emitted, given the user's
/// configured `ansi` flag, the *actual* destination of the log bytes, and
/// the TTY status of stdout/stderr.
///
/// `ansi` is an opt-in that only takes effect when the bytes really go to a
/// terminal:
/// - `File` → always `false`; raw escapes in a file are literal noise and
///   [`LogConfig::ansi`] documents they are forced off.
/// - `Stdout` → `configured && is_stdout_tty`.
/// - `Stderr` → `configured && is_stderr_tty`.
///
/// This is split out purely so the TTY booleans are injectable in tests —
/// `std::io::stdout().is_terminal()` cannot be mocked directly.
fn resolve_ansi(
    configured: bool,
    destination: LogOutput,
    is_stdout_tty: bool,
    is_stderr_tty: bool,
) -> bool {
    match destination {
        LogOutput::File => false,
        LogOutput::Stdout => configured && is_stdout_tty,
        LogOutput::Stderr => configured && is_stderr_tty,
    }
}

/// Pure decision extracted from [`propagate_color_preference_to_pt_child`]:
/// should the `NO_COLOR` env var be set for the pluggable-transport child?
/// The PT child always writes to its *inherited* stderr (regardless of our
/// own `LogConfig::output`), so this follows the `Stderr` rule of
/// [`resolve_ansi`] and negates it: `NO_COLOR` is wanted precisely when ANSI
/// should *not* be on for an inherited-stderr destination.
///
/// Split out so the logic is unit-testable without probing the real
/// `std::io::stderr().is_terminal()` or mutating the process-wide `NO_COLOR`
/// env var (shared state that parallel tests in one process must not touch).
fn should_set_no_color(configured: bool, is_stderr_tty: bool) -> bool {
    !resolve_ansi(configured, LogOutput::Stderr, is_stderr_tty, is_stderr_tty)
}

/// Propagate our own stderr colour decision to the pluggable-transport child
/// process (`ptrs-gesher-lyrebird`, spawned later via the busybox dispatch
/// in `crate::pt::run_if_managed_transport`). That crate sets up its own
/// independent `tracing_subscriber`, always writing straight to its
/// *inherited* stderr handle — the same OS handle as ours whenever stderr
/// has been redirected — and defaults to ANSI-on unless the `NO_COLOR` env
/// var is set (a https://no-color.org convention it already implements; its
/// own doc comment explicitly expects the parent to do exactly this).
/// Without this, a redirected/non-terminal stderr still gets raw ANSI
/// escapes from the PT child even after our own log output is already
/// correctly plain.
///
/// Keyed on `LogOutput::Stderr`'s rule regardless of our OWN
/// `LogConfig::output` target, because the PT child's writer target is fixed
/// (always stderr) and does not follow our own config. When colour should
/// stay on, the env var is left untouched — a user who already set
/// `NO_COLOR` themselves is honoured as-is (never cleared). Called once from
/// [`log_layer`], before arti/tor-ptmgr later spawns the PT child.
fn propagate_color_preference_to_pt_child(log: &LogConfig) {
    let stderr_tty = std::io::stderr().is_terminal();
    if should_set_no_color(log.ansi, stderr_tty) {
        std::env::set_var("NO_COLOR", "1");
    }
}

#[cfg(test)]
#[path = "logging_tests.rs"]
mod tests;
