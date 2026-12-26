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

/// Build the non-blocking writer for the configured sink. Returns the
/// writer, its flush guard, and whether ANSI colour should be enabled —
/// resolved by [`resolve_ansi`] from the configured flag and the *actual*
/// destination's TTY status. Any failure to open a file degrades to
/// stderr with a message on the original stderr (the subscriber is not
/// up yet, so `tracing` is not available here).
fn make_writer(log: &LogConfig) -> (NonBlocking, WorkerGuard, bool) {
    // Probe the real TTY status of each standard stream once. A static
    // config flag cannot tell whether stdout/stderr is an actual terminal
    // or has been redirected to a file/pipe (e.g. `> log.err` or a
    // `Start-Process -RedirectStandardError` launch); `is_terminal()`
    // reflects the live handle, so colour is only enabled when the bytes
    // truly go to a console.
    let stdout_tty = std::io::stdout().is_terminal();
    let stderr_tty = std::io::stderr().is_terminal();
    match log.output {
        LogOutput::Stdout => {
            let (nb, guard) = tracing_appender::non_blocking(std::io::stdout());
            let ansi = resolve_ansi(log.ansi, LogOutput::Stdout, stdout_tty, stderr_tty);
            (nb, guard, ansi)
        }
        LogOutput::Stderr => {
            let (nb, guard) = tracing_appender::non_blocking(std::io::stderr());
            let ansi = resolve_ansi(log.ansi, LogOutput::Stderr, stdout_tty, stderr_tty);
            (nb, guard, ansi)
        }
        LogOutput::File => {
            if log.file.trim().is_empty() {
                eprintln!("log.output = file but log.file is empty — falling back to stderr");
                let (nb, guard) = tracing_appender::non_blocking(std::io::stderr());
                // Bytes now land on stderr, so the stderr TTY rule applies.
                let ansi = resolve_ansi(log.ansi, LogOutput::Stderr, stdout_tty, stderr_tty);
                return (nb, guard, ansi);
            }
            match RotatingLogFile::open(
                PathBuf::from(&log.file),
                LOG_ROTATE_THRESHOLD,
                LOG_ROTATE_ARCHIVES,
            ) {
                Ok(file) => {
                    let (nb, guard) = tracing_appender::non_blocking(file);
                    // Real file output: colour is always off.
                    let ansi = resolve_ansi(log.ansi, LogOutput::File, stdout_tty, stderr_tty);
                    (nb, guard, ansi)
                }
                Err(e) => {
                    eprintln!(
                        "could not open log file {:?}: {e} — falling back to stderr",
                        log.file
                    );
                    // Bytes now land on stderr, so the stderr TTY rule applies.
                    let (nb, guard) = tracing_appender::non_blocking(std::io::stderr());
                    let ansi = resolve_ansi(log.ansi, LogOutput::Stderr, stdout_tty, stderr_tty);
                    (nb, guard, ansi)
                }
            }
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

/// Append-only log file with size-based rotation, the inner writer of the
/// tracing `non_blocking` sink. The active file always keeps the configured
/// `log.file` name, so tail/search tooling (and the MCP tools, which open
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
    /// `None` = idle (no rotation pending); `Some(max_archives)` = a fresh
    /// shift starting (`.{N-1}` → `.{N}` next, N = 6); `Some(1)` = shift done,
    /// active → `.1` pending; `Some(0)` = renames done, only the fresh active
    /// reopen remains. Set when a rotation starts, advanced past each
    /// finished step, and cleared **only** after a successful reopen — so a
    /// retry never skips or redoes completed work, and a completed rotation
    /// never leaves a stale pending state (which would make later rotations
    /// no-op and silently reset the size counter).
    next_archive: Option<u32>,
    streak_reported: bool,
}

impl RotatingLogFile {
    fn open(path: PathBuf, threshold: u64, max_archives: u32) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        // Seed from the real size: an already-huge legacy log rotates on the
        // next write instead of growing unbounded.
        let written = file.metadata()?.len();
        Ok(Self {
            path,
            max_archives,
            threshold,
            file: Some(file),
            written,
            next_archive: None,
            streak_reported: false,
        })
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

    /// Resume (and finish) the pending rotation, starting at `next_archive`.
    /// Missing slots are skipped (a young log has no `.6` yet); each step
    /// advances `next_archive` as soon as it succeeds, so a failure never
    /// discards or redoes completed work, and the pending state is cleared
    /// only after the fresh active file is open.
    fn rotate(&mut self) -> std::io::Result<()> {
        let mut slot = match self.next_archive {
            Some(slot) => slot,
            None => return Ok(()), // nothing pending: keep the writer open
        };
        // The owned handle must be closed before any rename (Windows).
        drop(self.file.take());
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
            std::fs::rename(&self.path, self.archive_path(1))?;
            self.next_archive = Some(0);
        }
        // Fresh active file: the normal end of a rotation, and the recovery
        // path when a previous run renamed the active file but failed to
        // reopen (create re-materialises the stable active path).
        self.file = Some(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?,
        );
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
mod tests {
    use std::sync::Mutex;

    use tracing::Level;
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use tracing_subscriber::Layer;

    use super::*;

    // (а) configured on + real terminal → colours on.
    #[test]
    fn ansi_on_when_configured_and_stdout_is_terminal() {
        assert!(resolve_ansi(true, LogOutput::Stdout, true, false));
    }

    #[test]
    fn ansi_on_when_configured_and_stderr_is_terminal() {
        assert!(resolve_ansi(true, LogOutput::Stderr, false, true));
    }

    // (б) configured on but redirected (not a terminal) → colours off, so
    // raw escape bytes never land in a redirected file/pipe.
    #[test]
    fn ansi_off_when_stdout_redirected() {
        assert!(!resolve_ansi(true, LogOutput::Stdout, false, true));
    }

    #[test]
    fn ansi_off_when_stderr_redirected() {
        assert!(!resolve_ansi(true, LogOutput::Stderr, true, false));
    }

    // (в) explicitly disabled by the user → off even on a real terminal.
    #[test]
    fn ansi_off_when_configured_off_even_on_terminal() {
        assert!(!resolve_ansi(false, LogOutput::Stdout, true, true));
        assert!(!resolve_ansi(false, LogOutput::Stderr, true, true));
    }

    // (г) file destination → always off, regardless of flag or TTY status.
    #[test]
    fn ansi_always_off_for_file_output() {
        assert!(!resolve_ansi(true, LogOutput::File, true, true));
        assert!(!resolve_ansi(false, LogOutput::File, false, false));
    }

    // A stream's decision depends only on its own TTY status: the stdout
    // rule never consults stderr's TTY bit, and vice versa.
    #[test]
    fn each_stream_uses_only_own_tty_status() {
        assert!(resolve_ansi(true, LogOutput::Stdout, true, false));
        assert!(!resolve_ansi(true, LogOutput::Stdout, false, true));
        assert!(resolve_ansi(true, LogOutput::Stderr, false, true));
        assert!(!resolve_ansi(true, LogOutput::Stderr, true, false));
    }

    // --- should_set_no_color (the PT-child colour-propagation decision) ---
    //
    // The PT child always writes to its inherited stderr, so NO_COLOR is
    // set iff ANSI would be off for a stderr destination — i.e. the exact
    // negation of `resolve_ansi(..., LogOutput::Stderr, t, t)`.

    // configured on + stderr is a real terminal → colour on → NO_COLOR NOT
    // set, so a terminal PT child still gets colours.
    #[test]
    fn no_color_not_set_when_configured_and_stderr_is_terminal() {
        assert!(!should_set_no_color(true, true));
    }

    // configured on but stderr redirected (not a terminal) → colour off →
    // NO_COLOR set, so the PT child's inherited-stderr bytes stay plain.
    #[test]
    fn no_color_set_when_stderr_redirected_even_if_configured() {
        assert!(should_set_no_color(true, false));
    }

    // explicitly disabled by the user → colour off even on a terminal →
    // NO_COLOR set, propagating the user's opt-out to the PT child too.
    #[test]
    fn no_color_set_when_configured_off_even_on_terminal() {
        assert!(should_set_no_color(false, true));
    }

    // both off: configured off and no terminal → NO_COLOR set.
    #[test]
    fn no_color_set_when_configured_off_and_redirected() {
        assert!(should_set_no_color(false, false));
    }

    // --- log_layer acceptance (H12): a layer built from a `LogConfig` at
    // INFO passes INFO/WARN events from production targets and filters out
    // DEBUG ones. A `Filtered` layer (via `with_filter`) short-circuits
    // disabled events, so a recorder placed after the fmt layer sees only
    // enabled events. Deterministic in CI (no `RUST_LOG` set): the
    // `try_from_default_env` fallback is the config's own filter.
    #[derive(Clone, Default)]
    struct RecordingLayer {
        seen: std::sync::Arc<Mutex<Vec<(Level, String)>>>,
    }

    impl<S: tracing::Subscriber> Layer<S> for RecordingLayer {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            self.seen.lock().unwrap().push((
                *event.metadata().level(),
                event.metadata().target().to_owned(),
            ));
        }
    }

    fn log_cfg() -> LogConfig {
        LogConfig {
            default: "info".to_owned(),
            targets: Default::default(),
            output: LogOutput::Stderr,
            file: String::new(),
            ansi: false,
        }
    }

    #[test]
    fn log_layer_passes_info_from_production_targets_and_filters_debug() {
        // Note on observability: in `tracing-subscriber` 0.3, a per-layer
        // filter (`with_filter`) intentionally never disables a callsite or
        // event globally, so a recorder layer placed *after* the filtered
        // fmt layer still receives every dispatched event. The DEBUG
        // assertion is therefore made on the fmt layer's own writer output
        // (a temp file) — the observable a real host sees.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("probe.log");
        let cfg = LogConfig {
            output: LogOutput::File,
            file: file.to_string_lossy().into_owned(),
            ..log_cfg()
        };
        let (layer, guard) =
            log_layer_with_filter(&cfg, tracing_subscriber::filter::EnvFilter::new("info"));
        let recorder = RecordingLayer::default();
        let subscriber = tracing_subscriber::registry()
            .with(layer)
            .with(recorder.clone());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "tor_socks5_runtime::bridge_manager", "probe info");
            tracing::warn!(target: "tor_socks5_runtime::bridge_manager", "probe warn");
            tracing::debug!(target: "tor_socks5_runtime::bridge_manager", "probe debug");
        });

        // The recorder saw the INFO and WARN events from a production target.
        let seen = recorder.seen.lock().unwrap();
        assert!(seen.contains(&(Level::INFO, "tor_socks5_runtime::bridge_manager".to_owned())));
        assert!(seen.contains(&(Level::WARN, "tor_socks5_runtime::bridge_manager".to_owned())));
        drop(seen);

        // The fmt layer itself wrote the INFO record but not the DEBUG one.
        drop(guard); // flush + stop the non-blocking writer thread
        let written = std::fs::read_to_string(&file).unwrap();
        assert!(written.contains("probe info"));
        assert!(!written.contains("probe debug"));
    }

    // --- RotatingLogFile (SRV-N6) -----------------------------------------
    //
    // Deterministic, wall-clock-free tests of the *production* writer at a
    // tiny injected threshold: real bytes, real renames, real deletion.

    /// A record large enough to cross the threshold on its own after the
    /// first write (`written > 0` guard).
    fn record(tag: char, len: usize) -> Vec<u8> {
        let mut v = vec![b'x'; len.saturating_sub(2)];
        v.insert(0, b'<');
        v.insert(1, tag as u8);
        v.push(b'>');
        v
    }

    #[test]
    fn rotates_shifts_window_and_keeps_active_name() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("tor-socks5.log");
        let threshold = 100u64;
        let mut w = RotatingLogFile::open(log.clone(), threshold, 6).unwrap();

        // 11 records × ~100 B: ten rotations, so the oldest archives are
        // evicted and only .1..=.6 survive.
        for i in 0..11u8 {
            let r = record((b'A' + i) as char, 100);
            w.write_all(&r).unwrap();
            w.flush().unwrap();
        }
        drop(w);

        // Active name is stable and holds the *newest* record.
        let active = std::fs::read(&log).unwrap();
        assert_eq!(active, record('K', 100));

        // Most-recent-first window: .N-1 one record older than .N.
        let tags = [b'J', b'I', b'H', b'G', b'F', b'E']; // .1 .. .6
        for (idx, &expected_tag) in tags.iter().enumerate() {
            let n = (idx + 1) as u32;
            let p = dir.path().join(format!("tor-socks5.log.{n}"));
            let bytes = std::fs::read(&p).unwrap();
            assert_eq!(bytes, record(expected_tag as char, 100), "slot {n}");
        }

        // Evicted: everything older than slot 6 must be gone.
        for tag in b'A'..b'E' {
            let p = dir
                .path()
                .join(format!("tor-socks5.log.{}", 6 + (tag - b'A') + 1));
            assert!(!p.exists(), "evicted archive {p:?} must not exist");
        }
    }

    #[test]
    fn appends_to_existing_log_and_format_survives_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("tor-socks5.log");

        // Simulate a pre-existing log written by an older build (plain
        // append, no rotation): it must stay readable and be carried
        // verbatim into the first archive.
        let existing = b"2026-12-25T00:00:00Z INFO existing line one\n\
                         2026-12-25T00:00:01Z WARN existing line two\n";
        std::fs::write(&log, existing).unwrap();

        let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
        w.write_all(&record('A', 100)).unwrap();
        w.flush().unwrap();
        w.write_all(&record('B', 100)).unwrap();
        w.flush().unwrap();
        drop(w);

        // The original bytes moved intact (and alone) into slot 2 — the
        // active file was renamed before the first new record was written,
        // so the archive holds exactly the legacy content, no duplicates.
        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.2")).unwrap(),
            existing
        );

        // Active and slot 1 hold only the newest records, byte-exact.
        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.1")).unwrap(),
            record('A', 100)
        );
        assert_eq!(std::fs::read(&log).unwrap(), record('B', 100));
    }

    #[test]
    fn active_rename_failure_reports_no_reaging_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("tor-socks5.log");
        let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
        w.write_all(&record('A', 100)).unwrap();
        w.flush().unwrap();

        // Preseed a regular archive and stage the writer at the progress
        // point where the window shift is done and only the active -> .1
        // rename remains (white-box: `next_archive == Some(1)`).
        std::fs::write(dir.path().join("tor-socks5.log.2"), b"marker-2").unwrap();
        std::fs::write(dir.path().join("tor-socks5.log.3"), b"marker-3").unwrap();
        w.next_archive = Some(1);

        // A directory occupying slot .1 makes that rename fail on every
        // platform.
        std::fs::create_dir(dir.path().join("tor-socks5.log.1")).unwrap();

        // The write fails → the non-blocking worker drops the record; the
        // writer never silently appends without bound.
        assert!(w.write_all(&record('B', 100)).is_err());

        // Nothing moved on failure: the active file is untouched and the
        // preseeded archives were not re-aged (no .4 appeared, markers stay
        // at their slots).
        assert_eq!(std::fs::read(&log).unwrap(), record('A', 100));
        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.2")).unwrap(),
            b"marker-2"
        );
        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.3")).unwrap(),
            b"marker-3"
        );
        assert!(!dir.path().join("tor-socks5.log.4").exists());

        // Remove the obstacle: the retry finishes the *pending* rename only
        // — no shift re-run, markers stay put — and recovers.
        std::fs::remove_dir(dir.path().join("tor-socks5.log.1")).unwrap();
        w.write_all(&record('B', 100)).unwrap();
        w.flush().unwrap();
        drop(w);

        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.1")).unwrap(),
            record('A', 100)
        );
        assert_eq!(std::fs::read(&log).unwrap(), record('B', 100));
        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.2")).unwrap(),
            b"marker-2"
        );
        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.3")).unwrap(),
            b"marker-3"
        );
        assert!(!dir.path().join("tor-socks5.log.4").exists());
    }

    #[test]
    fn nonregular_archive_slot_stops_shift_with_progress_kept() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("tor-socks5.log");
        let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
        w.write_all(&record('A', 100)).unwrap();
        w.flush().unwrap();

        // A directory at a *source* slot stops the shift there — earlier
        // steps keep their progress, later ones never run.
        std::fs::create_dir(dir.path().join("tor-socks5.log.2")).unwrap();
        std::fs::write(dir.path().join("tor-socks5.log.3"), b"marker-3").unwrap();
        assert!(w.write_all(&record('B', 100)).is_err());
        // The active file was not touched, the marker was shifted exactly
        // one step (.3 -> .4) and everything else is unchanged.
        assert_eq!(std::fs::read(&log).unwrap(), record('A', 100));
        assert!(dir.path().join("tor-socks5.log.2").is_dir());
        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.4")).unwrap(),
            b"marker-3"
        );
        assert!(!dir.path().join("tor-socks5.log.1").exists());
        assert!(!dir.path().join("tor-socks5.log.5").exists());
    }

    #[test]
    fn young_log_rotates_without_missing_archive_errors() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("tor-socks5.log");
        let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();

        // A single rotation on a log with no archives yet exercises the
        // expected-NotFound path for every missing slot.
        w.write_all(&record('A', 100)).unwrap();
        w.flush().unwrap();
        w.write_all(&record('B', 100)).unwrap();
        w.flush().unwrap();
        drop(w);

        assert_eq!(std::fs::read(&log).unwrap(), record('B', 100));
        assert_eq!(
            std::fs::read(dir.path().join("tor-socks5.log.1")).unwrap(),
            record('A', 100)
        );
        for n in 2..=6u32 {
            assert!(!dir.path().join(format!("tor-socks5.log.{n}")).exists());
        }
    }
}
