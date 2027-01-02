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
// DEBUG ones. A `Filtered` layer short-circuits disabled events, so a
// recorder placed after the fmt layer still sees every dispatched event;
// determinism comes from the injected filter (no `RUST_LOG` read).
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
    // In tracing-subscriber 0.3 a per-layer filter never disables a
    // callsite globally, so the DEBUG assertion is made on the fmt
    // layer's own writer output (a temp file) — what a real host sees.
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

// --- RotatingLogFile (SRV-N6): deterministic, wall-clock-free tests of
// the *production* writer at a tiny injected threshold: real bytes,
// real renames, real deletion.

/// A record large enough to cross the threshold after the first write.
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
    let tags = *b"JIHGFE"; // .1 .. .6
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

// --- path-safety refusals (audit-ops-1226 items 2/3) -------------------

// Refused at open with the explicit preflight diagnostic (pinned so a
// pre-fix OS open failure cannot satisfy the assertion).
#[test]
fn directory_at_active_path_refused_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    std::fs::create_dir(&log).unwrap();
    let Err(e) = RotatingLogFile::open(log.clone(), 16, 6) else {
        panic!("unsafe log path must be refused");
    };
    assert!(e.to_string().contains("not a regular file"), "{e}");
    assert!(log.is_dir());
}

// A symlink at the active path is never followed; the target is untouched.
#[cfg(unix)]
#[test]
fn symlink_at_active_path_refused_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not touch").unwrap();
    std::os::unix::fs::symlink(&victim, &log).unwrap();
    let Err(e) = RotatingLogFile::open(log.clone(), 16, 6) else {
        panic!("unsafe log path must be refused");
    };
    assert!(e.to_string().contains("not a regular file"), "{e}");
    // The symlink still points at the untouched victim.
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
}

// A Unix-domain socket (no network/IP) is refused at open like any
// other non-regular file.
#[cfg(unix)]
#[test]
fn socket_at_active_path_refused_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("l.log");
    std::os::unix::net::UnixListener::bind(&log).unwrap();
    let Err(e) = RotatingLogFile::open(log.clone(), 16, 6) else {
        panic!("unsafe log path must be refused");
    };
    assert!(e.to_string().contains("not a regular file"), "{e}");
    // The socket was never opened or renamed.
    assert!(log.exists());
}

// A non-regular file planted at the active path fails the rotation (the
// path is checked before any shift and again just before the rename);
// only an explicit restore of the original content lets it recover.
#[cfg(unix)]
#[test]
fn nonregular_active_path_refuses_rotation_until_restored() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
    w.write_all(&record('A', 100)).unwrap();
    w.flush().unwrap();
    // White-box: stage the writer at the active -> .1 step, then swap the
    // open path for a directory (Unix allows deleting the open file).
    w.next_archive = Some(1);
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    assert!(w.write_all(&record('B', 100)).is_err());
    assert!(log.is_dir());
    assert!(!dir.path().join("tor-socks5.log.1").exists());
    // Refusal persists while the obstacle stays (fail closed).
    assert!(w.write_all(&record('B', 100)).is_err());
    assert!(log.is_dir());

    // Explicit restore: the retry shifts it into slot .1 as normal.
    std::fs::remove_dir(&log).unwrap();
    std::fs::write(&log, record('A', 100)).unwrap();
    w.write_all(&record('B', 100)).unwrap();
    w.flush().unwrap();
    drop(w);
    assert_eq!(
        std::fs::read(dir.path().join("tor-socks5.log.1")).unwrap(),
        record('A', 100)
    );
    assert_eq!(std::fs::read(&log).unwrap(), record('B', 100));
}

// A symlink injected at the active path *during* the rotation is refused
// by the pre-shift check.
#[cfg(unix)]
#[test]
fn symlink_injected_during_rotation_refused() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not touch").unwrap();
    let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
    w.write_all(&record('A', 100)).unwrap();
    w.flush().unwrap();
    w.next_archive = Some(1);
    std::fs::remove_file(&log).unwrap();
    std::os::unix::fs::symlink(&victim, &log).unwrap();
    assert!(w.write_all(&record('B', 100)).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
    assert!(!dir.path().join("tor-socks5.log.1").exists());
}

// The mode sampled from the actually opened file is applied at creation
// of each replacement. The 0600 chmod happens AFTER the writer is open,
// exercising the pre-rename re-sample; the fresh active file must carry
// no bits outside 0600 (umask may restrict more).
#[cfg(unix)]
#[test]
fn unix_permissions_sampled_and_preserved_across_rotation() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    std::fs::write(&log, b"").unwrap();
    let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
    // Tighten after startup: the next rotation must re-sample this.
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
    w.write_all(&record('A', 100)).unwrap();
    w.flush().unwrap();
    w.write_all(&record('B', 100)).unwrap();
    w.flush().unwrap();
    drop(w);

    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    // Archived: the tightened mode survived the rotation exactly.
    assert_eq!(mode(&dir.path().join("tor-socks5.log.1")), 0o600);
    // Fresh active: no bits outside 0600; owner rw and the record written
    // via the reopened handle prove the file is usable.
    let fresh = mode(&log);
    assert_eq!(fresh & !0o600, 0, "no bits outside 0600: {fresh:o}");
    assert_eq!(fresh & 0o600, 0o600, "owner rw: {fresh:o}");
    assert_eq!(std::fs::read(&log).unwrap(), record('B', 100));
}

// A retried rotation has no open handle: the mode must come from the path.
#[cfg(unix)]
#[test]
fn unix_permissions_resampled_when_a_rotation_is_retried() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    let set = |mode| std::fs::set_permissions(&log, std::fs::Permissions::from_mode(mode)).unwrap();
    std::fs::write(&log, b"old").unwrap();
    set(0o644);
    let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
    // A failed shift leaves the rotation pending with the handle closed.
    drop(w.file.take());
    w.next_archive = Some(1);
    set(0o600);
    w.write_all(&record('A', 100)).unwrap();

    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.path().join("tor-socks5.log.1")), 0o600);
    assert_eq!(mode(&log) & !0o600, 0, "no bits outside 0600");
}

// --- R-21: recovery when the active log file is deleted while open -------

// Deleting the active file while the writer holds it open must not wedge
// logging: the rotation skips the rename and recreates the active file.
#[test]
fn deleted_active_file_is_recreated_on_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
    w.write_all(&record('A', 100)).unwrap();
    w.flush().unwrap();

    // Close the owned handle the way rotation does, then delete the file.
    drop(w.file.take());
    std::fs::remove_file(&log).unwrap();

    w.write_all(&record('B', 100)).unwrap();
    w.flush().unwrap();
    drop(w);

    assert_eq!(std::fs::read(&log).unwrap(), record('B', 100));
    assert!(!dir.path().join("tor-socks5.log.1").exists());
}

// A symlink planted at the deleted active path is still refused (fail
// closed), the target is untouched and nothing is renamed.
#[cfg(unix)]
#[test]
fn symlink_at_deleted_active_path_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not touch").unwrap();
    let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
    w.write_all(&record('A', 100)).unwrap();
    w.flush().unwrap();

    drop(w.file.take());
    std::fs::remove_file(&log).unwrap();
    std::os::unix::fs::symlink(&victim, &log).unwrap();

    assert!(w.write_all(&record('B', 100)).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
    assert!(std::fs::symlink_metadata(&log)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!dir.path().join("tor-socks5.log.1").exists());
}

// --- R-22: background log override ---------------------------------------

// The background-log path receives the output through the rotating writer,
// with rotation bounded by the injected threshold/archives, and colour off.
#[test]
fn background_log_override_rotates_and_bounds_large_output() {
    let dir = tempfile::tempdir().unwrap();
    let bg = dir.path().join("background.log");
    let cfg = log_cfg();

    let (mut writer, guard, ansi) = make_writer_with(&cfg, Some(&bg), 100, 2);
    assert!(!ansi);

    for i in 0..20u8 {
        let r = record((b'A' + i) as char, 100);
        writer.write_all(&r).unwrap();
    }
    drop(guard); // flush + stop the non-blocking writer thread
    drop(writer);

    let active = dir.path().join("background.log");
    let slot1 = dir.path().join("background.log.1");
    let slot2 = dir.path().join("background.log.2");
    assert!(active.is_file());
    assert!(slot1.is_file());
    assert!(slot2.is_file());
    assert!(!dir.path().join("background.log.3").exists());

    let expected_one = record('T', 100);
    assert_eq!(expected_one.len(), 101);
    assert_eq!(std::fs::read(&active).unwrap(), expected_one);
    assert_eq!(std::fs::read(&slot1).unwrap(), record('S', 100));
    let total = std::fs::read(&active).unwrap().len()
        + std::fs::read(&slot1).unwrap().len()
        + std::fs::read(&slot2).unwrap().len();
    assert_eq!(total, expected_one.len() * 3);
}

// An explicit non-empty `log.output: file` path wins over the env override.
#[test]
fn explicit_file_output_wins_over_background_log() {
    let dir = tempfile::tempdir().unwrap();
    let configured = dir.path().join("configured.log");
    let bg = dir.path().join("background.log");
    let cfg = LogConfig {
        output: LogOutput::File,
        file: configured.to_string_lossy().into_owned(),
        ..log_cfg()
    };

    let (mut writer, guard, ansi) = make_writer_with(&cfg, Some(&bg), 16, 2);
    assert!(!ansi);
    writer.write_all(&record('A', 100)).unwrap();
    drop(guard);
    drop(writer);

    assert_eq!(std::fs::read(&configured).unwrap(), record('A', 100));
    assert!(!bg.exists());
}

// `log.output: file` with an empty `file` uses the background log if set.
#[test]
fn background_log_used_when_file_path_is_empty() {
    let dir = tempfile::tempdir().unwrap();
    let bg = dir.path().join("background.log");
    let cfg = LogConfig {
        output: LogOutput::File,
        file: String::new(),
        ..log_cfg()
    };

    let (mut writer, guard, ansi) = make_writer_with(&cfg, Some(&bg), 16, 2);
    assert!(!ansi);
    writer.write_all(&record('A', 100)).unwrap();
    drop(guard);
    drop(writer);

    assert_eq!(std::fs::read(&bg).unwrap(), record('A', 100));
}

// Tightening permissions after open and then deleting the active path must
// still carry the tightened mode into the recreated active file.
#[cfg(unix)]
#[test]
fn unix_permissions_preserved_when_chmod_then_deleted_before_rotation() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("tor-socks5.log");
    std::fs::write(&log, b"").unwrap();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut w = RotatingLogFile::open(log.clone(), 16, 6).unwrap();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&log).unwrap();

    w.write_all(&record('A', 100)).unwrap();
    w.flush().unwrap();
    w.write_all(&record('B', 100)).unwrap();
    w.flush().unwrap();
    drop(w);

    assert_eq!(std::fs::read(&log).unwrap(), record('B', 100));
    assert!(!dir.path().join("tor-socks5.log.1").exists());
    let fresh = std::fs::metadata(&log).unwrap().permissions().mode() & 0o777;
    assert_eq!(fresh & !0o600, 0, "no bits outside 0600: {fresh:o}");
    assert_eq!(fresh & 0o600, 0o600, "owner rw: {fresh:o}");
}

// --- spawn-log trimming ---------------------------------------------------

#[test]
fn trim_log_if_oversized_truncates_and_append_handle_writes_at_zero() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("start-1.log");
    let mut h1 = std::fs::OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&log)
        .unwrap();
    let mut h2 = h1.try_clone().unwrap();

    h1.write_all(&[b'a'; 60]).unwrap();
    h1.flush().unwrap();
    h2.write_all(&[b'b'; 60]).unwrap();
    h2.flush().unwrap();
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 120);

    assert!(trim_log_if_oversized(&log, 100).unwrap());
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);

    h2.write_all(b"after").unwrap();
    h2.flush().unwrap();
    drop(h1);
    drop(h2);
    assert_eq!(std::fs::read(&log).unwrap(), b"after");
}

#[test]
fn trim_log_if_oversized_leaves_under_cap_file_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("start-2.log");
    std::fs::write(&log, b"short").unwrap();

    assert!(!trim_log_if_oversized(&log, 100).unwrap());
    assert_eq!(std::fs::read(&log).unwrap(), b"short");
}

#[test]
fn trim_log_if_oversized_ignores_directory_and_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let dir_log = dir.path().join("as-dir");
    std::fs::create_dir(&dir_log).unwrap();
    assert!(!trim_log_if_oversized(&dir_log, 10).unwrap());
    assert!(dir_log.is_dir());

    #[cfg(unix)]
    {
        let victim = dir.path().join("victim");
        let link = dir.path().join("link");
        std::fs::write(&victim, vec![b'x'; 200]).unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(!trim_log_if_oversized(&link, 10).unwrap());
        // A link swapped in after the first check is refused by the open too.
        assert!(open_for_trim(&link).unwrap().is_none());
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::metadata(&victim).unwrap().len(), 200);
    }
}
