//! Unit tests for the lifecycle core. The integration (`main`/CLI) wiring is
//! owned elsewhere; these tests exercise the pieces that stand alone: the
//! per-config directory naming, the secret-free state record, the OS-lock
//! liveness oracle, and the launch-spec capture. No real proxy is ever
//! started, stopped or signalled here.

use std::path::{Path, PathBuf};

use super::ownership::{owner_is_live, OwnerSession};
use super::spawn::LaunchSpec;
use super::state_dir::{dir_name_for, ensure_state_dir};
use super::state_file;

/// A test-scoped config file plus a handle that removes it on drop.
struct TempConfig {
    _guard: tempfile::TempDir,
    path: PathBuf,
}

impl TempConfig {
    fn new(tag: &str) -> TempConfig {
        let guard = tempfile::tempdir().expect("tempdir");
        let path = guard.path().join(format!("{tag}.ktav"));
        std::fs::write(&path, "socks5_port = 19051\n").expect("write config");
        TempConfig {
            _guard: guard,
            path,
        }
    }

    fn override_path(&self) -> &Path {
        &self.path
    }

    /// The state directory for this config, cleaned up on drop of the guard
    /// is not enough (it lives under the shared base), so tests remove it.
    fn state_dir(&self) -> (PathBuf, String) {
        let (dir, canonical) = ensure_state_dir(Some(self.override_path())).expect("state dir");
        (dir, canonical.to_string_lossy().into_owned())
    }
}

impl Drop for TempConfig {
    fn drop(&mut self) {
        if let Ok(canonical) = self.path.canonicalize() {
            if let Ok(dir) = super::state_dir::state_dir_for(&canonical) {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

#[test]
fn dir_name_is_stable_and_path_dependent() {
    let a = dir_name_for(Path::new("/x/a.ktav"));
    let b = dir_name_for(Path::new("/x/a.ktav"));
    let c = dir_name_for(Path::new("/x/b.ktav"));
    assert_eq!(a, b, "same canonical path must map to the same directory");
    assert_ne!(a, c, "different configs must not share a state directory");
    assert!(a.starts_with("lc-"));
}

#[test]
fn state_record_lifecycle_round_trips() {
    let cfg = TempConfig::new("record");
    let (dir, canonical) = cfg.state_dir();

    state_file::write_starting(&dir, 4242, &canonical).expect("write starting");
    let starting = state_file::read_checked(&dir, Some(&canonical))
        .expect("read")
        .expect("record");
    assert_eq!(starting.state, state_file::STATE_STARTING);
    assert_eq!(starting.pid, 4242);
    assert_eq!(starting.address, None, "no address before readiness");
    assert_eq!(starting.config, canonical);

    state_file::write_running(&dir, "127.0.0.1:19051").expect("write running");
    let running = state_file::read(&dir).expect("read").expect("record");
    assert_eq!(running.state, state_file::STATE_RUNNING);
    assert_eq!(running.address.as_deref(), Some("127.0.0.1:19051"));
    assert_eq!(running.pid, 4242, "readiness keeps the owner pid");
    assert_eq!(running.started, starting.started, "uptime basis is stable");

    state_file::write_stopped(&dir).expect("write stopped");
    let stopped = state_file::read(&dir).expect("read").expect("record");
    assert_eq!(stopped.state, state_file::STATE_STOPPED);
    assert_eq!(stopped.address, None);
    assert_eq!(stopped.config, canonical);
}

#[test]
fn state_record_rejects_newline_paths() {
    let cfg = TempConfig::new("newline");
    let (dir, _) = cfg.state_dir();
    assert!(
        state_file::write_starting(&dir, 1, "bad\npath").is_err(),
        "newline-bearing config path must be refused, never persisted"
    );
}

#[test]
fn state_record_is_scoped_to_its_config() {
    let cfg = TempConfig::new("scoped");
    let (dir, canonical) = cfg.state_dir();
    state_file::write_starting(&dir, 1, &canonical).expect("write");

    let other = TempConfig::new("other");
    let wrong = other.path.canonicalize().expect("canonicalize");
    let wrong = wrong.to_string_lossy().into_owned();
    assert!(
        state_file::read_checked(&dir, Some(&wrong)).is_err(),
        "a record naming another config must not be trusted"
    );
    assert!(state_file::read_checked(&dir, Some(&canonical))
        .expect("read")
        .is_some());
}

#[test]
fn lock_is_the_liveness_oracle_and_releases_on_drop() {
    let cfg = TempConfig::new("lock");
    let (dir, _) = cfg.state_dir();

    assert!(!owner_is_live(&dir), "no owner yet");

    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("first acquire");
    assert!(owner_is_live(&dir), "owner holds the lock");

    assert!(
        OwnerSession::acquire(Some(cfg.override_path())).is_err(),
        "second acquire must fail while the lock is held"
    );

    drop(session);
    assert!(
        !owner_is_live(&dir),
        "lock must release when the handle drops"
    );
    assert!(
        OwnerSession::acquire(Some(cfg.override_path())).is_ok(),
        "re-acquire after release"
    );
}

#[test]
fn launch_spec_is_memory_only() {
    let cfg = TempConfig::new("spec");
    let (dir, _) = cfg.state_dir();

    let before = entry_names(&dir);
    let spec = LaunchSpec::current().expect("launch spec");
    assert!(!spec.exe.as_os_str().is_empty(), "current exe must resolve");
    // Nothing was written to disk by capturing the spec.
    assert_eq!(
        entry_names(&dir),
        before,
        "capturing launch overrides must never persist anything"
    );
}

#[test]
fn start_intent_lock_serializes() {
    let cfg = TempConfig::new("intent");
    let (dir, _) = cfg.state_dir();

    let first = super::ctl::try_start_intent(&dir)
        .expect("intent lock")
        .expect("acquired");
    assert!(
        matches!(super::ctl::try_start_intent(&dir), Ok(None)),
        "a second concurrent start must be refused while the intent is held"
    );
    drop(first);
    assert!(
        super::ctl::try_start_intent(&dir)
            .expect("intent lock")
            .is_some(),
        "intent must be re-acquirable after the holder drops (crashed starter never wedges it)"
    );
}

/// Regression: a stale `running` state record written while the owner lock
/// is held must not make `status` report `Running` when the owner never
/// created a command channel — readiness is only ever confirmed by a live
/// STATUS probe, never by the record alone.
#[test]
fn stale_running_record_without_channel_is_not_reported_running() {
    let cfg = TempConfig::new("stale-running");

    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("acquire");
    // Publish readiness even though no command channel was ever prepared.
    super::ctl::publish_running(&session, "127.0.0.1:19051").expect("publish running");

    match super::ctl::status(Some(cfg.override_path())).expect("status") {
        super::ctl::StatusReport::Running { .. } => {
            panic!("stale `running` record without a live channel must not report Running")
        }
        other => assert!(
            matches!(other, super::ctl::StatusReport::Starting { .. }),
            "expected Starting (lock held, readiness unverified), got {other:?}"
        ),
    }
}

struct NoServer;

impl super::ipc::GracefulStop for NoServer {
    fn graceful_stop(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

/// On Windows every request after the first one read as empty.
#[tokio::test]
async fn the_channel_answers_every_client_and_then_stops() {
    let cfg = TempConfig::new("many-clients");
    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("acquire");
    super::ctl::publish_running(&session, "127.0.0.1:19051").expect("publish running");
    let dir = session.dir.clone();
    let listener = super::ipc::prepare(&dir).expect("prepare");
    let owner = tokio::spawn(super::ipc::listen(
        listener,
        std::sync::Arc::new(session),
        LaunchSpec::current().expect("spec"),
        std::sync::Arc::new(NoServer),
    ));
    let patience = std::time::Duration::from_secs(30);
    let ask = |request: &'static str| super::ipc::transact(&dir, request, patience);
    for attempt in 0..5 {
        let reply = ask("STATUS").await.expect("reply");
        assert!(reply.starts_with("OK running pid="), "{attempt}: {reply}");
    }
    assert_eq!(ask("NONSENSE").await.unwrap(), "ERR unknown command");
    assert_eq!(ask("STOP").await.unwrap(), "OK stopped");
    let outcome = tokio::time::timeout(patience, owner).await.expect("ends");
    assert!(matches!(
        outcome.unwrap().unwrap(),
        super::ipc::Outcome::Stopped
    ));
}

/// Regression: `ipc::prepare` must fail (fail closed) rather than panic or
/// silently succeed when the state directory path is too long for a Unix
/// socket file. Uses a private tempdir and an overlong path component.
#[cfg(unix)]
#[tokio::test]
async fn prepare_fails_on_overlong_state_dir_path() {
    let guard = tempfile::tempdir().unwrap();
    let long = guard.path().join("a".repeat(120));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&long)
        .unwrap();
    assert!(
        super::ipc::prepare(&long).is_err(),
        "overlong path must fail prepare"
    );
}

fn entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read state dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}
