//! Unit tests for lifecycle paths, records, ownership, IPC and transitions.

#[path = "accept.rs"]
mod accept;
#[path = "readiness.rs"]
mod readiness;
#[path = "transitions.rs"]
mod transitions;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::ownership::{owner_is_live, OwnerSession};
use super::spawn::LaunchSpec;
use super::state_dir::{dir_name_for, ensure_state_dir};
use super::state_file;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempConfig {
    root: PathBuf,
    path: PathBuf,
}

impl TempConfig {
    fn new(tag: &str) -> Self {
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let root = base.join(format!(
            "tor-socks5-lifecycle-test-{}-{tag}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(root.as_path()).expect("create test root");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.as_path(), std::fs::Permissions::from_mode(0o700))
                .expect("restrict test root");
        }
        let path = root.join(format!("{tag}.ktav"));
        std::fs::write(&path, "socks5_port = 19051\n").expect("write config");
        Self { root, path }
    }

    fn override_path(&self) -> &Path {
        &self.path
    }

    fn state_dir(&self) -> (PathBuf, String) {
        let (dir, canonical) = ensure_state_dir(Some(self.override_path())).expect("state dir");
        (dir, canonical.to_string_lossy().into_owned())
    }
}

impl Drop for TempConfig {
    fn drop(&mut self) {
        if let Ok(canonical) = self.path.canonicalize() {
            if let Ok(dir) = super::state_dir::state_dir_for(&canonical) {
                let base = dir.parent().map(Path::to_path_buf);
                let _ = std::fs::remove_dir_all(dir);
                if let Some(base) = base {
                    let _ = std::fs::remove_dir(base);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn attempt_state_fences_old_publication_preserves_start_and_withdraws() {
    let cfg = TempConfig::new("attempt-fence");
    let (dir, canonical) = cfg.state_dir();
    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("owner");
    let first = state_file::read(&dir).unwrap().unwrap();
    let first_attempt = session.begin_attempt().expect("first attempt");
    assert!(first_attempt > first.attempt);
    session
        .publish_running_attempt(first_attempt, "127.0.0.1:1")
        .expect("publish A");
    let started = state_file::read(&dir).unwrap().unwrap().started;
    let next_attempt = session.begin_attempt().expect("attempt after gap");
    let gap = state_file::read(&dir).unwrap().unwrap();
    assert_eq!(gap.state, state_file::STATE_STARTING);
    assert_eq!(gap.address, None);
    assert_eq!(gap.started, started);
    assert!(!session.readiness_is_published(first_attempt, "127.0.0.1:1"));
    assert!(session
        .publish_running_attempt(first_attempt, "stale")
        .is_err());
    session
        .publish_running_attempt(next_attempt, "127.0.0.1:2")
        .expect("publish after gap");
    assert!(state_file::read_checked(&dir, Some(&canonical))
        .unwrap()
        .is_some());
}

#[test]
fn failed_publication_retries_same_attempt() {
    let cfg = TempConfig::new("retry-publish");
    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("owner");
    let attempt = session.begin_attempt().expect("attempt");
    let dir = session.dir.clone();
    let state = dir.join(super::state_dir::STATE_FILE);
    let backup = dir.join("state.test-backup");
    std::fs::rename(&state, &backup).expect("hide state temporarily");
    assert!(session
        .publish_running_attempt(attempt, "127.0.0.1:1")
        .is_err());
    std::fs::rename(backup, state).expect("restore state");
    session
        .publish_running_attempt(attempt, "127.0.0.1:2")
        .expect("retry same attempt");
    assert!(session.readiness_is_published(attempt, "127.0.0.1:2"));
}

#[test]
fn dir_name_is_stable_and_path_dependent() {
    let a = dir_name_for(Path::new("/x/a.ktav"));
    let b = dir_name_for(Path::new("/x/a.ktav"));
    let c = dir_name_for(Path::new("/x/b.ktav"));
    assert_eq!(a, b);
    assert_ne!(a, c);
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
    assert_eq!(starting.address, None);
    assert_eq!(starting.config, canonical);
    state_file::write_running(&dir, "127.0.0.1:19051").expect("write running");
    let running = state_file::read(&dir).expect("read").expect("record");
    assert_eq!(running.state, state_file::STATE_RUNNING);
    assert_eq!(running.address.as_deref(), Some("127.0.0.1:19051"));
    assert_eq!(running.pid, 4242);
    assert_eq!(running.started, starting.started);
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
    assert!(state_file::write_starting(&dir, 1, "bad\npath").is_err());
}

#[test]
fn state_record_is_scoped_to_its_config() {
    let cfg = TempConfig::new("scoped");
    let (dir, canonical) = cfg.state_dir();
    state_file::write_starting(&dir, 1, &canonical).expect("write");
    let other = TempConfig::new("other");
    let wrong = other.path.canonicalize().expect("canonicalize");
    let wrong = wrong.to_string_lossy().into_owned();
    assert!(state_file::read_checked(&dir, Some(&wrong)).is_err());
    assert!(state_file::read_checked(&dir, Some(&canonical))
        .unwrap()
        .is_some());
}

#[test]
fn lock_is_the_liveness_oracle_and_releases_on_drop() {
    let cfg = TempConfig::new("lock");
    let (dir, _) = cfg.state_dir();
    assert!(!owner_is_live(&dir).expect("check liveness"));
    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("acquire");
    assert!(owner_is_live(&dir).expect("check liveness"));
    assert!(OwnerSession::acquire(Some(cfg.override_path())).is_err());
    drop(session);
    assert!(!owner_is_live(&dir).expect("check liveness"));
    assert!(OwnerSession::acquire(Some(cfg.override_path())).is_ok());
}

#[test]
fn launch_spec_is_memory_only() {
    let cfg = TempConfig::new("spec");
    let (dir, _) = cfg.state_dir();
    let before = entry_names(&dir);
    let spec = LaunchSpec::current().expect("launch spec");
    assert!(!spec.exe.as_os_str().is_empty());
    assert_eq!(entry_names(&dir), before);
}

#[test]
fn start_intent_lock_serializes() {
    let cfg = TempConfig::new("intent");
    let (dir, _) = cfg.state_dir();
    let first = super::ctl::try_start_intent(&dir)
        .expect("intent lock")
        .expect("acquired");
    assert!(matches!(super::ctl::try_start_intent(&dir), Ok(None)));
    drop(first);
    assert!(super::ctl::try_start_intent(&dir).unwrap().is_some());
}

#[test]
fn stale_running_record_without_channel_is_not_reported_running() {
    let cfg = TempConfig::new("stale-running");
    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("acquire");
    super::ctl::publish_running(&session, "127.0.0.1:19051").expect("publish");
    assert!(matches!(
        super::ctl::status(Some(cfg.override_path())).expect("status"),
        super::ctl::StatusReport::Starting { .. }
    ));
}

struct NoServer;

impl super::ipc::GracefulStop for NoServer {
    fn graceful_stop(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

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

#[tokio::test]
async fn restart_is_refused_when_config_conflicts_with_owner_upstream_and_owner_keeps_serving() {
    let cfg = TempConfig::new("restart-refused");
    std::fs::write(
        cfg.override_path(),
        "listen: 127.0.0.1:1080\ndns_server.enabled: true\n",
    )
    .expect("write dns config");
    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("acquire");
    super::ctl::publish_running(&session, "127.0.0.1:19051").expect("publish running");
    let dir = session.dir.clone();

    struct RecordingStop(std::sync::atomic::AtomicBool);
    impl super::ipc::GracefulStop for RecordingStop {
        fn graceful_stop(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
            self.0.store(true, Ordering::SeqCst);
            Box::pin(async {})
        }
    }
    let stopped = std::sync::Arc::new(RecordingStop(std::sync::atomic::AtomicBool::new(false)));

    let spec = LaunchSpec {
        exe: PathBuf::new(),
        args: vec![
            std::ffi::OsString::from("--config"),
            cfg.override_path().as_os_str().to_owned(),
            std::ffi::OsString::from("--upstream"),
            std::ffi::OsString::from("127.0.0.1:9050"),
        ],
    };
    let listener = super::ipc::prepare(&dir).expect("prepare");
    let owner = tokio::spawn(super::ipc::listen(
        listener,
        std::sync::Arc::new(session),
        spec,
        stopped.clone(),
    ));
    let patience = std::time::Duration::from_secs(30);
    let ask = |request: &'static str| super::ipc::transact(&dir, request, patience);

    let reply = ask("RESTART").await.expect("reply");
    assert_eq!(reply, "ERR restart refused: configuration is not valid");
    assert!(
        !stopped.0.load(Ordering::SeqCst),
        "owner must not stop when the restart is refused"
    );
    let status = ask("STATUS").await.expect("reply");
    assert!(status.starts_with("OK running pid="), "{status}");

    assert_eq!(ask("STOP").await.unwrap(), "OK stopped");
    let outcome = tokio::time::timeout(patience, owner).await.expect("ends");
    assert!(matches!(
        outcome.unwrap().unwrap(),
        super::ipc::Outcome::Stopped
    ));
}

#[test]
fn unit_state_root_is_config_parent_scoped_and_reexec_stable() {
    let cfg = TempConfig::new("isolated-root");
    let canonical = cfg.path.canonicalize().expect("canonical config");
    let expected = canonical
        .parent()
        .expect("config parent")
        .join(".tor-socks5-lifecycle-test")
        .join(dir_name_for(&canonical));
    let (created, _) = cfg.state_dir();
    assert_eq!(created, expected);
    assert_eq!(
        super::state_dir::state_dir_for(&canonical).unwrap(),
        expected
    );
}

#[cfg(unix)]
#[test]
fn state_directory_with_non_private_owner_mode_is_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let cfg = TempConfig::new("mode-0255");
    let (dir, _) = cfg.state_dir();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o255))
        .expect("set non-private permissions");
    assert!(super::state_dir::validate_private_dir(&dir).is_err());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("restore private permissions for cleanup");
}

#[cfg(unix)]
#[test]
fn short_socket_path_does_not_resolve_fixed_temp_root() {
    let dir = Path::new("/short/lifecycle");
    let socket = super::state_dir::socket_path_with_temp(dir, false, || {
        anyhow::bail!("resolver must not be called for a short socket path")
    })
    .expect("ordinary socket path");
    assert_eq!(socket, dir.join(super::state_dir::SOCKET_FILE));
}

#[cfg(unix)]
#[test]
fn long_socket_path_reports_fixed_temp_root_resolution_failure() {
    let dir = Path::new("/").join("x".repeat(110));
    let result = super::state_dir::socket_path_with_temp(&dir, false, || {
        anyhow::bail!("injected fixed-temp resolver failure")
    });
    assert!(result.is_err());
    assert!(format!("{:#}", result.unwrap_err()).contains("injected fixed-temp resolver failure"));
}

#[cfg(unix)]
struct FixedTmpDir(PathBuf);

#[cfg(unix)]
impl FixedTmpDir {
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let path = PathBuf::from("/tmp").join(format!(
            "tor-socks5-short-test-{}-{tag}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(path.as_path()).expect("create fixed-/tmp fixture");
        std::fs::set_permissions(path.as_path(), std::fs::Permissions::from_mode(0o700))
            .expect("restrict fixed-/tmp fixture");
        Self(path)
    }
}

#[cfg(unix)]
impl Drop for FixedTmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[test]
fn long_multibyte_socket_path_is_private_and_usable() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let fixture = FixedTmpDir::new("long");
    let long = fixture.0.join("界".repeat(60));
    std::fs::create_dir(long.as_path()).expect("long state dir");
    let short_dir = fixture.0.join(format!(
        ".owner-short-{}",
        super::state_dir::effective_uid()
    ));
    let socket =
        super::state_dir::socket_path_in_short_dir(&long, &short_dir, true).expect("short path");
    assert!(socket.as_os_str().as_encoded_bytes().len() < 100);
    let short_dir = socket.parent().unwrap();
    let meta = std::fs::symlink_metadata(short_dir).unwrap();
    assert!(meta.file_type().is_dir());
    assert_eq!(meta.uid(), super::state_dir::effective_uid());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
    let listener = std::os::unix::net::UnixListener::bind(socket.as_path()).expect("bind");
    let _client = std::os::unix::net::UnixStream::connect(socket.as_path()).expect("connect");
    drop(listener);
    std::fs::remove_file(socket).expect("remove bound socket");
}

#[cfg(unix)]
#[test]
fn loose_short_socket_directory_is_rejected_without_chmod() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = FixedTmpDir::new("loose");
    let short_dir = fixture.0.join(".owner-short");
    std::fs::create_dir(short_dir.as_path()).expect("create private fallback fixture");
    std::fs::set_permissions(short_dir.as_path(), std::fs::Permissions::from_mode(0o777))
        .expect("make fallback fixture loose");
    let long = fixture.0.join("x".repeat(110));
    assert!(super::state_dir::socket_path_in_short_dir(&long, &short_dir, true).is_err());
    assert_eq!(
        std::fs::metadata(short_dir.as_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o777
    );
}

#[cfg(unix)]
#[test]
fn unix_owner_lock_errors_are_not_reported_as_absence() {
    let cfg = TempConfig::new("lock-error");
    let (dir, _) = cfg.state_dir();
    std::fs::create_dir(dir.join(super::state_dir::LOCK_FILE)).expect("bad lock");
    assert!(super::ownership::owner_is_live(&dir).is_err());
}

fn entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read state dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn the_replacement_is_pinned_to_the_validated_config() {
    use std::ffi::OsString;

    let words = |list: &[&str]| list.iter().map(OsString::from).collect::<Vec<_>>();
    let pinned = |list: &[&str]| {
        LaunchSpec {
            exe: PathBuf::from("tor-socks5"),
            args: words(list),
        }
        .pinned_to(Path::new("checked.ktav"))
        .args
    };

    assert_eq!(
        pinned(&[
            "--upstream",
            "127.0.0.1:9050",
            "--config",
            "old.ktav",
            "--no-upstream",
        ]),
        words(&[
            "--config",
            "checked.ktav",
            "--upstream",
            "127.0.0.1:9050",
            "--no-upstream",
        ])
    );
    assert_eq!(
        pinned(&["--config=old.ktav"]),
        words(&["--config", "checked.ktav"])
    );
    // A test harness argv takes no `--config` and is left alone.
    let harness = ["--exact", "lifecycle::tests::transitions::fixture"];
    assert_eq!(pinned(&harness), words(&harness));
}
