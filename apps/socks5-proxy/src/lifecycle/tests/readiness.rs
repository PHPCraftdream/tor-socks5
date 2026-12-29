use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::super::{ctl, ipc, ownership::OwnerSession, spawn::LaunchSpec, state_dir, state_file};
use super::TempConfig;

async fn status(config: PathBuf) -> ctl::StatusReport {
    tokio::task::spawn_blocking(move || ctl::status(Some(&config)))
        .await
        .expect("status worker")
        .expect("status")
}

async fn ipc_status(dir: &std::path::Path) -> String {
    ipc::transact(dir, "STATUS", Duration::from_secs(5))
        .await
        .expect("live IPC status")
}

#[tokio::test]
async fn readiness_invalidation_precedes_fallible_persistence_and_live_ctl_probes() {
    let config = TempConfig::new("readiness-ipc");
    std::fs::write(config.override_path(), "listen: 127.0.0.1:0\n").expect("valid config");
    let config_path = config.override_path().to_owned();
    let session = Arc::new(OwnerSession::acquire(Some(&config_path)).expect("owner"));
    let dir = session.dir.clone();
    let a = session.begin_attempt().expect("attempt A");
    session
        .publish_running_attempt(a, "127.0.0.1:19051")
        .expect("publish A");

    let listener = ipc::prepare(&dir).expect("IPC listener");
    let owner = tokio::spawn(ipc::listen(
        listener,
        session.clone(),
        LaunchSpec::current().expect("launch spec"),
        Arc::new(super::NoServer),
    ));

    assert!(matches!(
        status(config_path.clone()).await,
        ctl::StatusReport::Running { .. }
    ));
    let start_path = config_path.clone();
    let report = tokio::task::spawn_blocking(move || ctl::start(Some(&start_path), &[]))
        .await
        .expect("start worker")
        .expect("start existing owner");
    assert!(matches!(
        report.outcome,
        ctl::StartOutcome::AlreadyRunning { .. }
    ));
    assert!(report.log_path.is_none());

    let state = dir.join(state_dir::STATE_FILE);
    let backup = dir.join("readiness-state-backup");
    std::fs::rename(&state, &backup).expect("hide state for failed clear");
    assert!(session.clear_readiness_attempt(a).is_err());
    assert!(!session.readiness_is_published(a, "127.0.0.1:19051"));
    assert!(ipc_status(&dir).await.starts_with("OK starting"));
    std::fs::rename(&backup, &state).expect("restore state after failed clear");
    assert!(matches!(
        status(config_path.clone()).await,
        ctl::StatusReport::Starting { .. }
    ));

    assert!(session.clear_readiness_attempt(a).expect("clear A"));
    assert!(ipc_status(&dir).await.starts_with("OK starting"));
    assert!(matches!(
        state_file::read(&dir)
            .expect("gap record")
            .expect("record")
            .state
            .as_str(),
        state_file::STATE_STARTING
    ));
    let b = session.begin_attempt().expect("attempt B");
    assert!(b > a);
    session
        .publish_running_attempt(b, "127.0.0.1:19052")
        .expect("publish B");
    assert!(!session.clear_readiness_attempt(a).expect("stale clear A"));
    assert!(session
        .publish_running_attempt(a, "127.0.0.1:19051")
        .is_err());
    assert!(matches!(
        status(config_path.clone()).await,
        ctl::StatusReport::Running { address: Some(ref addr), .. } if addr == "127.0.0.1:19052"
    ));

    std::fs::rename(&state, &backup).expect("hide state for failed withdrawal");
    assert!(session.withdraw_attempt(b).is_err());
    assert!(!session.readiness_is_published(b, "127.0.0.1:19052"));
    assert!(ipc_status(&dir).await.starts_with("OK starting"));
    std::fs::rename(&backup, &state).expect("restore state after failed withdrawal");
    assert!(session
        .publish_running_attempt(b, "127.0.0.1:19052")
        .is_err());
    let stale_pid = state_file::read(&dir)
        .expect("read stale state")
        .expect("stale running record")
        .pid;
    let readiness_dir = dir.clone();
    let readiness_config = config_path.canonicalize().expect("canonical config");
    assert!(!tokio::task::spawn_blocking(move || {
        ctl::replacement_is_ready_for_test(&readiness_dir, &readiness_config, stale_pid)
    })
    .await
    .expect("replacement readiness worker")
    .expect("replacement readiness check"));
    assert!(matches!(
        status(config_path).await,
        ctl::StatusReport::Starting { .. }
    ));

    assert_eq!(
        ipc::transact(&dir, "STOP", Duration::from_secs(5))
            .await
            .expect("stop fake owner"),
        "OK stopped"
    );
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), owner)
            .await
            .expect("owner exits")
            .expect("owner task")
            .expect("IPC listener"),
        ipc::Outcome::Stopped
    ));
}

#[tokio::test]
async fn stopping_without_an_owner_does_not_create_state_files() {
    let config = TempConfig::new("stop-absent");
    let canonical = config
        .override_path()
        .canonicalize()
        .expect("canonical config");
    let dir = state_dir::state_dir_for(&canonical).expect("state directory path");
    std::fs::create_dir_all(&dir).expect("existing state directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict state directory permissions");
    }

    assert!(!ctl::stop(Some(config.override_path()))
        .await
        .expect("stop absent owner"));
    assert_eq!(
        std::fs::read_dir(&dir)
            .expect("read existing state directory")
            .count(),
        0,
        "absent stop must not create files in the state directory"
    );
}
