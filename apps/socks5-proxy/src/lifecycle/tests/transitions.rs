use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::time::Duration;

use super::super::{
    ctl,
    ownership::{OwnerSession, TransitionIntent},
    replacement_acquire,
    spawn::LaunchSpec,
    REPLACE_ENV_VAR,
};
use super::{NoServer, TempConfig};
use clap::Parser;

const PATIENCE: Duration = Duration::from_secs(45);

#[tokio::test]
async fn fixture() {
    let Some(config) = std::env::var_os("TS5_TEST_CONFIG").map(PathBuf::from) else {
        return;
    };

    let session = if std::env::var_os(REPLACE_ENV_VAR).is_some() {
        let waiting = marker(&config, "waiting");
        let release = marker(&config, "release");
        std::fs::write(waiting, b"waiting").expect("write replacement waiting marker");
        tokio::time::timeout(PATIENCE, async {
            while !release.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("replacement release marker");
        replacement_acquire(Some(&config)).expect("acquire replacement owner")
    } else {
        OwnerSession::acquire(Some(&config)).expect("acquire fixture owner")
    };

    let session = Arc::new(session);
    let command_task = ctl::serve_commands(
        session.clone(),
        LaunchSpec::current().expect("launch spec"),
        Arc::new(NoServer),
    )
    .expect("serve lifecycle commands");
    session
        .publish_running("127.0.0.1:1234")
        .expect("publish running");
    let outcome = tokio::time::timeout(PATIENCE, command_task)
        .await
        .expect("command task exceeded 45 seconds")
        .expect("command task join");
    let _ = outcome;
}

#[tokio::test]
async fn restart_handoff_serializes_a_real_start() {
    handoff(false).await;
}

#[tokio::test]
async fn restart_handoff_serializes_a_real_stop() {
    handoff(true).await;
}

async fn handoff(stop: bool) {
    let config = TempConfig::new("transition-child");
    std::fs::write(config.override_path(), "listen: 127.0.0.1:0\n").expect("write valid config");
    let (dir, _) = config.state_dir();
    let waiting = marker(config.override_path(), "waiting");
    let release = marker(config.override_path(), "release");
    let release_guard = ReleaseOnDrop(release.clone());

    let mut owner = ChildGuard(Some(
        Command::new(std::env::current_exe().expect("current test executable"))
            .arg("--exact")
            .arg("lifecycle::tests::transitions::fixture")
            .env("TS5_TEST_CONFIG", config.override_path())
            .env_remove(REPLACE_ENV_VAR)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn fixture owner"),
    ));

    let old_pid = wait_running(config.override_path()).await;
    let restart_config = config.override_path().to_path_buf();
    let restart = tokio::spawn(async move { ctl::restart(Some(&restart_config), || Ok(())).await });

    wait_for_file(&waiting).await;
    let exit = wait_for_exit(owner.0.as_mut().expect("fixture child")).await;
    assert!(
        exit.success(),
        "fixture owner exited unsuccessfully: {exit}"
    );
    assert!(TransitionIntent::try_acquire(&dir)
        .expect("inspect transition lock")
        .is_none());

    let race_config = config.override_path().to_path_buf();
    let race = if stop {
        TransitionRace::Stop(tokio::spawn(
            async move { ctl::stop(Some(&race_config)).await },
        ))
    } else {
        TransitionRace::Start(tokio::task::spawn_blocking(move || {
            ctl::start(Some(&race_config), &[])
        }))
    };
    wait_for_file(&dir.join("transition-waiting")).await;
    assert!(
        !race.is_finished(),
        "racing transition should still be waiting"
    );

    std::fs::write(&release, b"release").expect("release replacement barrier");
    tokio::time::timeout(PATIENCE, restart)
        .await
        .expect("restart timed out")
        .expect("restart task")
        .expect("restart replacement");

    match race {
        TransitionRace::Stop(stop) => {
            assert!(tokio::time::timeout(PATIENCE, stop)
                .await
                .expect("stop timed out")
                .expect("stop task")
                .expect("stop replacement"));
            assert!(matches!(
                ctl::status(Some(config.override_path())).expect("status after stop"),
                ctl::StatusReport::NotRunning
            ));
        }
        TransitionRace::Start(start) => {
            let report = tokio::time::timeout(PATIENCE, start)
                .await
                .expect("start timed out")
                .expect("start task")
                .expect("start replacement");
            let replacement_pid =
                match ctl::status(Some(config.override_path())).expect("replacement status") {
                    ctl::StatusReport::Running { pid, .. } => pid,
                    other => panic!("replacement is not running: {other:?}"),
                };
            assert_eq!(
                report.pid, replacement_pid,
                "start observed the replacement PID"
            );
            assert_ne!(report.pid, old_pid, "start observed a new owner");
            assert!(matches!(
                report.outcome,
                ctl::StartOutcome::AlreadyRunning { .. }
            ));
            assert!(
                tokio::time::timeout(PATIENCE, ctl::stop(Some(config.override_path())))
                    .await
                    .expect("stop timed out")
                    .expect("stop replacement")
            );
        }
    }

    drop(release_guard);
}

#[tokio::test]
async fn stop_does_not_probe_owner_while_a_start_transition_exists() {
    const BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

    let config = TempConfig::new("stop-start-preflight");
    let (dir, _) = config.state_dir();
    let owner_lock = dir.join(super::super::state_dir::LOCK_FILE);
    let (spawn_entered_tx, spawn_entered_rx) = std::sync::mpsc::channel();
    let (acquire_tx, acquire_rx) = std::sync::mpsc::channel();
    let (owner_ready_tx, owner_ready_rx) = tokio::sync::oneshot::channel();
    let (release_owner_tx, release_owner_rx) = tokio::sync::oneshot::channel();
    let start_dir = dir.clone();
    let start_config = config.override_path().to_path_buf();

    let start = tokio::task::spawn_blocking(move || {
        ctl::start_serialized::<()>(
            &start_dir,
            || Ok(None),
            || {
                std::fs::create_dir(&owner_lock).expect("make owner.lock a directory");
                spawn_entered_tx.send(()).expect("signal spawn barrier");
                acquire_rx
                    .recv_timeout(BARRIER_TIMEOUT)
                    .expect("release spawn barrier before owner acquire");

                let session = Arc::new(
                    OwnerSession::acquire(Some(&start_config)).expect("acquire fresh owner"),
                );
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("build owner runtime");
                let command_task = {
                    let _entered = runtime.enter();
                    ctl::serve_commands(
                        session.clone(),
                        LaunchSpec::current().expect("launch spec"),
                        Arc::new(NoServer),
                    )
                    .expect("serve owner IPC")
                };
                session
                    .publish_running("127.0.0.1:1234")
                    .expect("publish running");
                runtime.block_on(async {
                    let reply =
                        super::super::ipc::transact(&session.dir, "STATUS", BARRIER_TIMEOUT)
                            .await
                            .expect("owner IPC responds");
                    assert!(reply.starts_with("OK running pid="), "{reply}");
                });
                owner_ready_tx.send(()).expect("signal IPC ready");

                runtime.block_on(async {
                    tokio::time::timeout(BARRIER_TIMEOUT, release_owner_rx)
                        .await
                        .expect("release owner before transition ends")
                        .expect("owner release signal");
                    session.stop_test_listener().await;
                    tokio::time::timeout(BARRIER_TIMEOUT, command_task)
                        .await
                        .expect("owner command task timed out")
                        .expect("owner command task join");
                });
                drop(session);
                Ok(())
            },
        )
    });

    // The start owns the transition intent and pauses before acquiring owner.lock.
    tokio::time::timeout(BARRIER_TIMEOUT, async {
        while spawn_entered_rx.try_recv().is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("start did not reach pre-acquire barrier");
    let stop_config = config.override_path().to_path_buf();
    let stop = tokio::spawn(async move { ctl::stop(Some(&stop_config)).await });
    let waiting = dir.join("transition-waiting");
    tokio::time::timeout(BARRIER_TIMEOUT, async {
        while !waiting.exists() && !stop.is_finished() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("stop did not reach transition wait");
    assert!(
        waiting.exists(),
        "stop should wait on the existing transition without probing owner.lock"
    );
    assert!(
        !stop.is_finished(),
        "stop must remain behind the start intent"
    );

    // A directory at owner.lock makes any premature liveness probe fail on
    // both Unix and Windows. Remove it only after stop has visibly waited.
    std::fs::remove_dir(dir.join(super::super::state_dir::LOCK_FILE))
        .expect("remove owner.lock sentinel");
    acquire_tx.send(()).expect("release owner-acquire barrier");
    tokio::time::timeout(BARRIER_TIMEOUT, owner_ready_rx)
        .await
        .expect("owner did not serve IPC")
        .expect("owner-ready signal");
    assert!(
        !stop.is_finished(),
        "stop remains blocked while start owns intent"
    );

    // Stop the in-process fixture owner before releasing the transition: the
    // real stop call then observes absence instead of waiting on this test PID.
    release_owner_tx.send(()).expect("release fixture owner");
    tokio::time::timeout(BARRIER_TIMEOUT, start)
        .await
        .expect("serialized start timed out")
        .expect("serialized start task")
        .expect("serialized start succeeds");
    assert!(!tokio::time::timeout(BARRIER_TIMEOUT, stop)
        .await
        .expect("stop timed out")
        .expect("stop task")
        .expect("stop succeeds"));
}

#[tokio::test]
async fn cli_start_waits_for_transition_before_checking_live_owner() {
    let config = TempConfig::new("cli-transition");
    let (dir, _) = config.state_dir();
    let session = Arc::new(OwnerSession::acquire(Some(config.override_path())).expect("owner"));
    let command_task = ctl::serve_commands(
        session.clone(),
        LaunchSpec::current().expect("launch spec"),
        Arc::new(NoServer),
    )
    .expect("serve lifecycle commands");
    session
        .publish_running("127.0.0.1:1234")
        .expect("publish running");
    tokio::task::yield_now().await;
    let status_config = config.override_path().to_path_buf();
    assert!(matches!(
        tokio::task::spawn_blocking(move || ctl::status(Some(&status_config)))
            .await
            .expect("status worker")
            .expect("live owner answers STATUS"),
        ctl::StatusReport::Running { .. }
    ));

    let intent = TransitionIntent::try_acquire(&dir)
        .expect("acquire transition lock")
        .expect("transition lock is free");
    let cli_config = config.override_path().to_path_buf();
    let start = tokio::task::spawn_blocking(move || {
        let cli = crate::cli::Cli::try_parse_from([
            "tor-socks5",
            "--config",
            cli_config.to_str().expect("config path is UTF-8"),
            "start",
        ])
        .expect("parse start CLI");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread runtime")
            .block_on(crate::lifecycle_start(cli))
    });

    wait_for_file(&dir.join("transition-waiting")).await;
    assert!(
        !start.is_finished(),
        "CLI start should wait for the transition lock"
    );
    drop(intent);
    assert_eq!(
        tokio::time::timeout(PATIENCE, start)
            .await
            .expect("CLI start timed out")
            .expect("CLI start task")
            .expect("CLI start succeeds"),
        std::process::ExitCode::SUCCESS
    );

    session.stop_test_listener().await;
    tokio::time::timeout(PATIENCE, command_task)
        .await
        .expect("command task timed out")
        .expect("command task join");
}

enum TransitionRace {
    Stop(tokio::task::JoinHandle<anyhow::Result<bool>>),
    Start(tokio::task::JoinHandle<anyhow::Result<ctl::StartReport>>),
}

impl TransitionRace {
    fn is_finished(&self) -> bool {
        match self {
            Self::Stop(task) => task.is_finished(),
            Self::Start(task) => task.is_finished(),
        }
    }
}

fn marker(config: &Path, extension: &str) -> PathBuf {
    config.with_extension(extension)
}

async fn wait_for_file(path: &Path) {
    tokio::time::timeout(PATIENCE, async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("marker did not appear");
}

async fn wait_running(config: &Path) -> u32 {
    tokio::time::timeout(PATIENCE, async {
        loop {
            if let Ok(ctl::StatusReport::Running { pid, .. }) = ctl::status(Some(config)) {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fixture owner did not become running")
}

async fn wait_for_exit(child: &mut Child) -> ExitStatus {
    tokio::time::timeout(PATIENCE, async {
        loop {
            if let Some(status) = child.try_wait().expect("inspect fixture child") {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fixture owner did not exit")
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

struct ReleaseOnDrop(PathBuf);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.0, b"release");
    }
}

#[tokio::test]
async fn cli_restart_waits_for_a_transition_before_reporting_absence() {
    let config = TempConfig::new("restart-waits");
    let (dir, _) = config.state_dir();
    let intent = ctl::try_start_intent(&dir)
        .expect("intent")
        .expect("free intent");
    let cli = crate::lifecycle_control("restart", Some(config.override_path()));
    tokio::pin!(cli);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut cli)
            .await
            .is_err(),
        "a transition in progress is waited out"
    );
    drop(intent);
    let error = tokio::time::timeout(Duration::from_secs(10), cli)
        .await
        .expect("restart timed out")
        .expect_err("no owner to restart");
    assert!(error.to_string().contains("no running"), "{error}");
}

#[test]
fn a_momentary_probe_does_not_refuse_a_new_owner() {
    let config = TempConfig::new("probe-grace");
    let (dir, _) = config.state_dir();
    let probe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(super::super::state_dir::LOCK_FILE))
        .expect("owner.lock");
    ::tor_socks5::persist::file_lock::try_lock(&probe).expect("probe lock");
    let started = std::time::Instant::now();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        ::tor_socks5::persist::file_lock::unlock(&probe).expect("probe unlock");
        started.elapsed()
    });
    let owner = OwnerSession::acquire(Some(config.override_path()));
    let waited = started.elapsed();
    let released = release.join().expect("probe thread");
    if let Err(error) = owner {
        panic!("probe released after {released:?}, owner gave up after {waited:?}: {error:#}");
    }
}
