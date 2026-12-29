//! Live-server coverage for apply gaps, readiness and rollback.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::{
    apply::{serve_applying, Apply},
    readiness,
};
use crate::{
    config::{Config, Loaded},
    lifecycle,
};
use tempfile::tempdir;
use tokio::sync::Notify;
use tor_socks5_server::{Server, ServerError};

struct NoServer;

impl lifecycle::OwnerHooks for NoServer {
    fn graceful_stop(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

async fn real_status(path: PathBuf) -> lifecycle::StatusReport {
    tokio::task::spawn_blocking(move || lifecycle::status(Some(&path)))
        .await
        .expect("status worker")
        .expect("status")
}

async fn real_start(path: PathBuf) -> lifecycle::StartReport {
    tokio::task::spawn_blocking(move || lifecycle::start(Some(&path), &[]))
        .await
        .expect("start worker")
        .expect("start")
}

fn write_listen(path: &std::path::Path, listen: &str) {
    std::fs::write(path, format!("listen: {listen}\n")).expect("write config");
}

#[tokio::test]
async fn live_apply_waits_through_gap_and_rolls_back_to_last_ready_server() {
    super::install_crypto_provider();
    let temp = tempdir().expect("temporary config directory");
    let path = temp.path().join("proxy.ktav");
    write_listen(&path, "127.0.0.1:0");
    let initial = Config {
        listen: vec!["127.0.0.1:0".into()],
        ..Config::default()
    };

    let session = Arc::new(lifecycle::OwnerSession::acquire(Some(&path)).expect("owner"));
    session.fail_next_publication();
    let session_for_driver = session.clone();
    let owner = lifecycle::serve_commands(
        session.clone(),
        lifecycle::current_launch_spec().expect("launch spec"),
        Arc::new(NoServer),
    )
    .expect("command listener");

    let apply = Apply::default();
    let apply_for_serve = apply.clone();
    let apply_for_driver = apply.clone();
    let b_reservation = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve B port");
    let b_addr = b_reservation.local_addr().expect("B address").to_string();
    let c_reservation = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve C port");
    let c_addr = c_reservation.local_addr().expect("C address").to_string();
    write_listen(&path, &b_addr);

    let b_attempt_started = Arc::new(Notify::new());
    let allow_b_bind = Arc::new(Notify::new());
    let b_prebind_waited = std::cell::Cell::new(false);
    let b_started_by_server = b_attempt_started.clone();
    let allow_b_by_server = allow_b_bind.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let config_path_for_load = path.clone();
    let path_for_driver = path.clone();
    let b_addr_for_server = b_addr.clone();
    let b_addr_for_driver = b_addr.clone();
    let c_addr_for_server = c_addr.clone();
    let c_addr_for_driver = c_addr.clone();
    let c_reservation_for_driver = c_reservation;
    let c_bind_generations = &std::cell::RefCell::new(Vec::new());

    let driver = async move {
        let first = real_start(path_for_driver.clone()).await;
        assert!(matches!(
            first.outcome,
            lifecycle::StartOutcome::AlreadyRunning { address: Some(_) }
        ));
        assert!(session_for_driver.publication_failed());
        let _ = session_for_driver.test_start_waiting();

        apply_for_driver.request();
        b_attempt_started.notified().await;
        assert!(matches!(
            real_status(path_for_driver.clone()).await,
            lifecycle::StatusReport::Starting { .. }
        ));

        let start_path = path_for_driver.clone();
        let pending_start =
            tokio::task::spawn_blocking(move || lifecycle::start(Some(&start_path), &[]));
        tokio::time::timeout(Duration::from_secs(10), async {
            while !session_for_driver.test_start_waiting() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("start controller reached readiness wait");
        assert!(!pending_start.is_finished());
        drop(b_reservation);
        allow_b_bind.notify_one();
        let started_b = pending_start
            .await
            .expect("B start worker")
            .expect("B start");
        assert!(matches!(
            started_b.outcome,
            lifecycle::StartOutcome::AlreadyRunning { address: Some(ref address) }
                if address == &b_addr_for_driver
        ));
        assert!(matches!(
            real_status(path_for_driver.clone()).await,
            lifecycle::StatusReport::Running { address: Some(ref address), .. }
                if address == &b_addr_for_driver
        ));
        let initial_b_generation = session_for_driver.test_attempt();
        assert!(session_for_driver.readiness_is_published(initial_b_generation, &b_addr_for_driver));

        let occupied = c_reservation_for_driver;
        write_listen(&path_for_driver, &c_addr_for_driver);
        apply_for_driver.request();
        tokio::time::timeout(Duration::from_secs(60), async {
            while apply_for_driver.outcome() != Some("rolled_back") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("failed C bind retries and rolls back");
        assert_eq!(c_bind_generations.borrow().len(), 4);
        assert!(c_bind_generations
            .borrow()
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
        assert!(c_bind_generations.borrow()[0] > initial_b_generation);

        let restored = real_start(path_for_driver.clone()).await;
        assert!(matches!(
            restored.outcome,
            lifecycle::StartOutcome::AlreadyRunning { address: Some(ref address) }
                if address == &b_addr_for_driver
        ));
        assert!(matches!(
            real_status(path_for_driver).await,
            lifecycle::StatusReport::Running { address: Some(ref address), .. }
                if address == &b_addr_for_driver
        ));
        let restored_generation = session_for_driver.test_attempt();
        let last_c_generation = *c_bind_generations
            .borrow()
            .last()
            .expect("four C bind attempts");
        assert!(restored_generation > initial_b_generation);
        assert!(restored_generation > last_c_generation);
        assert!(session_for_driver.readiness_is_published(restored_generation, &b_addr_for_driver));
        drop(occupied);
        let _ = shutdown_tx.send(());
    };

    let result = tokio::time::timeout(Duration::from_secs(90), async {
        tokio::join!(
            serve_applying(
                initial,
                &apply,
                async {
                    let _ = shutdown_rx.await;
                },
                || {
                    let loaded = Config::load_with_override(Some(&config_path_for_load))
                        .expect("reload saved config");
                    Ok(match loaded {
                        Loaded::FromFile { config, .. } | Loaded::Defaults(config) => config,
                    })
                },
                async |config: &Config, stop: std::pin::Pin<&mut dyn std::future::Future<Output = ()>>| {
                    super::run::retry(
                        stop,
                        async |stop: std::pin::Pin<&mut dyn std::future::Future<Output = ()>>| {
                            let builder = Server::builder(config.clone())
                                .config_path(path.clone())
                                .upstream(Some("127.0.0.1:9".into()), None, None);
                            let is_c = config
                                .listen
                                .iter()
                                .any(|listen| listen == &c_addr_for_server);
                            let mut c_generation = None;
                            let result = async {
                                let _guard = readiness::attach(
                                    &apply_for_serve,
                                    Some(session.clone()),
                                    builder.subscribe(),
                                )
                                .map_err(ServerError::Startup)?;
                                if is_c {
                                    c_generation = Some(session.test_attempt());
                                }
                                let wait_for_b = config
                                    .listen
                                    .iter()
                                    .any(|listen| listen == &b_addr_for_server)
                                    && !b_prebind_waited.replace(true);
                                if wait_for_b {
                                    b_started_by_server.notify_one();
                                    allow_b_by_server.notified().await;
                                }
                                builder.run_until(stop).await
                            }
                            .await;
                            if is_c {
                                assert!(
                                    matches!(&result, Err(ServerError::Bind(_))),
                                    "C attempt did not return ServerError::Bind"
                                );
                                c_bind_generations
                                    .borrow_mut()
                                    .push(c_generation.expect("C bind attempt generation"));
                            }
                            result
                        },
                    )
                    .await
                },
            ),
            driver,
        )
    })
    .await;
    session.stop_test_listener().await;
    let _ = owner.await;
    let (server_result, ()) = result.expect("live apply test completed within 90 seconds");
    server_result.expect("server shut down cleanly");
}
