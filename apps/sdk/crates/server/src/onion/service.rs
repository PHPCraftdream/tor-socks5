//! Thin shell over the library's onion-service host
//! (`tor_socks5_onion::host`): refresh the enabled services from the config
//! file after bootstrap and hand them, the keystore directory and the config
//! path to the host. The launch choreography, the launch logs, the keystore
//! lock and the status snapshot all live in the library crate.

use std::path::Path;
use std::sync::Arc;

use arti_wrapper::Settings;
use proxy_config::{Config, OnionServiceEntry, WatchdogConfig};
use tokio_util::sync::CancellationToken;

use super::groups;
use tor_socks5_onion::host::OnionHostConfig;
use tor_socks5_runtime::tor_watchdog::TorHandle;

/// Spawn the onion-service host producer if any configured service is
/// enabled. Appends the producer's join handle to `producers` (cancelled and
/// joined by the server's regular shutdown choreography). No-op when nothing
/// is enabled: default configs keep today's behavior exactly.
///
/// The "starting configured onion services" info line (and the soft-limit
/// warning) now live in the library's `start()`; this shell logs nothing.
pub(crate) fn spawn_services(
    handle: TorHandle,
    settings: Settings,
    entries: &[OnionServiceEntry],
    config_path: &Path,
    watchdog: WatchdogConfig,
    token: CancellationToken,
    producers: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    let enabled: Vec<OnionServiceEntry> = entries
        .iter()
        .filter(|entry| entry.enabled)
        .cloned()
        .collect();
    if enabled.is_empty() {
        return;
    }

    let config_path = config_path.to_path_buf();
    let refresh_config_path = config_path.clone();
    let producer_token = token.clone();
    producers.push(tokio::spawn(async move {
        // Bootstrap may take long enough for `onion new --force` or `onion
        // remove` to change the services file. Refresh only names enabled in
        // the original config snapshot; the host rechecks key identity under
        // its keystore lock before preparing any service.
        let entries = match tor_socks5_runtime::workers::run_fallible_blocking(move || {
            refreshed_enabled_entries(&refresh_config_path, &enabled)
        })
        .await
        {
            Ok(Ok(entries)) => entries,
            Ok(Err(error)) | Err(error) => {
                tracing::error!(
                    %error,
                    "onion services not started: could not refresh the current onion services file"
                );
                return;
            }
        };
        if entries.is_empty() || producer_token.is_cancelled() {
            return;
        }

        // Prepare all identities once while the process keystore lock is held.
        let keystore_dir = tor_socks5_runtime::tor_setup::arti_keystore_dir(&config_path);
        let lock_dir = keystore_dir.clone();
        let process_lock = match tor_socks5_runtime::workers::run_fallible_blocking(move || {
            tor_socks5_onion::host::ProcessKeystoreLock::acquire(&lock_dir)
        }).await {
            Ok(Ok(lock)) => Arc::new(lock),
            Ok(Err(error)) | Err(error) => {
                tracing::error!(%error, "onion services not started: process keystore lock unavailable");
                return;
            }
        };
        let prepare_path = config_path.clone();
        let prepare_entries = entries.clone();
        let prepare_lock = Arc::clone(&process_lock);
        let prepared = match tor_socks5_runtime::workers::run_fallible_blocking(move || {
            let _process_lock = prepare_lock;
            Ok(tor_socks5_onion::keys::prepare_all(Some(&prepare_path), &keystore_dir, &prepare_entries))
        }).await {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(error)) | Err(error) => {
                tracing::error!(%error, "onion services not started: identity preparation worker failed");
                failed_preparations(&entries)
            }
        };
        let prepared_count = prepared.len();
        let failed_names = prepared
            .iter()
            .filter(|service| service.entry.enabled && service.address.is_none())
            .map(|service| service.entry.nickname.clone())
            .collect::<Vec<_>>();
        if !failed_names.is_empty() {
            tracing::error!(
                count = failed_names.len(),
                identities = ?failed_names,
                "onion services not started: identity preparation failed for some services"
            );
        }
        if prepared_count > 10 {
            tracing::warn!(
                total = prepared_count,
                "more than 10 services were prepared across service groups; see the onion-service guide"
            );
        }
        let entries = prepared.into_iter().filter(|service| service.address.is_some()).map(|service| service.entry).collect();
        let split = groups::split_entries(entries);
        let pool = handle.clone();
        let mut hosts = Vec::new();
        if !split.shared.is_empty() {
            let host_names = split.shared.iter().map(|entry| entry.nickname.clone()).collect();
            let host_config = OnionHostConfig::new(
                handle,
                tor_socks5_runtime::tor_setup::arti_keystore_dir(&config_path),
                token.clone(),
            )
            .with_entries(split.shared)
            .with_process_lock(Arc::clone(&process_lock));
            hosts.push((host_names, AbortOnDropHandle::new(
                tor_socks5_onion::host::OnionHost::new(host_config)
                    .start()
                    .detach(),
            )));
        }
        let mut assigned = groups::assign_bridges(&settings.bridges, &split.groups);
        // Every group sees the bridges of the others, so a replacement never
        // takes a bridge another group works with.
        let group_bridges = groups::GroupBridges::new(&assigned);
        for (name, plan) in split.groups {
            let Some(bridges) = assigned.remove(&name) else {
                continue;
            };
            let host_names = plan.entries.iter().map(|entry| entry.nickname.clone()).collect();
            hosts.push((host_names, AbortOnDropHandle::new(tokio::spawn(groups::run_group(
                groups::GroupRun {
                    name,
                    plan,
                    assigned: bridges,
                    main: settings.clone(),
                    pool: pool.clone(),
                    groups: Arc::clone(&group_bridges),
                    watchdog,
                    token: token.clone(),
                },
            )))));
        }
        supervise_hosts(hosts, process_lock, token, failed_names, |names| {
            tracing::warn!(identities = ?names,
                "onion service failures remain; retry or repair the listed services");
        }).await;
    }));
}

fn failed_preparations(
    entries: &[OnionServiceEntry],
) -> Vec<tor_socks5_onion::keys::PreparedService> {
    entries
        .iter()
        .filter(|entry| entry.enabled)
        .cloned()
        .map(|entry| tor_socks5_onion::keys::PreparedService {
            entry,
            address: None,
            failure: Some(tor_socks5_onion::keys::PreparationFailure::Internal),
        })
        .collect()
}

async fn supervise_hosts(
    hosts: Vec<(Vec<String>, AbortOnDropHandle<()>)>,
    process_lock: Arc<tor_socks5_onion::host::ProcessKeystoreLock>,
    token: CancellationToken,
    mut failed_names: Vec<String>,
    mut remind: impl FnMut(&[String]),
) {
    use futures::StreamExt;

    let mut reminder = tokio::time::interval_at(
        tokio::time::Instant::now() + std::time::Duration::from_secs(300),
        std::time::Duration::from_secs(300),
    );
    reminder.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut pending: futures::stream::FuturesUnordered<_> = hosts
        .into_iter()
        .map(|(names, mut host)| async move { (names, host.join().await) })
        .collect();
    while !pending.is_empty() {
        tokio::select! {
            Some((names, result)) = pending.next() => {
                match result {
                    Ok(()) if !token.is_cancelled() => failed_names.extend(names),
                    Err(error) if !token.is_cancelled() => {
                        tracing::warn!(%error, identities = ?names,
                            "onion service host task ended unexpectedly");
                        failed_names.extend(names);
                    }
                    Ok(()) | Err(_) => {}
                }
            }
            _ = reminder.tick(), if !failed_names.is_empty() => {
                remind(&failed_names);
            }
        }
    }
    drop(process_lock);

    while !failed_names.is_empty() && !token.is_cancelled() {
        tokio::select! {
            _ = token.cancelled() => break,
            _ = reminder.tick() => remind(&failed_names),
        }
    }
}

pub(super) struct AbortOnDropHandle<T>(tokio::task::JoinHandle<T>);

impl<T> AbortOnDropHandle<T> {
    pub(super) fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(handle)
    }

    pub(super) async fn join(&mut self) -> Result<T, tokio::task::JoinError> {
        (&mut self.0).await
    }
}

impl<T> Drop for AbortOnDropHandle<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// snapshot's enabled nicknames as an allowlist.
fn refreshed_enabled_entries(
    config_path: &Path,
    snapshot: &[OnionServiceEntry],
) -> anyhow::Result<Vec<OnionServiceEntry>> {
    let current = Config::read_onion_services(config_path)?;
    Ok(snapshot
        .iter()
        .filter(|entry| entry.enabled)
        .filter_map(|entry| {
            let refreshed = current
                .iter()
                .find(|current| current.nickname == entry.nickname);
            match refreshed {
                Some(current) if current.enabled => Some(current.clone()),
                Some(_) | None => {
                    tracing::warn!(
                        nickname = %entry.nickname,
                        "onion service was removed or disabled during startup; not launched"
                    );
                    None
                }
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use proxy_config::{Config, OnionServiceEntry, OnionServicePort};
    use tor_socks5_onion::keys::{self, NewIdentity};

    fn paths() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = dir.path().join("tor-socks5.ktav");
        let keystore = dir.path().join("keystore");
        (dir, config, keystore)
    }

    fn create_enabled(config: &Path, keystore: &Path, nickname: &str, force: bool) -> String {
        keys::create_service(
            config,
            keystore,
            nickname,
            Some(vec![OnionServicePort {
                onion_port: 80,
                target: "127.0.0.1:8080".to_owned(),
            }]),
            force,
            NewIdentity::Random,
        )
        .expect("create service")
        .address
    }

    fn stored(config: &Path) -> Vec<OnionServiceEntry> {
        Config::read_onion_services(config).expect("read services file")
    }

    #[tokio::test(start_paused = true)]
    async fn worker_error_conversion_keeps_names_reminding_and_releases_lock() {
        use tor_socks5_onion::keys::PreparationFailure;

        let entries = vec!["failed-a", "failed-b"]
            .into_iter()
            .map(|nickname| OnionServiceEntry {
                nickname: nickname.to_owned(),
                enabled: true,
                address: None,
                key: None,
                circuit_hops: 4,
                bridge_group: None,
                bridges: None,
                ports: Vec::new(),
            })
            .collect::<Vec<_>>();
        let prepared = super::failed_preparations(&entries);
        assert_eq!(prepared.len(), 2);
        assert!(prepared.iter().all(|service| service.address.is_none()
            && matches!(service.failure, Some(PreparationFailure::Internal))));
        let failed_names = prepared
            .into_iter()
            .map(|service| service.entry.nickname)
            .collect();

        let (_dir, _config, keystore) = paths();
        std::fs::create_dir_all(&keystore).expect("keystore directory");
        let process_lock = Arc::new(
            tor_socks5_onion::host::ProcessKeystoreLock::acquire(&keystore)
                .expect("acquire process lock"),
        );
        let (reminder_tx, mut reminder_rx) = tokio::sync::mpsc::channel(2);
        let token = tokio_util::sync::CancellationToken::new();
        let mut supervisor = std::pin::pin!(super::supervise_hosts(
            Vec::new(),
            process_lock,
            token.clone(),
            failed_names,
            move |names| {
                reminder_tx
                    .try_send(names.to_vec())
                    .expect("reminder receiver");
            },
        ));
        assert!(futures::poll!(&mut supervisor).is_pending());
        assert!(
            persist_lock::PathLock::acquire_bounded(&keystore, std::time::Duration::ZERO).is_ok()
        );
        tokio::time::advance(std::time::Duration::from_secs(300)).await;
        assert!(futures::poll!(&mut supervisor).is_pending());
        assert_eq!(
            reminder_rx.try_recv().expect("reminder"),
            ["failed-a", "failed-b"]
        );
        token.cancel();
        assert!(futures::poll!(&mut supervisor).is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_holds_lock_until_last_host_and_reminds_after_hosts_exit() {
        let (_dir, _config, keystore) = paths();
        std::fs::create_dir_all(&keystore).expect("keystore directory");
        let process_lock = Arc::new(
            tor_socks5_onion::host::ProcessKeystoreLock::acquire(&keystore)
                .expect("acquire process lock"),
        );
        let (first_tx, first_rx) = tokio::sync::oneshot::channel::<()>();
        let (first_done_tx, first_done_rx) = tokio::sync::oneshot::channel::<()>();
        let (last_tx, last_rx) = tokio::sync::oneshot::channel::<()>();
        let (last_done_tx, last_done_rx) = tokio::sync::oneshot::channel::<()>();
        let first_handle = tokio::spawn(async move {
            let _ = first_rx.await;
            let _ = first_done_tx.send(());
        });
        let last_handle = tokio::spawn(async move {
            let _ = last_rx.await;
            let _ = last_done_tx.send(());
        });
        let hosts = vec![
            (
                vec!["first".to_owned()],
                super::AbortOnDropHandle::new(first_handle),
            ),
            (
                vec!["last".to_owned()],
                super::AbortOnDropHandle::new(last_handle),
            ),
        ];
        let (reminder_tx, mut reminder_rx) = tokio::sync::mpsc::channel::<Vec<String>>(2);
        let token = tokio_util::sync::CancellationToken::new();
        let mut supervisor = std::pin::pin!(super::supervise_hosts(
            hosts,
            process_lock,
            token.clone(),
            vec!["failed-service".to_owned()],
            move |names| {
                reminder_tx
                    .try_send(names.to_vec())
                    .expect("reminder receiver");
            },
        ));

        let lock_probe =
            || persist_lock::PathLock::acquire_bounded(&keystore, std::time::Duration::ZERO);
        assert!(lock_probe().is_err());
        assert!(futures::poll!(&mut supervisor).is_pending());

        first_tx.send(()).expect("end first host");
        first_done_rx.await.expect("first host completed");
        assert!(futures::poll!(&mut supervisor).is_pending());
        assert!(lock_probe().is_err());

        tokio::time::advance(std::time::Duration::from_secs(300)).await;
        assert!(futures::poll!(&mut supervisor).is_pending());
        assert_eq!(
            reminder_rx.try_recv().expect("pending-host reminder"),
            ["failed-service", "first"]
        );

        last_tx.send(()).expect("end last host");
        last_done_rx.await.expect("last host completed");
        assert!(futures::poll!(&mut supervisor).is_pending());
        assert!(lock_probe().is_ok());

        tokio::time::advance(std::time::Duration::from_secs(300)).await;
        assert!(futures::poll!(&mut supervisor).is_pending());
        assert_eq!(
            reminder_rx.try_recv().expect("all-hosts-exited reminder"),
            ["failed-service", "first", "last"]
        );
        assert!(!token.is_cancelled(), "failed-name reminder remains active");
        token.cancel();
        assert!(futures::poll!(&mut supervisor).is_ready());
    }

    #[tokio::test]
    async fn aborting_supervisor_aborts_host_producer() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
        let host = tokio::spawn(async move {
            let _dropped = dropped_tx;
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        let (supervisor_ready_tx, supervisor_ready_rx) = tokio::sync::oneshot::channel();
        let supervisor = tokio::spawn(async move {
            let mut host = super::AbortOnDropHandle::new(host);
            let _ = supervisor_ready_tx.send(());
            let _ = host.join().await;
        });

        started_rx.await.expect("host task started");
        supervisor_ready_rx
            .await
            .expect("supervisor owns host handle");
        supervisor.abort();
        let _ = supervisor.await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), dropped_rx)
            .await
            .expect("aborting the supervisor aborts its host task");
    }

    #[test]
    fn force_during_bootstrap_refreshes_key_and_address_but_not_the_allowlist() {
        let (_dir, config, keystore) = paths();
        let old_address = create_enabled(&config, &keystore, "svc", false);
        let snapshot = stored(&config);

        let new_address = create_enabled(&config, &keystore, "svc", true);
        create_enabled(&config, &keystore, "late", true);
        let current = stored(&config);
        let refreshed =
            super::refreshed_enabled_entries(&config, &snapshot).expect("refresh after bootstrap");

        assert_eq!(refreshed.len(), 1, "only the snapshot name is retained");
        assert_eq!(
            current.len(),
            2,
            "a new enabled service is present in the file"
        );
        assert_eq!(refreshed[0].nickname, "svc");
        assert_ne!(refreshed[0].address.as_deref(), Some(old_address.as_str()));
        assert_eq!(refreshed[0].address.as_deref(), Some(new_address.as_str()));
        let current_service = current
            .iter()
            .find(|entry| entry.nickname == "svc")
            .expect("forced service remains in the file");
        assert_eq!(refreshed[0].key, current_service.key);

        let stale_prepared = keys::prepare_all(Some(&config), &keystore, &snapshot);
        assert_eq!(
            stale_prepared[0].address, None,
            "the old bootstrap identity is rejected by host preparation"
        );

        // Exercise the same public preparation entry point the host uses. The
        // refreshed key must produce the newly recorded address, not the stale
        // bootstrap snapshot's identity.
        let prepared = keys::prepare_all(Some(&config), &keystore, &refreshed);
        assert_eq!(prepared.len(), 1);
        assert_eq!(prepared[0].address.as_deref(), Some(new_address.as_str()));
        assert_eq!(prepared[0].entry.key, current_service.key);
    }

    #[test]
    fn remove_during_bootstrap_yields_no_launch_and_keeps_keystore_absent() {
        let (_dir, config, keystore) = paths();
        create_enabled(&config, &keystore, "svc", false);
        let snapshot = stored(&config);

        keys::remove_service(&config, &keystore, "svc").expect("remove service");
        let refreshed =
            super::refreshed_enabled_entries(&config, &snapshot).expect("refresh after bootstrap");
        assert!(refreshed.is_empty(), "removed service is not relaunched");
        assert!(keys::prepare_all(Some(&config), &keystore, &refreshed).is_empty());
        assert!(stored(&config).is_empty());
        let nickname = keys::nickname("svc").expect("valid nickname");
        assert!(keys::identity_file(&keystore, &nickname).is_none());
    }

    #[test]
    fn unchanged_file_keeps_only_snapshot_enabled_nicknames() {
        let (_dir, config, keystore) = paths();
        create_enabled(&config, &keystore, "enabled", false);
        keys::create_service(
            &config,
            &keystore,
            "disabled",
            None,
            false,
            NewIdentity::Random,
        )
        .expect("create disabled service");
        let snapshot = stored(&config);

        let refreshed = super::refreshed_enabled_entries(&config, &snapshot)
            .expect("refresh unchanged services file");

        assert_eq!(refreshed.len(), 1);
        assert_eq!(refreshed[0].nickname, "enabled");
        assert_eq!(
            refreshed,
            vec![snapshot
                .iter()
                .find(|entry| entry.nickname == "enabled")
                .expect("snapshot contains enabled entry")
                .clone()]
        );
    }

    #[test]
    fn failed_refresh_is_an_error_not_a_stale_snapshot() {
        let (_dir, config, _keystore) = paths();
        let snapshot = vec![OnionServiceEntry {
            nickname: "svc".to_owned(),
            enabled: true,
            address: None,
            key: None,
            circuit_hops: 4,
            bridge_group: None,
            bridges: None,
            ports: vec![OnionServicePort {
                onion_port: 80,
                target: "127.0.0.1:8080".to_owned(),
            }],
        }];
        std::fs::write(Config::onion_path(&config), "services: [ { nickname: [")
            .expect("write invalid file");

        assert!(super::refreshed_enabled_entries(&config, &snapshot).is_err());
    }

    #[test]
    fn keystore_dir_is_arti_native_keystore_under_state() {
        let cfg = Path::new("conf").join("tor-socks5.ktav");
        assert_eq!(
            tor_socks5_runtime::tor_setup::arti_keystore_dir(&cfg),
            Path::new("conf")
                .join("arti-data")
                .join("state")
                .join("keystore")
        );
    }
}
