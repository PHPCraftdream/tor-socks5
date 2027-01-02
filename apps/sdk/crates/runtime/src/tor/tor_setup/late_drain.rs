//! Background recording of the late startup-probe reports.
//!
//! The early-finishing startup round hands back a receiver that keeps
//! delivering the real outcomes of the bridges it did not wait for. This
//! module drains that receiver into the same health store the foreground
//! round uses — best-effort, never failing the bootstrap.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_probe::{bridge_identity, Outcome, Report};
use time::OffsetDateTime;
use tokio::sync::mpsc::Receiver;
use tracing::warn;

use super::{update_health_and_prune, BridgeLine, Config};

/// Drain `rx` until it closes and record every outcome in the health store
/// next to `config_path`: `Reachable` resets failures, `Unreachable` bumps
/// them (unless the bridge is in `live`, which is carrying traffic and must
/// never be penalised by late probe results), `Unmeasured` is skipped.
/// Late reports exist only when the foreground round had responders, so a
/// batch of failures alone is not a local outage. Owns all its arguments so
/// tests can drive it deterministically (channels and temp files only).
pub(crate) async fn record_late_reports(
    config_path: PathBuf,
    cfg: Config,
    live: Vec<BridgeLine>,
    mut rx: Receiver<Report>,
) {
    let mut late_dead = Vec::new();
    let mut late_alive = Vec::new();
    while let Some(report) = rx.recv().await {
        match report.outcome {
            Outcome::Reachable { latency } => late_alive.push((report.bridge, latency)),
            Outcome::Unreachable { .. } => late_dead.push(report.bridge),
            Outcome::Unmeasured { .. } => {}
        }
    }
    let live_ids: HashSet<_> = live.iter().map(bridge_identity).collect();
    let probed_arg: Vec<_> = late_dead
        .into_iter()
        .filter(|bridge| !live_ids.contains(&bridge_identity(bridge)))
        .collect();
    if probed_arg.is_empty() && late_alive.is_empty() {
        return;
    }
    if late_alive.is_empty() {
        record_late_failures(&config_path, probed_arg, &cfg).await;
    } else if update_health_and_prune(&config_path, &probed_arg, &late_alive, &cfg, None, &[])
        .await
        .is_none()
    {
        warn!("could not record late startup probe results in the bridge health store");
    }
}

/// Count late failures without recording the round's responders again.
async fn record_late_failures(config_path: &Path, failed: Vec<BridgeLine>, cfg: &Config) {
    let window = Duration::from_secs(cfg.bridges.fail_window_mins.saturating_mul(60));
    let max_fails = cfg.bridges.max_fails;
    let max_circuit_fails = cfg.bridges.max_circuit_fails;
    let pruned = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&pruned);
    let applied = crate::bridge_store_writer::apply(config_path, move |store| {
        *sink.lock().unwrap_or_else(|e| e.into_inner()) = store.note_late_failures(
            &failed,
            OffsetDateTime::now_utc(),
            window,
            max_fails,
            max_circuit_fails,
        );
    })
    .await;
    if let Err(error) = applied {
        warn!(%error, "could not record late startup probe results in the bridge health store");
        return;
    }
    let dead = std::mem::take(&mut *pruned.lock().unwrap_or_else(|e| e.into_inner()));
    if dead.is_empty() {
        return;
    }
    let path = config_path.to_path_buf();
    let removal = move || super::prune_bridges_from_config(&path, &dead);
    match crate::workers::run_fallible_blocking(removal).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => warn!(%error, "could not prune dead bridges from config"),
        Err(error) => warn!(%error, "config prune task failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tor_setup::{BridgeLine, BridgeStore, Config};
    use std::time::Duration;

    fn plain_line(addr: &str) -> BridgeLine {
        format!("{addr} ABCDEF0123456789ABCDEF0123456789ABCDEF01")
            .parse()
            .expect("valid plain bridge line")
    }

    #[tokio::test]
    async fn late_reports_reset_and_bump_health_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("tor.ktav");
        let mut cfg = Config::default();
        cfg.bridges.fail_window_mins = 0;
        cfg.write(&config_path).expect("write config");

        let recovered = plain_line("203.0.113.10:443");
        let failed = plain_line("203.0.113.11:443");
        let store_path = BridgeStore::resolve_path(&config_path);
        let latency = Duration::from_millis(5);

        // Seed: `recovered` gets one success (fails=0, ok_count=1); `failed`
        // gets inserted with fails=1 via note_failure_at's None branch.
        let mut store = BridgeStore::load(store_path.clone()).expect("load store");
        store.note_probe_round(
            std::slice::from_ref(&failed),
            &[(recovered.clone(), latency)],
            time::OffsetDateTime::now_utc(),
            Duration::ZERO,
            u32::MAX,
            u32::MAX,
        );
        store.save().expect("seed health records");
        let seeded = BridgeStore::load(store_path.clone()).expect("reload seeded store");
        assert_eq!(seeded.health_snapshot(&recovered).unwrap().tcp_fails, 0);
        assert_eq!(seeded.health_snapshot(&recovered).unwrap().ok_count, 1);
        assert_eq!(seeded.health_snapshot(&failed).unwrap().tcp_fails, 1);

        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tx.send(Report {
            bridge: recovered.clone(),
            outcome: Outcome::Reachable { latency },
        })
        .await
        .expect("send reachable report");
        tx.send(Report {
            bridge: failed.clone(),
            outcome: Outcome::Unreachable {
                reason: "late timeout".to_owned(),
            },
        })
        .await
        .expect("send unreachable report");
        drop(tx);

        record_late_reports(config_path, cfg, Vec::new(), rx).await;

        let store = BridgeStore::load(store_path).expect("reload store");
        let recovered_snap = store.health_snapshot(&recovered).unwrap();
        assert_eq!(
            recovered_snap.tcp_fails, 0,
            "a late Reachable report keeps failures at zero"
        );
        assert_eq!(
            recovered_snap.ok_count, 2,
            "only the late Reachable report is replayed (seed 1 + late 1)"
        );
        assert_eq!(
            store.health_snapshot(&failed).unwrap().tcp_fails,
            2,
            "a late Unreachable report bumps the failure count again"
        );
    }

    #[tokio::test]
    async fn all_late_failures_still_count_against_the_round() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("tor.ktav");
        let mut cfg = Config::default();
        cfg.bridges.fail_window_mins = 0;
        cfg.write(&config_path).expect("write config");

        let recovered = plain_line("203.0.113.10:443");
        let failed = plain_line("203.0.113.11:443");
        let store_path = BridgeStore::resolve_path(&config_path);
        let latency = Duration::from_millis(5);

        let mut store = BridgeStore::load(store_path.clone()).expect("load store");
        store.note_probe_round(
            std::slice::from_ref(&failed),
            &[(recovered.clone(), latency)],
            time::OffsetDateTime::now_utc(),
            Duration::ZERO,
            u32::MAX,
            u32::MAX,
        );
        store.save().expect("seed health records");
        assert_eq!(
            BridgeStore::load(store_path.clone())
                .unwrap()
                .health_snapshot(&failed)
                .unwrap()
                .tcp_fails,
            1
        );

        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(Report {
            bridge: failed.clone(),
            outcome: Outcome::Unreachable {
                reason: "late timeout".to_owned(),
            },
        })
        .await
        .expect("send unreachable report");
        drop(tx);

        record_late_reports(config_path, cfg, Vec::new(), rx).await;

        let store = BridgeStore::load(store_path).expect("reload store");
        assert_eq!(
            store.health_snapshot(&recovered).unwrap().ok_count,
            1,
            "the round's responder is not recorded a second time"
        );
        assert_eq!(
            store.health_snapshot(&failed).unwrap().tcp_fails,
            2,
            "all-failure late reports must still count against the foreground round"
        );
    }

    #[tokio::test]
    async fn a_live_bridge_is_never_penalised_by_late_results() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("tor.ktav");
        let mut cfg = Config::default();
        cfg.bridges.fail_window_mins = 0;
        cfg.write(&config_path).expect("write config");

        let recovered = plain_line("203.0.113.10:443");
        let failed = plain_line("203.0.113.11:443");
        let carrying = plain_line("203.0.113.12:443");
        let store_path = BridgeStore::resolve_path(&config_path);
        let latency = Duration::from_millis(5);

        let mut store = BridgeStore::load(store_path.clone()).expect("load store");
        store.note_probe_round(
            &[failed.clone(), carrying.clone()],
            &[(recovered.clone(), latency)],
            time::OffsetDateTime::now_utc(),
            Duration::ZERO,
            u32::MAX,
            u32::MAX,
        );
        store.save().expect("seed health records");
        let before = BridgeStore::load(store_path.clone())
            .unwrap()
            .health_snapshot(&carrying)
            .unwrap();
        assert_eq!(before.tcp_fails, 1);

        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(Report {
            bridge: carrying.clone(),
            outcome: Outcome::Unreachable {
                reason: "late timeout".to_owned(),
            },
        })
        .await
        .expect("send unreachable report");
        drop(tx);

        record_late_reports(config_path, cfg, vec![carrying.clone()], rx).await;

        let after = BridgeStore::load(store_path)
            .expect("reload store")
            .health_snapshot(&carrying)
            .unwrap();
        assert_eq!(
            after.tcp_fails, 1,
            "a live bridge must never be penalised by late probe failures"
        );
        assert_eq!(
            after, before,
            "no write happened when only live failures arrived"
        );
    }

    #[tokio::test]
    async fn closed_receiver_without_reports_writes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("tor.ktav");
        Config::default().write(&config_path).expect("write config");
        let (_tx, rx) = tokio::sync::mpsc::channel::<Report>(1);
        drop(_tx);
        record_late_reports(config_path.clone(), Config::default(), Vec::new(), rx).await;
        // No store file was created by the drain itself.
        assert!(!BridgeStore::resolve_path(&config_path).exists());
    }
}
