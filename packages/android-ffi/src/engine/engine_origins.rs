//! Android's handoff boundary: publish origins before exposing downloaded lines.
use super::{BridgeHealthContext, BridgeLine, BridgesConfig};
use anyhow::{Context, Result};
use bridge_probe::{bridge_identity, ProbeRound};
use bridge_store::DownloadedBridges;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

fn config_path(path: Option<PathBuf>) -> Result<PathBuf> {
    path.filter(|p| p.file_name().is_some())
        .context("missing bridge provenance config path")
}

/// Record origins before returning manually refreshed lines to JNI.
pub(crate) async fn mark_downloads(
    path: Option<PathBuf>,
    config: BridgesConfig,
    candidates: Vec<BridgeLine>,
) -> Result<Vec<BridgeLine>> {
    mark_downloads_with_stop(path, config, candidates, None).await
}

/// cancel-safe: NO — an in-progress origin commit may leave conservative marks,
/// but this worker never queues a handoff.
async fn mark_downloads_with_stop(
    path: Option<PathBuf>,
    config: BridgesConfig,
    mut candidates: Vec<BridgeLine>,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<Vec<BridgeLine>> {
    if candidates.is_empty() {
        return Ok(candidates);
    }
    let path = config_path(path)?;
    tokio::task::spawn_blocking(move || -> Result<_> {
        let configured = config.parsed()?.bridges;
        // Don't re-emit an existing manual identity as a download to Kotlin.
        let mut existing: HashSet<_> = configured.iter().map(bridge_identity).collect();
        candidates.retain(|b| existing.insert(bridge_identity(b)));
        let added = candidates
            .iter()
            .map(|bridge| {
                let line = bridge.to_string();
                let parsed = line
                    .parse::<BridgeLine>()
                    .ok()
                    .context("invalid bridge origin")?;
                anyhow::ensure!(
                    bridge_identity(&parsed) == bridge_identity(bridge),
                    "bridge identity changed on serialization"
                );
                Ok(line)
            })
            .collect::<Result<Vec<_>>>()?;
        let lock = super::handoff::lock_for_write(&path, stop.as_ref())?;
        anyhow::ensure!(
            !super::handoff::stopped(stop.as_ref()),
            "bridge origin write cancelled"
        );
        DownloadedBridges::record_added(&path, &lock, &added)?;
        Ok(candidates)
    })
    .await
    .context("bridge provenance writer failed")?
}

/// Strictly probe new downloads before attempting to mark or queue them.
/// `Err(())` means stop; `Ok(None)` means origin persistence failed.
pub(super) async fn probe_auto_fetched(
    downloaded: Vec<BridgeLine>,
    timeout: Duration,
    health: &BridgeHealthContext,
    stop: tokio::sync::watch::Receiver<bool>,
) -> std::result::Result<Option<ProbeRound>, ()> {
    use crate::jni_verify::cancel::cancellable;

    let round = cancellable(
        stop.clone(),
        bridge_probe::probe_public_round_with_policy(downloaded, timeout, health.resolver_policy),
    )
    .await?;
    let published = publish_round(&round, health, stop).await?;
    Ok(published.then_some(round))
}

async fn publish_round(
    round: &ProbeRound,
    health: &BridgeHealthContext,
    stop: tokio::sync::watch::Receiver<bool>,
) -> std::result::Result<bool, ()> {
    let live = round.alive.iter().map(|(b, _)| b.clone()).collect();
    let saved = crate::jni_verify::cancel::cancellable(
        stop.clone(),
        mark_downloads_with_stop(
            health.config_path.clone(),
            health.bridges_cfg.clone(),
            live,
            Some(stop.clone()),
        ),
    )
    .await?;
    if super::handoff::stopped(Some(&stop)) {
        return Err(());
    }
    let saved = match saved {
        Ok(saved) => saved,
        Err(error) => {
            tracing::warn!(%error, "withholding downloads without bridge origins");
            return Ok(false);
        }
    };
    if !saved.is_empty()
        && !super::handoff::record_auto_fetched_bridges(health.config_path.as_deref(), saved, stop)
            .await
    {
        return Err(());
    }
    // The queue is best-effort, like main; cold-start can use the probed round
    // once the required origins have been recorded.
    Ok(true)
}

/// cancel-safe: only reads evidence and probes; no handoff or health writes.
pub(crate) async fn probe_configured(
    bridges: Vec<BridgeLine>,
    timeout: Duration,
    health: &BridgeHealthContext,
) -> Result<ProbeRound> {
    let path = config_path(health.config_path.clone())?;
    let origins = tokio::task::spawn_blocking(move || DownloadedBridges::load(&path))
        .await
        .context("bridge provenance reader failed")??;
    Ok(origins
        .probe(bridges, timeout, health.resolver_policy)
        .await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handoff_requires_durable_origins_and_skips_manual_duplicates() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let path = dir.path().join("test.ktav");
        let parse = |ip: &str| -> BridgeLine {
            format!("obfs4 {ip}:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0")
                .parse()
                .expect("fixture")
        };
        let manual = parse("10.1.0.1");
        let new = parse("8.8.8.8");
        let mut config = BridgesConfig::default();
        config.lines.push(manual.to_string());
        let candidates = vec![manual.clone(), new.clone()];
        assert!(mark_downloads(None, config.clone(), candidates.clone())
            .await
            .is_err());
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let health = BridgeHealthContext {
            config_path: Some(path.clone()),
            bridges_cfg: config,
            resolver_policy: Default::default(),
            stop: Some(stop_rx.clone()),
        };
        let skipped = parse("10.1.0.2");
        let round = ProbeRound {
            alive: candidates
                .into_iter()
                .map(|b| (b, Duration::ZERO))
                .collect(),
            unmeasured: vec![skipped.clone()],
        };
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(true);
        assert!(
            probe_auto_fetched(Vec::new(), Duration::ZERO, &health, cancel_rx.clone())
                .await
                .is_err()
        );
        assert!(publish_round(&round, &health, cancel_rx.clone())
            .await
            .is_err());
        let cancelled = mark_downloads_with_stop(
            Some(path.clone()),
            health.bridges_cfg.clone(),
            vec![new.clone()],
            Some(cancel_rx),
        )
        .await
        .expect_err("pre-cancelled origin worker must not write");
        assert!(cancelled.to_string().contains("cancelled"));
        assert!(!DownloadedBridges::resolve_path(&path).exists());
        assert!(!persist_lock::PathLock::lock_path(&path).exists());
        let queue_path = dir
            .path()
            .join("test.ktav.android-bridge-handoff.auto-fetched.lines");
        assert!(!queue_path.exists());

        assert_eq!(
            publish_round(&round, &health, stop_rx.clone()).await,
            Ok(true)
        );
        let origins = DownloadedBridges::load(&path).expect("read evidence");
        assert!(!origins.contains(&manual));
        assert!(origins.contains(&new));
        assert!(!origins.contains(&skipped));
        assert_eq!(
            std::fs::read_to_string(&queue_path).expect("read durable queue"),
            format!("{new}\n")
        );
        assert_eq!(
            super::super::take_auto_fetched_bridges_for_path(&path),
            vec![new]
        );
        std::fs::write(DownloadedBridges::resolve_path(&path), "truncated").expect("corrupt");
        assert_eq!(publish_round(&round, &health, stop_rx).await, Ok(false));
        assert!(super::super::take_auto_fetched_bridges_for_path(&path).is_empty());
        assert!(probe_configured(Vec::new(), Duration::ZERO, &health)
            .await
            .is_err());
        drop(stop_tx);
    }
}
