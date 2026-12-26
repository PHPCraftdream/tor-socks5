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

/// cancel-safe: a cancelled writer can leave conservative marks, never a handoff.
pub(crate) async fn mark_downloads(
    path: Option<PathBuf>,
    config: BridgesConfig,
    mut candidates: Vec<BridgeLine>,
) -> Result<Vec<BridgeLine>> {
    if candidates.is_empty() {
        return Ok(candidates);
    }
    let path = config_path(path)?;
    tokio::task::spawn_blocking(move || -> Result<_> {
        let configured = config.parsed()?.bridges;
        // Don't re-emit an existing manual identity as a download to Kotlin.
        let existing: HashSet<_> = configured.iter().map(bridge_identity).collect();
        candidates.retain(|b| !existing.contains(&bridge_identity(b)));
        DownloadedBridges::record_candidates(&path, &configured, &candidates)?;
        Ok(candidates)
    })
    .await
    .context("bridge provenance writer failed")?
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
        let dir = std::env::temp_dir().join(format!("android-origins-{}", std::process::id()));
        std::fs::create_dir(&dir).expect("exclusive fixture directory");
        let path = dir.join("test.ktav");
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
        let health = BridgeHealthContext {
            config_path: Some(path.clone()),
            bridges_cfg: config,
            resolver_policy: Default::default(),
        };
        let skipped = parse("10.1.0.2");
        let round = ProbeRound {
            alive: candidates
                .into_iter()
                .map(|b| (b, Duration::ZERO))
                .collect(),
            unmeasured: vec![skipped.clone()],
        };
        let queue = std::sync::OnceLock::new();
        use super::super::bridges::publish_round;
        publish_round(&queue, &round, &health)
            .await
            .expect("publish origins");
        let saved = queue
            .into_inner()
            .expect("queue")
            .into_inner()
            .expect("lock");
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].to_string(), new.to_string());
        let origins = DownloadedBridges::load(&path).expect("read evidence");
        assert!(!origins.contains(&manual));
        assert!(origins.contains(&new));
        assert!(!origins.contains(&skipped));
        std::fs::write(DownloadedBridges::resolve_path(&path), "truncated").expect("corrupt");
        let queue = std::sync::OnceLock::new();
        assert!(publish_round(&queue, &round, &health).await.is_err());
        assert!(queue.get().is_none());
        assert!(probe_configured(Vec::new(), Duration::ZERO, &health)
            .await
            .is_err());
        std::fs::remove_dir_all(dir).expect("cleanup fixture");
    }
}
