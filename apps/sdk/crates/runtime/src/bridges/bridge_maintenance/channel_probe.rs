use std::collections::HashSet;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use arti_wrapper::{Settings, TorTunnel};
use bridge_line::BridgeLine;
use bridge_store::BridgeStore;
use futures::StreamExt;
use tokio::time::Instant;
use tracing::{info, warn};

use crate::candidate_pool::key_of;
use crate::config::Config;

const PARALLEL_CHECKS: usize = 8;
const CHANNEL_TIMEOUT: Duration = Duration::from_secs(15);
const ROUND_TIMEOUT: Duration = Duration::from_secs(60);
const FALLBACK_POOL_SIZE: usize = 8;

/// The fallback bridge-store read does blocking file I/O; run it on the
/// blocking pool so it cannot stall an async worker (H15/TS19).
#[cfg(any(test, feature = "test-seams"))]
pub(crate) async fn load_probe_store_off_worker(path: &Path) -> Option<BridgeStore> {
    load_probe_store_off_worker_inner(crate::test_seams::Site::ProbeStoreLoad, path).await
}

/// Prod twin of [`load_probe_store_off_worker`].
#[cfg(not(any(test, feature = "test-seams")))]
pub(crate) async fn load_probe_store_off_worker(path: &Path) -> Option<BridgeStore> {
    load_probe_store_off_worker_inner(
        crate::bridge_maintenance::seam_site::Site::ProbeStoreLoad,
        path,
    )
    .await
}

async fn load_probe_store_off_worker_inner(
    #[cfg(any(test, feature = "test-seams"))] site: crate::test_seams::Site,
    #[cfg(not(any(test, feature = "test-seams")))] site: crate::bridge_maintenance::seam_site::Site,
    path: &Path,
) -> Option<BridgeStore> {
    let store_path = BridgeStore::resolve_path(path);
    match crate::bridge_maintenance::run_blocking_at(site, store_path, |p| {
        BridgeStore::load(p.to_path_buf())
    })
    .await
    {
        Ok(store) => Some(store),
        Err(error) => {
            warn!(error = %error, "bridge health store load failed");
            None
        }
    }
}

fn warm_bridge_proves_channel(result: arti_wrapper::Result<bool>) -> bool {
    matches!(result, Ok(true))
}

fn candidates(configured: &[BridgeLine], selected: &[BridgeLine]) -> Vec<BridgeLine> {
    let mut seen = HashSet::new();
    selected
        .iter()
        .chain(configured)
        .filter(|bridge| bridge.transport.as_deref() == Some("obfs4"))
        .filter(|bridge| seen.insert(key_of(bridge)))
        .cloned()
        .collect()
}

fn retain_eligible(pool: &mut Vec<BridgeLine>, store: &BridgeStore, limit: u32) {
    pool.retain(|bridge| crate::tor_setup::eligible(store, bridge, limit));
}

/// Cancelled probes release their caller-owned channel requests.
async fn ready_pool<F, Fut>(
    mut bridges: Vec<BridgeLine>,
    cursor: &mut usize,
    check: F,
) -> Vec<(BridgeLine, Duration)>
where
    F: Fn(BridgeLine) -> Fut + Send + Sync,
    Fut: Future<Output = bool> + Send,
{
    let count = bridges.len();
    if count == 0 {
        return Vec::new();
    }
    bridges.rotate_left(*cursor % count);
    let mut started = 0;
    let mut checks = Box::pin(
        futures::stream::iter(bridges)
            .map(|bridge| {
                started += 1;
                let result = check(bridge.clone());
                async move {
                    let began = Instant::now();
                    match tokio::time::timeout(CHANNEL_TIMEOUT, result).await {
                        Ok(true) => Some((bridge, began.elapsed())),
                        _ => None,
                    }
                }
            })
            .buffer_unordered(PARALLEL_CHECKS),
    );
    let mut found = Vec::new();
    let _ = tokio::time::timeout(ROUND_TIMEOUT, async {
        while let Some(result) = checks.next().await {
            if let Some(result) = result {
                found.push(result);
                if found.len() == FALLBACK_POOL_SIZE {
                    break;
                }
            }
        }
    })
    .await;
    drop(checks);
    *cursor = (*cursor + started) % count;
    found
}

pub(super) async fn authenticate_fallback(
    tor: &TorTunnel,
    cfg: &Config,
    path: &Path,
    active: &Settings,
    selected: &mut Settings,
    cursor: &mut usize,
    prefer_current: bool,
) -> Result<bool> {
    if !selected
        .bridges
        .iter()
        .all(|bridge| bridge.transport.as_deref() == Some("obfs4"))
    {
        return Ok(true);
    }
    let configured = cfg.bridges.parsed()?.bridges;
    let mut pool = candidates(&configured, &selected.bridges);
    if let Some(store) = load_probe_store_off_worker(path).await {
        retain_eligible(&mut pool, &store, cfg.bridges.max_circuit_fails);
    }
    let current: Vec<_> = active
        .bridges
        .iter()
        .filter(|bridge| pool.contains(bridge))
        .cloned()
        .collect();
    let check = |bridge: BridgeLine| -> futures::future::BoxFuture<'static, bool> {
        let tor = tor.clone();
        Box::pin(async move {
            matches!(tor.bridge_is_disabled(&bridge), Ok(false))
                && warm_bridge_proves_channel(tor.warm_bridge(&bridge).await)
                && matches!(tor.bridge_is_disabled(&bridge), Ok(false))
        })
    };
    let mut current_cursor = 0;
    let current_ready = if prefer_current {
        ready_pool(current.clone(), &mut current_cursor, &check).await
    } else {
        Vec::new()
    };
    let found = if current_ready.is_empty() {
        let remaining = pool
            .into_iter()
            .filter(|bridge| !prefer_current || !current.contains(bridge))
            .collect();
        ready_pool(remaining, cursor, &check).await
    } else {
        current_ready
    };
    if found.is_empty() {
        return Ok(false);
    }
    let bridges: Vec<_> = found.iter().map(|(bridge, _)| bridge.clone()).collect();
    if !super::same_bridges(&active.bridges, &bridges) {
        if let Err(error) = crate::bridge_store_writer::apply(path, {
            let bridges = bridges.clone();
            let found = found.clone();
            move |store| {
                let now = time::OffsetDateTime::now_utc();
                store.note_probe_round(&bridges, &found, now, Duration::ZERO, u32::MAX, u32::MAX);
                for bridge in &bridges {
                    store.note_channel_success_at(bridge, now);
                }
            }
        })
        .await
        {
            warn!(%error, "could not persist authenticated fallback bridge");
        }
        info!(
            count = bridges.len(),
            "selected authenticated obfs4 fallback channels"
        );
    }
    selected.bridges = bridges;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(count: u16) -> Vec<BridgeLine> {
        (1..=count)
            .map(|port| {
                format!("obfs4 192.0.2.1:{port} 1111111111111111111111111111111111111111 cert=AAA")
                    .parse()
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn zero_limit_keeps_failed_candidates_but_never_retired_selections() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = BridgeStore::load(dir.path().join("store")).unwrap();
        let all = pool(3);
        let now = time::OffsetDateTime::UNIX_EPOCH;
        store.note_permanent_failure_at(&all[0], now);
        assert!(store.note_circuit_failure_at(&all[1], now, Duration::ZERO));
        let mut merged = candidates(&all, &all[..1]);
        retain_eligible(&mut merged, &store, 0);
        assert_eq!(merged, all[1..]);
        retain_eligible(&mut merged, &store, 1);
        assert_eq!(merged, all[2..]);
    }

    #[test]
    fn warm_bridge_only_proves_the_requested_endpoint_on_true() {
        assert!(warm_bridge_proves_channel(Ok(true)));
        assert!(!warm_bridge_proves_channel(Ok(false)));
        assert!(!warm_bridge_proves_channel(Err(
            arti_wrapper::TorError::InvalidBridge("test".to_owned())
        )));
    }

    #[tokio::test]
    async fn tcp_only_top_thirty_do_not_hide_a_working_fallback() {
        let all = pool(40);
        let ordered = candidates(&all, &all[..30]);
        let mut cursor = 0;
        let found = ready_pool(ordered, &mut cursor, |bridge| async move {
            bridge.addr.port() == 35
        })
        .await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, all[34]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_timed_out_round_advances_past_stalled_candidates() {
        use std::sync::{Arc, Mutex};
        let all = pool(64);
        let tried = Arc::new(Mutex::new(HashSet::new()));
        let observed = tried.clone();
        let mut cursor = 0;
        let result = ready_pool(all.clone(), &mut cursor, move |bridge| {
            observed.lock().unwrap().insert(bridge.addr);
            std::future::pending::<bool>()
        })
        .await;
        assert!(result.is_empty());
        assert!(cursor > 0 && cursor < all.len());
        let found = ready_pool(all, &mut cursor, |_| std::future::ready(true)).await;
        assert_eq!(found.len(), FALLBACK_POOL_SIZE);
        assert!(!tried.lock().unwrap().contains(&found[0].0.addr));
    }

    #[tokio::test(start_paused = true)]
    async fn a_fast_channel_does_not_hide_alternative_guards() {
        let all = pool(3);
        let found = ready_pool(all.clone(), &mut 0, |bridge| async move {
            tokio::time::sleep(Duration::from_millis(u64::from(bridge.addr.port()))).await;
            true
        })
        .await;
        assert_eq!(
            found.iter().map(|(bridge, _)| bridge).collect::<Vec<_>>(),
            all.iter().collect::<Vec<_>>()
        );
    }
}
