use std::collections::HashSet;
use std::future::Future;
use std::path::Path;

use anyhow::Result;
use arti_wrapper::Settings;
use bridge_line::BridgeLine;
use futures::StreamExt;
use tracing::warn;

use super::{activate, pre_channel_ready};
use crate::config::Config;
use crate::tor_watchdog::TorHandle;

pub(super) async fn refresh_pre_with_pt(
    handle: &TorHandle,
    path: &Path,
    active: &mut Settings,
    policy: (&Config, &crate::pt::PtBinary),
    tor: &arti_wrapper::TorTunnel,
    endpoint: &arti_wrapper::Socks5PreEndpoint,
    channel_cursor: &mut usize,
) -> Result<()> {
    let (cfg, pt_binary) = policy;
    let configured = cfg.pre_proxies.as_ref().is_some_and(|pool| {
        pool.members()
            .iter()
            .any(|member| &arti_wrapper::Socks5PreEndpoint::from_pool_member(member) == endpoint)
    });
    if !configured || active.pre_endpoint.as_ref() != Some(endpoint) {
        anyhow::bail!("pre endpoint change requires a restart");
    }
    if cfg.upstream.enabled {
        anyhow::bail!("pre endpoint is incompatible with upstream");
    }
    let validated = crate::tor_setup::restricted_owner_settings(cfg, path, pt_binary)?;
    let ready = match pre_refresh_candidates(
        &validated.bridges,
        active,
        channel_cursor,
        |bridge| async move { pre_channel_ready(tor, &bridge).await },
    )
    .await
    {
        PreRefreshCandidates::UnsupportedPtOnly => {
            warn!("pre refresh does not support PT-only bridge pools");
            return Ok(());
        }
        PreRefreshCandidates::Ready(ready) => ready,
    };
    if ready.is_empty() {
        anyhow::bail!("no confirmed channels via the pre endpoint; keeping the current route");
    }
    let mut selected = active.clone();
    selected.bridges = ready;
    activate(handle, active, selected, tor)
}

pub(super) enum PreRefreshCandidates {
    UnsupportedPtOnly,
    Ready(Vec<BridgeLine>),
}

pub(super) async fn pre_refresh_candidates<F, Fut>(
    candidates: &[BridgeLine],
    active: &Settings,
    cursor: &mut usize,
    mut check: F,
) -> PreRefreshCandidates
where
    F: FnMut(BridgeLine) -> Fut,
    Fut: Future<Output = bool>,
{
    let mut plain: Vec<_> = candidates
        .iter()
        .filter(|bridge| bridge.transport.is_none())
        .collect();
    let len = plain.len();
    if len == 0 {
        return PreRefreshCandidates::UnsupportedPtOnly;
    }
    let start = *cursor % len;
    plain.rotate_left(start);
    plain.truncate(30);
    *cursor = (start + plain.len()) % len;
    let examined_keys: HashSet<_> = plain.iter().copied().map(ToString::to_string).collect();
    let mut ready: Vec<_> = futures::stream::iter(plain.into_iter().cloned())
        .map(|bridge| {
            let probe = check(bridge.clone());
            async move { probe.await.then_some(bridge) }
        })
        .buffered(8)
        .filter_map(|bridge| async move { bridge })
        .collect()
        .await;
    if ready.is_empty() {
        return PreRefreshCandidates::Ready(ready);
    }
    // Every ready bridge was examined. Remove retained keys to avoid duplicates.
    let mut configured: HashSet<_> = candidates.iter().map(ToString::to_string).collect();
    for bridge in &active.bridges {
        let key = bridge.to_string();
        if !examined_keys.contains(&key) && configured.remove(&key) {
            ready.push(bridge.clone());
        }
    }
    PreRefreshCandidates::Ready(ready)
}
