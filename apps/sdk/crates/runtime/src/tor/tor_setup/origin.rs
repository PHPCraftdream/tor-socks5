use super::{
    BridgeLine, Config, DownloadedBridges, Path, Result, BRIDGE_PROBE_TIMEOUT,
    STARTUP_GATHER_WINDOW, STARTUP_MIN_ALIVE_BRIDGES,
};
use bridge_probe::{ProbeRound, Report, ResolverPolicy};
use tokio::sync::mpsc;

pub(super) async fn load(path: &Path) -> Result<DownloadedBridges> {
    let config = path.to_owned();
    crate::workers::run_fallible_blocking(move || DownloadedBridges::load(&config)).await?
}

/// Early-finishing startup probe: finishes once [`STARTUP_MIN_ALIVE_BRIDGES`] bridges
/// are reachable and [`STARTUP_GATHER_WINDOW`] has passed. Bridges that have
/// not answered yet are `unmeasured` (never dead); their real outcomes arrive
/// later on the returned receiver.
pub(super) async fn probe_early(
    bridges: &[BridgeLine],
    origins: Option<&DownloadedBridges>,
    cfg: &Config,
) -> (ProbeRound, mpsc::Receiver<Report>) {
    let policy = resolver_policy(cfg);
    match origins {
        // Mirror `DownloadedBridges::probe`'s public-only split without
        // touching bridge-store: downloaded identities probe with public-only
        // resolution, the rest with full semantics.
        Some(origins) => {
            let public_ids: std::collections::HashSet<_> = bridges
                .iter()
                .filter(|bridge| origins.contains(bridge))
                .map(bridge_probe::bridge_identity)
                .collect();
            bridge_probe::probe_round_early_split_with_policy(
                bridges.to_vec(),
                BRIDGE_PROBE_TIMEOUT,
                policy,
                move |bridge| public_ids.contains(&bridge_probe::bridge_identity(bridge)),
                STARTUP_MIN_ALIVE_BRIDGES,
                STARTUP_GATHER_WINDOW,
            )
            .await
        }
        // Only the owner's separate seed file bypasses provenance, never a failed read.
        None => {
            bridge_probe::probe_round_early_with_policy(
                bridges.to_vec(),
                BRIDGE_PROBE_TIMEOUT,
                policy,
                false,
                STARTUP_MIN_ALIVE_BRIDGES,
                STARTUP_GATHER_WINDOW,
            )
            .await
        }
    }
}

fn resolver_policy(cfg: &Config) -> ResolverPolicy {
    ResolverPolicy {
        doh_enabled: cfg.dns.doh_enabled,
        system_fallback: cfg.dns.system_fallback,
    }
}
