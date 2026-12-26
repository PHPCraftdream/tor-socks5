use super::{BridgeLine, Config, DownloadedBridges, Path, Result, BRIDGE_PROBE_TIMEOUT};
use bridge_probe::{ProbeRound, ResolverPolicy};

pub(super) async fn load(path: &Path) -> Result<DownloadedBridges> {
    let config = path.to_owned();
    crate::workers::run_fallible_blocking(move || DownloadedBridges::load(&config)).await?
}

pub(super) async fn probe(
    bridges: &[BridgeLine],
    origins: Option<&DownloadedBridges>,
    cfg: &Config,
) -> ProbeRound {
    let policy = ResolverPolicy {
        doh_enabled: cfg.dns.doh_enabled,
        system_fallback: cfg.dns.system_fallback,
    };
    match origins {
        Some(origins) => {
            origins
                .probe(bridges.to_vec(), BRIDGE_PROBE_TIMEOUT, policy)
                .await
        }
        // Only the owner's separate seed file bypasses provenance, never a failed read.
        None => {
            bridge_probe::probe_round_with_policy(bridges.to_vec(), BRIDGE_PROBE_TIMEOUT, policy)
                .await
        }
    }
}
