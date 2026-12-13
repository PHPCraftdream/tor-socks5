//! Bridge reachability probing and arti `Settings` construction.
//! Shared by the SDK server startup path and `fetch_bridges`.
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use arti_wrapper::Settings;
use bridge_line::BridgeLine;
use bridge_probe::{bridge_identity, BridgeIdentity};
use time::OffsetDateTime;
use tracing::{info, warn};

#[cfg(not(any(test, feature = "test-seams")))]
use crate::bridge_maintenance::seam_site::Site;
use crate::config::Config;
pub(crate) use crate::pt::{extra_pt_protocols, resolve_pt_binary, PtBinary};
#[cfg(any(test, feature = "test-seams"))]
use crate::test_seams::Site;
use bridge_store::BridgeStore;
use persist_lock::{PathLock, CLI_LOCK_WAIT};

/// How long each bridge gets to complete a TCP handshake before we declare
/// it unreachable for this startup. The probes run in parallel, so the
/// total wait is bounded by this value, not multiplied by the bridge count.
pub(crate) const BRIDGE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Keep the startup probe bounded when the configured list is large (a
/// full auto-fetched pool can run into the thousands). The complete list
/// remains the background pool that `spawn_bridge_maintenance` re-probes
/// periodically; only the best-known slice participates in the
/// latency-sensitive startup path. Mirrors `android-ffi`'s
/// `MAX_ACTIVE_BRIDGES`.
pub(crate) const MAX_ACTIVE_BRIDGES: usize = 30;

const STARTUP_RETRY_INITIAL_DELAY: Duration = Duration::from_secs(1);
const STARTUP_RETRY_MAX_DELAY: Duration = Duration::from_secs(60);

fn next_startup_retry_delay(delay: Duration) -> Duration {
    delay.saturating_mul(2).min(STARTUP_RETRY_MAX_DELAY)
}

fn settings_for_config(cfg: &Config) -> Settings {
    if cfg.tor.guard_spread > 1 {
        info!(
            guards = cfg.tor.guard_spread,
            "circuits are spread over multiple primary guards; more bridges see this \
             client's traffic (trades guard stickiness for load spreading and failure \
             isolation)"
        );
    }
    Settings {
        circuit_hops: cfg.tor.circuit_hops,
        guard_spread: cfg.tor.guard_spread,
        // proxy-config validation guarantees all enabled services agree on
        // the value, so any enabled entry is representative.
        service_circuit_hops: cfg
            .onion_services
            .iter()
            .find(|svc| svc.enabled)
            .map(|svc| svc.circuit_hops)
            .unwrap_or(4),
        ..Default::default()
    }
}

#[path = "tor_watchdog/owner_settings.rs"]
mod owner_settings;
pub use owner_settings::{restricted_owner_settings, validate_owner_routes};

/// Parse the configured bridges, probe them for reachability, persist the
/// live ones to the alive-bridges log, and assemble arti [`Settings`]
/// (including pointing the PT manager at our own binary when needed).
/// PT resolution follows [`PtBinary::Environment`]; embedding hosts that
/// cannot dispatch PT mode themselves pass a different policy through
/// [`build_tor_settings_with_pt`].
pub async fn build_tor_settings(cfg: &Config, config_path: &Path) -> Result<Settings> {
    build_tor_settings_with_pt(cfg, config_path, PtBinary::Environment).await
}

/// [`build_tor_settings`] with the embedding host's own pluggable-transport
/// policy — see [`PtBinary`]. Everything else (probing, seeds, health store
/// updates, pruning) is identical.
pub async fn build_tor_settings_with_pt(
    cfg: &Config,
    config_path: &Path,
    pt: PtBinary,
) -> Result<Settings> {
    build_tor_settings_inner(cfg, config_path, &[], pt, StartupProbeMode::Cold)
        .await
        .map(|(settings, _)| settings)
}

#[cfg(test)]
pub(crate) async fn build_tor_settings_preserving_live(
    cfg: &Config,
    config_path: &Path,
    live: &[BridgeLine],
) -> Result<Settings> {
    build_tor_settings_preserving_live_with_pt(cfg, config_path, live, PtBinary::Environment)
        .await
        .map(|(settings, _)| settings)
}

/// Settings for the live bridges that answered, plus the live bridges this one
/// round measured and found dead: the caller may replace those.
pub(crate) async fn build_tor_settings_preserving_live_with_pt(
    cfg: &Config,
    config_path: &Path,
    live: &[BridgeLine],
    pt: PtBinary,
) -> Result<(Settings, Vec<BridgeLine>)> {
    build_tor_settings_inner(cfg, config_path, live, pt, StartupProbeMode::PreserveLive).await
}

/// Whether the startup probe may retry on a dead round. Decided explicitly
/// by the caller, never inferred from `live` being empty: a preserving-live
/// caller with no live bridges still runs exactly one round — retries there
/// would keep failing while live traffic may still flow through those
/// bridges, and an empty `live` slice alone is not a retry signal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StartupProbeMode {
    Cold,
    PreserveLive,
}

async fn build_tor_settings_inner(
    cfg: &Config,
    config_path: &Path,
    live: &[BridgeLine],
    pt: PtBinary,
    mode: StartupProbeMode,
) -> Result<(Settings, Vec<BridgeLine>)> {
    if let Some(pool) = cfg.pre_proxies.as_ref() {
        let endpoint = owner_settings::select_anchor(pool).await?;
        let mut settings = owner_settings::restricted_owner_settings(cfg, config_path, &pt)?;
        settings.pre_endpoint = Some(arti_wrapper::Socks5PreEndpoint::from_pool_member(endpoint));
        return Ok((settings, Vec::new()));
    }
    // Identity exclusions shared across retries: a bridge pruned by an
    // earlier round's `update_health_and_prune` (store entry removed or
    // retired) must not be re-probed from ANY source in later rounds.
    let exclusions = Arc::new(Mutex::new(HashSet::<BridgeIdentity>::new()));
    let (mut probed, mut alive) = if mode == StartupProbeMode::Cold {
        let exclusions = exclusions.clone();
        retry_startup_probe(move || {
            let exclusions = exclusions.clone();
            async move {
                let excluded = exclusions.lock().unwrap().clone();
                let outcome =
                    probe_round_for_settings(cfg, config_path, &[], true, &excluded).await?;
                exclusions.lock().unwrap().extend(outcome.newly_pruned);
                Ok(outcome.result)
            }
        })
        .await?
    } else {
        // Preserving-live runs exactly one round — even when `live` is empty.
        // With nothing live the round may still use the obfs4/seed fallbacks,
        // as it did before the retry loop existed.
        let excluded = exclusions.lock().unwrap().clone();
        probe_round_for_settings(cfg, config_path, live, live.is_empty(), &excluded)
            .await?
            .result
            .ok_or_else(|| no_reachable_bridge_error(cfg))?
    };

    // Update bridge health (success resets, failure bumps once per window)
    // and prune any bridge that reached `max_fails` — from both the store
    // and the config. Best-effort: never fails the bootstrap.
    // Bootstrap path: no observation sink yet — arti hasn't started
    // emitting per-guard usability events when build_tor_settings runs.
    // Failure to open another transport connection does not invalidate live traffic.
    let dead_live = retain_probe_observations(&mut probed, live, &alive);
    // note_probe_round must see the original pre-retain probe results.
    let probed_alive = alive.clone();
    let allowed = preferred_transport_bridges(
        &alive
            .iter()
            .map(|(bridge, _)| bridge.clone())
            .collect::<Vec<_>>(),
        cfg,
    );
    retain_allowed_alive(&mut alive, &allowed);
    let candidates: Vec<_> = alive.iter().map(|(bridge, _)| bridge.clone()).collect();

    // The same health update, routed through the single bridge-store writer.
    if let Some(ranked) =
        update_health_and_prune(config_path, &probed, &probed_alive, cfg, None, &candidates).await
    {
        // Full-circuit and channel evidence outrank repeated TCP probes.
        retain_and_rank_alive(&mut alive, &ranked);
    }

    if alive.is_empty() {
        return Err(no_reachable_bridge_error(cfg));
    }

    let bridges: Vec<_> = alive.into_iter().map(|(bridge, _)| bridge).collect();

    // When any bridge needs a pluggable transport we point arti's
    // `tor-ptmgr` at our own executable: re-spawning it with the
    // standard `TOR_PT_*` env vars trips the busybox dispatch at the
    // top of `main()` and runs the in-process lyrebird PT loop.
    let needs_pt = bridges.iter().any(|b| b.transport.is_some());
    let pt_binary = if needs_pt {
        Some(resolve_pt_binary(&pt)?)
    } else {
        None
    };

    // Keep arti's state/cache app-local (next to the config file). Shared
    // OS-default arti dirs persist a guard
    // sample / cached consensus across runs that can shadow our bridges.
    let arti_base = arti_base_dir(config_path);

    let explicit = matches!(&pt, PtBinary::Explicit(_));
    let env_override = if explicit {
        None
    } else {
        std::env::var_os("TOR_PT_BINARY")
    };
    let env_override = env_override.as_deref();
    let settings = Settings {
        bridges,
        pt_binary,
        extra_pt_protocols: extra_pt_protocols(env_override, &pt, cfg),
        state_dir: Some(arti_base),
        obfs4_iat_mode: cfg.bridges.iat_mode_override(),
        ..settings_for_config(cfg)
    };
    Ok((settings, dead_live))
}

/// The arti state base dir `build_tor_settings` hands to arti: next to the
/// config file. Extracted so the
/// background circuit-verify task (`bridge_verifier.rs`) derives the live
/// client's cache dir (`base.join("cache")`, per `arti_wrapper::build_config`)
/// from the same logic and cannot drift from the actually-running client.
pub fn arti_base_dir(config_path: &Path) -> std::path::PathBuf {
    config_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("arti-data")
}

/// Arti's native keystore for a config: `<arti base>/state/keystore` (arti
/// pins it under its state dir). Re-exported from `proxy_config` (H13:
/// Tor-free) so the facade path keeps working.
pub use proxy_config::arti_keystore_dir;

/// Narrow the startup pool to the configured preferred transport, if any.
///
/// Deliberately a preference, not a filter: an unmatched preference
/// (nothing configured uses it) falls back to the full list rather than
/// probing nothing — asking for a transport the pool does not contain
/// should not amount to asking for nothing. The reverse does not hold: a
/// preference matching bridges that then all fail at probing is not
/// rescued by other transports — it fails through to the seeds branch or
/// the hard error.
pub(crate) fn preferred_transport_bridges(
    configured: &[BridgeLine],
    cfg: &Config,
) -> Vec<BridgeLine> {
    let Some(preferred) = cfg.bridges.preferred_transport() else {
        return configured.to_vec();
    };
    let matching: Vec<BridgeLine> = configured
        .iter()
        .filter(|bridge| bridge.transport.as_deref() == Some(preferred))
        .cloned()
        .collect();
    if matching.is_empty() {
        warn!(
            preferred,
            configured = configured.len(),
            "no bridge uses the preferred transport; using the full pool"
        );
        return configured
            .iter()
            .filter(|bridge| {
                preferred != "webtunnel" || bridge.transport.as_deref() == Some("obfs4")
            })
            .cloned()
            .collect();
    }
    info!(
        preferred,
        matching = matching.len(),
        configured = configured.len(),
        "restricted startup pool to the preferred transport"
    );
    matching
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static FORBID_STARTUP_PROBE: ();
    /// Test-only: scripted `probe_measured` rounds, consumed in order by the
    /// real settings-building chain. Rounds run with tokio's virtual time,
    /// so the exponential retry sleeps advance deterministically.
    static STARTUP_PROBE_SCRIPT: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<bridge_probe::ProbeRound>>>;
    /// Test-only: the bridge lists handed to each scripted `probe_measured`
    /// call, so tests can assert the exact inputs of every round.
    static STARTUP_PROBE_INPUTS: std::sync::Arc<std::sync::Mutex<Vec<Vec<BridgeLine>>>>;
    /// Test-only: retry-sleep entry signals. Each configured delay is
    /// recorded the moment the retry loop enters its sleep (before any
    /// time passes), so cancellation tests can observe the exact signal
    /// instead of inferring "inside the sleep" from a store write.
    static STARTUP_RETRY_SLEEP_SIGNAL: std::sync::Arc<std::sync::Mutex<Vec<Duration>>>;
}

/// Run `fut` with a scripted startup probe sequence (test-only).
#[cfg(test)]
pub(crate) async fn with_startup_probe_script<T>(
    rounds: Vec<bridge_probe::ProbeRound>,
    fut: impl std::future::Future<Output = T>,
) -> T {
    let (output, _inputs) = with_startup_probe_script_and_input_log(rounds, fut).await;
    output
}

/// [`with_startup_probe_script`] plus the log of scripted `probe_measured`
/// call inputs, for tests asserting exactly what each round probed.
#[cfg(test)]
pub(crate) async fn with_startup_probe_script_and_input_log<T>(
    rounds: Vec<bridge_probe::ProbeRound>,
    fut: impl std::future::Future<Output = T>,
) -> (T, std::sync::Arc<std::sync::Mutex<Vec<Vec<BridgeLine>>>>) {
    let inputs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = STARTUP_PROBE_SCRIPT
        .scope(
            std::sync::Arc::new(std::sync::Mutex::new(rounds.into())),
            STARTUP_PROBE_INPUTS.scope(inputs.clone(), fut),
        )
        .await;
    (output, inputs)
}

/// Apply one scripted round to the bridges of this `probe_measured` call.
#[cfg(test)]
fn scripted_probe_round(
    bridges: Vec<BridgeLine>,
    round: bridge_probe::ProbeRound,
) -> (Vec<BridgeLine>, Vec<(BridgeLine, Duration)>) {
    let alive_keys: HashSet<BridgeIdentity> = round
        .alive
        .iter()
        .map(|(bridge, _)| bridge_identity(bridge))
        .collect();
    let alive = bridges
        .iter()
        .filter(|bridge| alive_keys.contains(&bridge_identity(bridge)))
        .cloned()
        .map(|bridge| (bridge, Duration::from_millis(1)))
        .collect();
    (filter_measured(bridges, &round.unmeasured), alive)
}

/// Runs inside the startup/shutdown `select!`; dropping this future is the
/// cancellation path, and earlier probe rounds may already have persisted
/// health before cancellation lands.
async fn retry_startup_probe<T, F, Fut>(probe: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Option<T>>>,
{
    #[cfg(test)]
    if STARTUP_RETRY_SLEEP_SIGNAL.try_with(|_| ()).is_ok() {
        return retry_startup_probe_with_sleep(probe, retry_sleep_signaling).await;
    }
    #[allow(unused_mut, clippy::let_and_return)]
    let result = retry_startup_probe_with_sleep(probe, tokio::time::sleep).await;
    result
}

/// Test seam: record the configured delay the moment the retry loop enters
/// its sleep (before awaiting), then await the real (virtual-time) sleep.
#[cfg(test)]
async fn retry_sleep_signaling(delay: Duration) {
    let _ = STARTUP_RETRY_SLEEP_SIGNAL.try_with(|log| log.lock().unwrap().push(delay));
    tokio::time::sleep(delay).await;
}

async fn retry_startup_probe_with_sleep<T, F, Fut, S, Sleep>(
    mut probe: F,
    mut sleep: S,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Option<T>>>,
    S: FnMut(Duration) -> Sleep,
    Sleep: std::future::Future<Output = ()>,
{
    let mut attempt = 0u64;
    let mut delay = STARTUP_RETRY_INITIAL_DELAY;
    loop {
        attempt = attempt.saturating_add(1);
        info!(attempt, "startup bridge probe attempt");
        if let Some(result) = probe().await? {
            return Ok(result);
        }
        warn!(
            attempt,
            retry_in_ms = delay.as_millis() as u64,
            "no bridge responded; retrying startup probe"
        );
        sleep(delay).await;
        delay = next_startup_retry_delay(delay);
    }
}

fn no_reachable_bridge_error(cfg: &Config) -> anyhow::Error {
    anyhow::anyhow!(
        "no reachable bridge responded to a TCP handshake within {BRIDGE_PROBE_TIMEOUT:?} \
         (configured bridges{})",
        if cfg.bridges.use_seeds {
            " and built-in seeds"
        } else {
            ""
        }
    )
}

/// One probe round's measured outcome: every attempted bridge with its
/// result, plus the alive subset with latencies.
type MeasuredRound = (Vec<BridgeLine>, Vec<(BridgeLine, Duration)>);

/// Candidate sources shared by `probe_startup_round`'s fallback probes.
struct RoundSources<'a> {
    excluded: &'a HashSet<BridgeIdentity>,
    cfg: &'a Config,
    config_path: &'a Path,
}

/// Outcome of one startup probe round. `result` is `Some` when anything
/// answered; `newly_pruned` holds identities the round's health write
/// pruned (store entry removed at `max_fails`, or retired) — added to the
/// retry-shared exclusion set.
struct RoundOutcome {
    result: Option<MeasuredRound>,
    newly_pruned: HashSet<BridgeIdentity>,
}

/// Probe one startup round against the CURRENT state: the bridge list is
/// re-filtered against the health store and the retry-shared exclusions, so a
/// bridge pruned by the previous round's `update_health_and_prune` is neither
/// re-probed nor able to reach the resulting settings. `live` bridges are
/// protected before any health write. Every candidate source (config,
/// obfs4 fallback, seed file) is also filtered by the retry-shared
/// `excluded` identity set. Returns `None` when a full round ran but
/// nothing responded.
async fn probe_round_for_settings(
    cfg: &Config,
    config_path: &Path,
    live: &[BridgeLine],
    allow_transport_and_seed_fallback: bool,
    excluded: &HashSet<BridgeIdentity>,
) -> Result<RoundOutcome> {
    let parsed_bridges = fresh_parsed_bridges(cfg, config_path).await?;
    // Pruned identities stay excluded no matter which source lists them
    // again (config row or `.seeds` entry).
    let parsed_bridges: Vec<BridgeLine> = parsed_bridges
        .into_iter()
        .filter(|bridge| !excluded.contains(&bridge_identity(bridge)))
        .collect();
    let preferred_bridges = preferred_transport_bridges(&parsed_bridges, cfg);
    let active_probe_bridges = select_active_probe_bridges(&preferred_bridges, config_path).await;
    let probing_all_preferred = active_probe_bridges.len() == preferred_bridges.len();
    let Some((mut probed, alive)) = probe_startup_round(
        &parsed_bridges,
        &preferred_bridges,
        &active_probe_bridges,
        probing_all_preferred,
        allow_transport_and_seed_fallback,
        &RoundSources {
            excluded,
            cfg,
            config_path,
        },
    )
    .await
    else {
        return Err(no_reachable_bridge_error(cfg));
    };
    if alive.is_empty() {
        // Before writing any health failure: a live bridge identity that did
        // not answer this round must not be recorded as a probe failure.
        retain_probe_observations(&mut probed, live, &alive);
        let mut newly_pruned = HashSet::new();
        if !probed.is_empty() {
            // The prune pass covers the whole store, so it can also remove a
            // bridge that was `Unmeasured` (not in `probed`) this round.
            if let Some((_, pruned)) =
                update_health_and_prune_reporting(config_path, &probed, &[], cfg, None, &[]).await
            {
                newly_pruned.extend(pruned.iter().map(bridge_identity));
            }
        }
        newly_pruned.extend(detect_pruned_identities(config_path, &probed).await);
        Ok(RoundOutcome {
            result: None,
            newly_pruned,
        })
    } else {
        Ok(RoundOutcome {
            result: Some((probed, alive)),
            newly_pruned: HashSet::new(),
        })
    }
}

/// After a round's `update_health_and_prune`, identify which of the round's
/// probed identities were pruned: their store entry was removed (reached
/// `max_fails`) or retired. Detection is by store membership — NOT config
/// membership — so a seed-only bridge with no config row is caught too. A
/// merely dead probe still inside its `max_fails` window keeps its store
/// entry and remains eligible for later rounds.
async fn detect_pruned_identities(
    config_path: &Path,
    probed: &[BridgeLine],
) -> HashSet<BridgeIdentity> {
    let Ok(store) = crate::bridge_maintenance::run_blocking_at(
        Site::SetupStoreLoad,
        BridgeStore::resolve_path(config_path),
        |path| BridgeStore::load(path.to_path_buf()),
    )
    .await
    else {
        // Store unreadable: nothing was provably pruned; keep retrying the
        // full candidate list rather than excluding on a guess.
        return HashSet::new();
    };
    probed
        .iter()
        .filter(|bridge| store.health_snapshot(bridge).is_none() || store.is_retired(bridge))
        .map(bridge_identity)
        .collect()
}

/// Parsed bridges for one startup round: the caller's config (it may be an
/// in-memory one that differs from the file; bridges pruned by an earlier
/// round are dropped by the `excluded` set, not by re-reading the file),
/// then the health-store retirement filter.
async fn fresh_parsed_bridges(cfg: &Config, config_path: &Path) -> Result<Vec<BridgeLine>> {
    let parsed = cfg
        .bridges
        .parsed()
        .context("parsing bridges from config")?;
    if parsed.duplicates > 0 {
        warn!(
            duplicates = parsed.duplicates,
            unique = parsed.bridges.len(),
            "config contains duplicate bridge entries — skipped"
        );
    }
    if parsed.rejected > 0 {
        warn!(
            rejected = parsed.rejected,
            configured = parsed.bridges.len(),
            "ignored documentation/local-only bridge addresses"
        );
    }
    let mut parsed_bridges = parsed.bridges;
    let loaded = crate::bridge_maintenance::run_blocking_at(
        Site::SetupStoreLoad,
        BridgeStore::resolve_path(config_path),
        |path| BridgeStore::load(path.to_path_buf()),
    )
    .await;
    if let Ok(store) = loaded {
        parsed_bridges.retain(|bridge| {
            !store.is_retired(bridge) && store.circuit_fails(bridge) < cfg.bridges.max_circuit_fails
        });
    }
    Ok(parsed_bridges)
}

async fn probe_startup_round(
    configured_bridges: &[BridgeLine],
    preferred_bridges: &[BridgeLine],
    active_probe_bridges: &[BridgeLine],
    probing_all_preferred: bool,
    allow_transport_and_seed_fallback: bool,
    sources: &RoundSources<'_>,
) -> Option<MeasuredRound> {
    let mut probed = Vec::new();
    let mut attempted = false;
    let mut alive = if active_probe_bridges.is_empty() {
        Vec::new()
    } else {
        attempted = true;
        info!(
            count = active_probe_bridges.len(),
            configured = preferred_bridges.len(),
            timeout_ms = BRIDGE_PROBE_TIMEOUT.as_millis() as u64,
            "probing active bridge pool for reachability"
        );
        let (measured, alive) = probe_measured(active_probe_bridges.to_vec(), sources.cfg).await;
        probed.extend(measured);
        alive
    };

    if let Some(pool) =
        fallback_probe_pool(alive.is_empty(), preferred_bridges, probing_all_preferred)
    {
        attempted = true;
        info!(
            count = pool.len(),
            "active bridge pool was unreachable; probing full preferred pool as fallback"
        );
        let (measured, fallback_alive) = probe_measured(pool, sources.cfg).await;
        probed.extend(measured);
        alive = fallback_alive;
    }

    if alive.is_empty()
        && allow_transport_and_seed_fallback
        && sources.cfg.bridges.preferred_transport() == Some("webtunnel")
    {
        let probed_keys: HashSet<BridgeIdentity> = probed.iter().map(bridge_identity).collect();
        let fallback: Vec<_> = configured_bridges
            .iter()
            .filter(|bridge| {
                bridge.transport.as_deref() == Some("obfs4")
                    && !probed_keys.contains(&bridge_identity(bridge))
            })
            .cloned()
            .collect();
        if !fallback.is_empty() {
            attempted = true;
            warn!("no reachable WebTunnel bridges; probing obfs4 fallback");
            let (measured, fallback_alive) = probe_measured(fallback, sources.cfg).await;
            probed.extend(measured);
            alive = fallback_alive;
        }
    }

    if alive.is_empty() && allow_transport_and_seed_fallback && sources.cfg.bridges.use_seeds {
        let seeds = crate::bridge_maintenance::run_blocking_at(
            Site::SetupSeedLoad,
            crate::seed::resolve_seed_path(sources.config_path),
            |path| Ok(crate::seed::seed_bridges_from_seed_file(path)),
        )
        .await
        .unwrap_or_default();
        // A pruned identity must not be re-probed just because the seed file
        // still lists it.
        let seeds: Vec<BridgeLine> = seeds
            .into_iter()
            .filter(|bridge| !sources.excluded.contains(&bridge_identity(bridge)))
            .collect();
        if !seeds.is_empty() {
            attempted = true;
            warn!(
                count = seeds.len(),
                "no configured bridge is reachable — falling back to seed bridges (*.seeds)"
            );
            let (measured, seed_alive) = probe_measured(seeds, sources.cfg).await;
            probed.extend(measured);
            alive = seed_alive;
        }
    }

    attempted.then_some((probed, alive))
}

pub(crate) async fn probe_measured(
    bridges: Vec<BridgeLine>,
    cfg: &Config,
) -> (Vec<BridgeLine>, Vec<(BridgeLine, Duration)>) {
    #[cfg(test)]
    {
        // Fail-closed: inside a scripted context, an exhausted script must
        // panic — never fall through to a real `probe_round_with_policy`
        // network probe. Outside a scripted context this is a no-op.
        match STARTUP_PROBE_SCRIPT.try_with(|script| script.lock().unwrap().pop_front()) {
            Ok(Some(round)) => {
                let _ = STARTUP_PROBE_INPUTS
                    .try_with(|inputs| inputs.lock().unwrap().push(bridges.clone()));
                return scripted_probe_round(bridges, round);
            }
            Ok(None) => panic!(
                "scripted startup probe context ran out of rounds; refusing to fall through \
                 to a real network probe"
            ),
            Err(_) => {}
        }
    }
    #[cfg(test)]
    if crate::pt::sdk14_observer().is_some() {
        let alive = bridges
            .iter()
            .cloned()
            .map(|b| (b, Duration::from_millis(1)))
            .collect();
        return (bridges, alive);
    }
    #[cfg(test)]
    assert!(
        FORBID_STARTUP_PROBE.try_with(|_| ()).is_err(),
        "unexpected app-owned bridge probe"
    );
    let round = bridge_probe::probe_round_with_policy(
        bridges.clone(),
        BRIDGE_PROBE_TIMEOUT,
        bridge_probe::ResolverPolicy {
            doh_enabled: cfg.dns.doh_enabled,
            system_fallback: cfg.dns.system_fallback,
        },
    )
    .await;
    let measured = filter_measured(bridges, &round.unmeasured);
    (measured, round.alive)
}

fn filter_measured(bridges: Vec<BridgeLine>, unmeasured: &[BridgeLine]) -> Vec<BridgeLine> {
    let unmeasured_keys: HashSet<BridgeIdentity> = unmeasured.iter().map(bridge_identity).collect();
    bridges
        .into_iter()
        .filter(|bridge| !unmeasured_keys.contains(&bridge_identity(bridge)))
        .collect()
}

/// Keep out of the health write a live bridge that did not answer, and return
/// those bridges: measured this round, live, and not alive.
fn retain_probe_observations(
    probed: &mut Vec<BridgeLine>,
    live: &[BridgeLine],
    alive: &[(BridgeLine, Duration)],
) -> Vec<BridgeLine> {
    let live_keys: HashSet<BridgeIdentity> = live.iter().map(bridge_identity).collect();
    let alive_keys: HashSet<BridgeIdentity> = alive
        .iter()
        .map(|(bridge, _)| bridge_identity(bridge))
        .collect();
    let (kept, dead_live) = std::mem::take(probed).into_iter().partition(|bridge| {
        let key = bridge_identity(bridge);
        !live_keys.contains(&key) || alive_keys.contains(&key)
    });
    *probed = kept;
    dead_live
}

fn retain_allowed_alive(alive: &mut Vec<(BridgeLine, Duration)>, allowed: &[BridgeLine]) {
    let allowed_keys: HashSet<BridgeIdentity> = allowed.iter().map(bridge_identity).collect();
    alive.retain(|(bridge, _)| allowed_keys.contains(&bridge_identity(bridge)));
}

fn retain_and_rank_alive(alive: &mut Vec<(BridgeLine, Duration)>, ranked: &[BridgeLine]) {
    let mut rank_by_identity = HashMap::with_capacity(ranked.len());
    for (rank, bridge) in ranked.iter().enumerate() {
        rank_by_identity
            .entry(bridge_identity(bridge))
            .or_insert(rank);
    }
    alive.retain(|(bridge, _)| rank_by_identity.contains_key(&bridge_identity(bridge)));
    alive.sort_by_cached_key(|(bridge, _)| {
        rank_by_identity
            .get(&bridge_identity(bridge))
            .copied()
            .unwrap_or(usize::MAX)
    });
}

/// Choose the small, latency-sensitive startup pool from the persisted
/// bridge ranking (mirrors `android-ffi`'s `select_active_probe_bridges`).
///
/// `configured` is intentionally not reduced beyond the returned slice for
/// anyone else's bookkeeping: `build_tor_settings`'s fallback sees the
/// complete preferred list, while `spawn_bridge_maintenance`'s periodic
/// re-probe still sees the complete configured list. A missing or stale
/// health store falls back to the first
/// bounded slice; the caller performs a full probe only when that slice
/// produces no reachable bridge.
async fn select_active_probe_bridges(
    configured: &[BridgeLine],
    config_path: &Path,
) -> Vec<BridgeLine> {
    if configured.len() <= MAX_ACTIVE_BRIDGES {
        return configured.to_vec();
    }
    let by_text: HashMap<String, BridgeLine> = configured
        .iter()
        .map(|bridge| (bridge.to_string(), bridge.clone()))
        .collect();
    let loaded = crate::bridge_maintenance::run_blocking_at(
        Site::SetupProbeRank,
        BridgeStore::resolve_path(config_path),
        |path| BridgeStore::load(path.to_path_buf()),
    )
    .await;
    if let Ok(store) = loaded {
        let ranked: Vec<BridgeLine> = store
            .healthiest_among(configured, MAX_ACTIVE_BRIDGES)
            .into_iter()
            .filter_map(|bridge| by_text.get(&bridge.to_string()).cloned())
            .collect();
        if !ranked.is_empty() {
            return ranked;
        }
    }
    configured
        .iter()
        .take(MAX_ACTIVE_BRIDGES)
        .cloned()
        .collect()
}

/// The pool to re-probe when the active slice produced no reachable bridge:
/// the complete preferred-transport list, or `None` when no fallback probe
/// is due.
///
/// Deliberately never the full configured list: when a transport preference
/// matched anything, a currently-dead preferred slice must not widen the
/// fallback across transports (upstream `82a3d76` — a matching preference
/// that fails is reported as-is, not silently answered by another
/// transport). When the preference matched nothing, `preferred_bridges`
/// already IS the full pool, so nothing widens there either. `None` is
/// returned when the active slice is still alive, or when the startup
/// probe already covered the whole preferred pool (a retry could only
/// repeat it).
fn fallback_probe_pool(
    active_slice_dead: bool,
    preferred_bridges: &[BridgeLine],
    probing_all_preferred: bool,
) -> Option<Vec<BridgeLine>> {
    if !active_slice_dead || probing_all_preferred {
        return None;
    }
    Some(preferred_bridges.to_vec())
}

/// Update the bridge health store (via the single writer) with this probe
/// round's outcome, drain any observation sink, and prune bridges that have
/// reached `max_fails` — both from the store and from the config file.
/// Returns the ranked candidate list, or `None` when the on-disk store
/// could not be read (publish failures are the writer's retry problem).
/// Best-effort: never fails the bootstrap.
pub(crate) async fn update_health_and_prune(
    config_path: &Path,
    probed: &[BridgeLine],
    alive: &[(BridgeLine, Duration)],
    cfg: &Config,
    observation_sink: Option<&crate::arti_observability::ObservationSink>,
    candidates: &[BridgeLine],
) -> Option<Vec<BridgeLine>> {
    update_health_and_prune_reporting(
        config_path,
        probed,
        alive,
        cfg,
        observation_sink,
        candidates,
    )
    .await
    .map(|(ranked, _)| ranked)
}

/// [`update_health_and_prune`] that also returns the bridges the prune pass
/// removed (the second element).
async fn update_health_and_prune_reporting(
    config_path: &Path,
    probed: &[BridgeLine],
    alive: &[(BridgeLine, Duration)],
    cfg: &Config,
    observation_sink: Option<&crate::arti_observability::ObservationSink>,
    candidates: &[BridgeLine],
) -> Option<(Vec<BridgeLine>, Vec<BridgeLine>)> {
    let window = Duration::from_secs(cfg.bridges.fail_window_mins.saturating_mul(60));
    let circuit_window = Duration::from_secs(
        cfg.bridges
            .circuit_observation_window_mins
            .saturating_mul(60),
    );
    let max_fails = cfg.bridges.max_fails;
    let max_circuit_fails = cfg.bridges.max_circuit_fails;

    let probed = probed.to_vec();
    let alive = alive.to_vec();
    let candidates = candidates.to_vec();
    let sink = observation_sink.cloned();
    let pruned = Arc::new(Mutex::new(Vec::new()));
    let ranked = Arc::new(Mutex::new(Vec::new()));
    let total = Arc::new(Mutex::new(0usize));
    let result = crate::bridge_store_writer::apply(config_path, {
        let pruned = pruned.clone();
        let ranked = ranked.clone();
        let total = total.clone();
        move |store| {
            let now = OffsetDateTime::now_utc();

            // Phase 1: TCP-layer health (probe round). Bumps `fails` once per
            // `fail_window`, resets on TCP success. Also handles circuit-layer
            // pruning via `max_circuit_fails`.
            *pruned.lock().unwrap() =
                store.note_probe_round(&probed, &alive, now, window, max_fails, max_circuit_fails);

            // Phase 2: circuit-layer observations from arti's tracing. Drain the
            // sink into the store so accumulated per-guard usability events bump
            // `circuit_fails` (rate-limited by `circuit_observation_window`) or
            // reset it. The sink is best-effort: a maintenance loop without one
            // (e.g. unit tests, the `bridges fetch` command) simply skips this
            // step.
            if let Some(sink) = &sink {
                let (failures, successes, unmatched) =
                    sink.drain_into_store(store, &probed, now, circuit_window);
                if failures + successes + unmatched > 0 {
                    info!(
                        failures,
                        successes, unmatched, "drained circuit-layer guard observations"
                    );
                }
            }

            *ranked.lock().unwrap() = store.healthiest_among(&candidates, MAX_ACTIVE_BRIDGES);
            *total.lock().unwrap() = store.len();
        }
    })
    .await;
    match result {
        Ok(()) => info!(
            total = *total.lock().unwrap(),
            "bridge health store updated"
        ),
        Err(e) => {
            warn!(error = %e, "could not update bridge health store");
            return None;
        }
    }

    let pruned = Arc::try_unwrap(pruned)
        .map(|lock| lock.into_inner().unwrap())
        .unwrap_or_default();
    if !pruned.is_empty() {
        let path = config_path.to_path_buf();
        let log_path = path.clone();
        let dead = pruned.clone();
        match crate::workers::run_fallible_blocking(move || prune_bridges_from_config(&path, &dead))
            .await
        {
            Ok(Ok(n)) if n > 0 => info!(
                removed = n,
                path = %log_path.display(),
                "removed dead bridges (reached max_fails) from config"
            ),
            Ok(Ok(_)) => {}
            Ok(Err(e)) => warn!(error = %e, "could not prune dead bridges from config"),
            Err(e) => warn!(error = %e, "config prune task failed"),
        }
    }

    let ranked = Arc::try_unwrap(ranked)
        .map(|lock| lock.into_inner().unwrap())
        .unwrap_or_default();
    Some((ranked, pruned))
}

/// Remove the given (dead) bridges from `lines` in the bridges file on disk,
/// matched by the full shared bridge identity. Unparseable lines are left
/// untouched. Returns the number of lines removed.
fn prune_bridges_from_config(path: &Path, dead: &[BridgeLine]) -> Result<usize> {
    use std::collections::HashSet;
    let dead_keys: HashSet<_> = dead.iter().map(bridge_identity).collect();

    let _lock = PathLock::acquire_bounded(path, CLI_LOCK_WAIT)
        .context("config write lock while pruning dead bridges")?;
    let mut cfg = Config::load_with_override(Some(path))
        .context("reloading config to prune dead bridges")?
        .into_config();
    let before = cfg.bridges.lines.len();
    cfg.bridges
        .lines
        .retain(|line| match line.parse::<BridgeLine>() {
            Ok(b) => !dead_keys.contains(&bridge_identity(&b)),
            Err(_) => true,
        });
    let removed = before - cfg.bridges.lines.len();
    if removed > 0 {
        cfg.write_bridges(path)
            .context("writing pruned bridges file")?;
    }
    Ok(removed)
}

#[cfg(test)]
#[path = "tor_setup_tests.rs"]
mod tests;
