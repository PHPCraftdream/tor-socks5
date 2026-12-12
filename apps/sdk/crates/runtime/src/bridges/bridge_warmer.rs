//! Background bridge-channel warming pool.
//!
//! Periodically opens (or reuses) Tor channels to the top-N healthiest
//! candidate bridges, ahead of any circuit actually needing them.
//!
//! ## Why this helps
//!
//! `tor-chanmgr` keys its channel cache by relay identity (see
//! `vendor/tor-chanmgr/src/mgr/state.rs`). If this task opens a channel to
//! bridge X via [`arti_wrapper::TorTunnel::warm_bridge`], and arti's own
//! guard manager later wants to build a circuit through the same bridge X,
//! it transparently reuses the already-open channel instead of paying for a
//! fresh obfs4/webtunnel handshake on the hot path. That reuse is entirely
//! automatic inside `ChanMgr` — this module only needs to *ask* for a
//! channel, not wire up anything extra.
//!
//! ## What this is not
//!
//! This task only warms channels. It does not change which bridge carries
//! traffic, and it does not fail over between bridges on degradation — that
//! is a separate, not-yet-built feature. A failed warm attempt is logged
//! and skipped; it never interrupts warming the remaining candidates, and
//! it never affects the live egress path.
//!
//! ## Candidate ranking
//!
//! Candidates are ranked by [`crate::bridge_rank`]: TCP-unreachable bridges
//! are excluded, the rest sort by fewest circuit failures, then most
//! verified circuits, then most successful probes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use bridge_line::BridgeLine;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::bridge_rank::{candidates_with_health, select_top_n};
use crate::config::{Config, WarmPoolConfig};
use crate::tor_watchdog::TorHandle;

/// Per-bridge budget for one `warm_bridge` handshake attempt (H9.3): a hung
/// PT/TCP handshake must not stall the warmer (or shutdown) indefinitely. A
/// timeout is logged and treated like a failed warm attempt.
const WARM_BRIDGE_TIMEOUT: Duration = Duration::from_secs(15);

/// The warmer-loop config reload does blocking file I/O; run it on the
/// blocking pool so it cannot stall an async worker (H15/TS19).
#[cfg(any(test, feature = "test-seams"))]
pub(crate) async fn load_warmer_config_off_worker(config_path: &Path) -> Option<Config> {
    load_warmer_config_off_worker_inner(crate::test_seams::Site::WarmerConfigLoad, config_path)
        .await
}

/// Prod twin of [`load_warmer_config_off_worker`].
#[cfg(not(any(test, feature = "test-seams")))]
pub(crate) async fn load_warmer_config_off_worker(config_path: &Path) -> Option<Config> {
    load_warmer_config_off_worker_inner(
        crate::bridge_maintenance::seam_site::Site::WarmerConfigLoad,
        config_path,
    )
    .await
}

async fn load_warmer_config_off_worker_inner(
    #[cfg(any(test, feature = "test-seams"))] site: crate::test_seams::Site,
    #[cfg(not(any(test, feature = "test-seams")))] site: crate::bridge_maintenance::seam_site::Site,
    config_path: &Path,
) -> Option<Config> {
    let path = config_path.to_path_buf();
    match crate::bridge_maintenance::run_blocking_at(site, path, |p| {
        crate::config::Config::load_with_override(Some(p)).map(|loaded| loaded.into_config())
    })
    .await
    {
        Ok(cfg) => Some(cfg),
        Err(_error) => {
            // The config error's `Display` can echo config file lines (which
            // contain bridge lines), so only a static class is logged.
            warn!(
                error_class = "config_reload",
                "warm-pool: could not reload config"
            );
            None
        }
    }
}

#[derive(Clone, Copy)]
enum WarmBridgeLog {
    Warmed,
    Reused,
    Failed,
    TimedOut,
}

fn log_warm_bridge(bridge: &BridgeLine, event: WarmBridgeLog) {
    match event {
        WarmBridgeLog::Warmed => info!(
            bridge = %crate::bridge_log::summary(bridge),
            "warm-pool: channel warmed"
        ),
        WarmBridgeLog::Reused => debug!(
            bridge = %crate::bridge_log::summary(bridge),
            "warm-pool: channel reused from another endpoint; no channel proof"
        ),
        WarmBridgeLog::Failed => warn!(
            bridge = %crate::bridge_log::summary(bridge),
            error_class = "warm_channel",
            "warm-pool: failed to warm channel"
        ),
        WarmBridgeLog::TimedOut => warn!(
            bridge = %crate::bridge_log::summary(bridge),
            timeout_secs = WARM_BRIDGE_TIMEOUT.as_secs(),
            "warm-pool: warm channel attempt timed out"
        ),
    }
}

/// Spawn the background bridge-warming task, owned by the returned
/// `tokio::task::JoinHandle` (the producer handle the server joins at
/// shutdown).
///
/// Every `refresh_interval_secs` the task re-reads the configured bridges
/// and their health from the on-disk store, picks the top `pool_size`
/// candidates (see [`crate::bridge_rank::select_top_n`]), and calls
/// [`arti_wrapper::TorTunnel::warm_bridge`] for each in turn. A failed warm
/// attempt is logged at `warn!` and does not stop the remaining candidates
/// from being warmed this tick. `cfg.enabled == false` (the default)
/// disables the task entirely.
///
/// Shutdown: the `token` is selected against before every tick, so no new warm
/// batch starts after cancellation; a `warm_bridge` handshake already in flight
/// runs to completion and its successes are persisted before the caller joins
/// the handle and closes the bridge-store writer.
pub fn spawn_bridge_warmer(
    handle: TorHandle,
    config_path: PathBuf,
    cfg: WarmPoolConfig,
    token: CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    #[cfg(any(test, feature = "test-seams"))]
    crate::test_seams::forbid_producer("warmer");
    if !cfg.enabled {
        info!("bridge warm-pool disabled");
        return None;
    }
    if cfg.pool_size == 0 || cfg.refresh_interval_secs == 0 {
        info!("bridge warm-pool disabled (pool_size or refresh_interval_secs is 0)");
        return None;
    }

    let interval = Duration::from_secs(cfg.refresh_interval_secs);
    let pool_size = cfg.pool_size;

    info!(
        pool_size,
        refresh_interval_secs = cfg.refresh_interval_secs,
        "bridge warm-pool armed"
    );

    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await; // consume the immediate first tick

        loop {
            tokio::select! {
                biased;
                _ = token.cancelled() => break,
                _ = ticker.tick() => {},
            }

            let Some(tor) = handle.tunnel().await else {
                // Slot drained (shutdown in progress) — nothing to warm.
                continue;
            };

            let Some(cfg) = load_warmer_config_off_worker(config_path.as_path()).await else {
                continue;
            };

            let active = handle.active_bridges();
            let candidates: Vec<_> = candidates_with_health(&cfg, config_path.as_path())
                .await
                .into_iter()
                .filter(|(bridge, _)| active.contains(bridge))
                .collect();
            if candidates.is_empty() {
                continue;
            }
            let selected = select_top_n(&candidates, pool_size);
            if selected.is_empty() {
                continue;
            }

            info!(
                count = selected.len(),
                "warm-pool: warming channels to top candidate bridges"
            );
            let mut warmed: Vec<BridgeLine> = Vec::new();
            for bridge in &selected {
                // Cancellation cuts off the in-flight handshake immediately;
                // `warm_bridge` only opens a throwaway channel, so dropping
                // its future mid-handshake cannot corrupt any state.
                let outcome = tokio::select! {
                    biased;
                    _ = token.cancelled() => {
                        // Skip the rest of the batch and the pending store
                        // write: the writer is joined/closed by the owner
                        // right after this task at shutdown.
                        return;
                    }
                    res = tokio::time::timeout(WARM_BRIDGE_TIMEOUT, tor.warm_bridge(bridge)) => res,
                };
                match outcome {
                    Ok(Ok(true)) => {
                        log_warm_bridge(bridge, WarmBridgeLog::Warmed);
                        warmed.push(bridge.clone());
                    }
                    // `warm_bridge` reused a channel opened through a
                    // different carrier sharing this bridge's relay
                    // identities; that proves nothing about this bridge
                    // line's own endpoint, so record nothing (and record no
                    // failure either — the check simply did not happen).
                    Ok(Ok(false)) => {
                        log_warm_bridge(bridge, WarmBridgeLog::Reused);
                    }
                    Ok(Err(_error)) => {
                        log_warm_bridge(bridge, WarmBridgeLog::Failed);
                    }
                    // Timed out: treat it like a failed warm (the handshake
                    // may still complete in the background of arti's own
                    // channel manager, so record no failure).
                    Err(_elapsed) => {
                        log_warm_bridge(bridge, WarmBridgeLog::TimedOut);
                    }
                }
            }

            // Persist channel-warm successes to the on-disk store (best-effort).
            // Failures are deliberately not recorded: the store has no
            // channel-failure counters by design — `chseen`/`chok` only track
            // successes, because a failed channel warm is not proof a bridge is
            // dead (same convention as android's `persist_warm_results`, which
            // records successes and retirements only).
            if !warmed.is_empty() {
                persist_warm_successes(&config_path, warmed).await;
            }
        }
    }))
}

/// Record channel-warm successes through the single writer (best-effort:
/// a load failure is only logged; publish failures are the writer's
/// retry problem).
async fn persist_warm_successes(config_path: &Path, warmed: Vec<BridgeLine>) {
    let result = crate::bridge_store_writer::apply(config_path, move |store| {
        let now = OffsetDateTime::now_utc();
        for bridge in &warmed {
            store.note_channel_success_at(bridge, now);
        }
    })
    .await;
    if let Err(error) = result {
        warn!(error = %error, "warm-pool: could not record channel-warm successes");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_store::BridgeStore;

    fn bridge(line: &str) -> BridgeLine {
        line.parse().expect("test bridge line parses")
    }

    const OBFS4_A: &str =
        "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=ZZZ iat-mode=0";

    #[test]
    fn warm_failure_log_keeps_only_the_safe_bridge_summary() {
        use std::sync::{Arc, Mutex};

        struct LogBuffer(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for LogBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let bridge: BridgeLine = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://secret.invalid/secret-path?token=URLSECRET ver=0.0.3 cert=SECRET_CERT"
            .parse()
            .expect("test bridge line parses");
        let logs = Arc::new(Mutex::new(Vec::new()));
        let output = Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || LogBuffer(Arc::clone(&output)))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        log_warm_bridge(&bridge, WarmBridgeLog::Failed);
        let logged = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logged.contains("warm-pool: failed to warm channel"));
        assert!(logged.contains("webtunnel [2001:db8::1]:443 01234567"));
        assert!(!logged.contains("secret-path"));
        assert!(!logged.contains("URLSECRET"));
        assert!(!logged.contains("SECRET_CERT"));
    }

    /// The success path (`Warmed`, INFO) must render the same safe summary
    /// as the failure path: exact summary, no URL path, no query token, no
    /// certificate material.
    #[test]
    fn warm_success_log_keeps_only_the_safe_bridge_summary() {
        use std::sync::{Arc, Mutex};

        struct LogBuffer(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for LogBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let bridge: BridgeLine = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://secret.invalid/secret-path?token=URLSECRET ver=0.0.3 cert=SECRET_CERT"
            .parse()
            .expect("test bridge line parses");
        let logs = Arc::new(Mutex::new(Vec::new()));
        let output = Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || LogBuffer(Arc::clone(&output)))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        log_warm_bridge(&bridge, WarmBridgeLog::Warmed);
        let logged = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logged.contains("warm-pool: channel warmed"));
        assert!(
            logged.contains("bridge=webtunnel [2001:db8::1]:443 01234567"),
            "exact safe summary expected, got: {logged}"
        );
        assert!(!logged.contains("secret-path"));
        assert!(!logged.contains("URLSECRET"));
        assert!(!logged.contains("SECRET_CERT"));
        assert!(!logged.contains("secret.invalid"));
    }

    /// Routing proof: 16 concurrent recorders must all land (16 = count),
    /// which only the single-writer path can guarantee — racing inline
    /// load→mutate→save cycles would lose updates.
    #[tokio::test]
    async fn warm_successes_are_recorded_through_the_single_writer() {
        let _lifecycle = crate::bridge_store_writer::GLOBAL_WRITER_TEST_LOCK
            .lock()
            .await;
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("tor-socks5.ktav");
        let warmed_bridge = bridge(OBFS4_A);

        // Seed the store BEFORE initializing the global writer.
        let mut store = BridgeStore::load(BridgeStore::resolve_path(config_path.as_path()))
            .expect("fresh store loads");
        store.note_source_at(&warmed_bridge, "test", OffsetDateTime::now_utc());
        store.save().expect("seed save");

        // Keep the handle alive for the test's duration (the global slot
        // holds its own clone either way).
        let _writer = crate::bridge_store_writer::init_global(config_path.as_path());

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let config_path = config_path.clone();
            let warmed = warmed_bridge.clone();
            tasks.push(tokio::spawn(async move {
                persist_warm_successes(config_path.as_path(), vec![warmed]).await;
            }));
        }
        for task in tasks {
            task.await.expect("task joins");
        }

        // apply() acks as soon as a mutation is absorbed in memory, before
        // the writer's (now offloaded, coalesced) disk publish runs — so the
        // 16th ack landing does not mean the 16th write has hit disk yet.
        // Clean publishes happen an unknown number of times here (the 16
        // acks can interleave with publishes into several chains), so the
        // settle epoch alone cannot prove ALL 16 landed; instead close the
        // writer deterministically: `close` waits for any in-flight publish
        // AND flushes a still-dirty snapshot before it joins the actor, so
        // a successful close guarantees the full state is on disk.
        crate::bridge_store_writer::close_global()
            .await
            .expect("close runs when a writer is up")
            .expect("global writer closes");
        let count = BridgeStore::load(BridgeStore::resolve_path(config_path.as_path()))
            .expect("reload store")
            .channel_ok_count(&warmed_bridge);
        assert_eq!(count, 16, "no lost update through the single writer");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read tempdir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no leftover temp files");

        // The global slot is already empty: close_global above both joined
        // the writer and emptied the slot, so the other global-slot test
        // starts from a clean state.
    }

    #[test]
    fn warm_bridge_timeout_is_fifteen_seconds() {
        assert_eq!(
            WARM_BRIDGE_TIMEOUT,
            Duration::from_secs(15),
            "per-bridge warm handshake budget must stay 15s (plan H9.3)"
        );
    }
}
