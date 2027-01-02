//! Engine thread, accept loop, and status management.
//!
//! This module contains the core runtime for the Tor SOCKS5 proxy:
//!
//! - [`EngineStatus`]: Internal status enum that maps to the status text protocol.
//! - [`EngineHandle`]: Holds the stop signal, done notification, and thread handle.
//! - [`engine_main`]: Entry point for the dedicated engine thread.
//! - [`accept_loop`]: Same-port SOCKS5 / HTTP CONNECT with bounded concurrency.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::callback::JavaCallback;
#[path = "shutdown/fatal.rs"]
mod fatal;
use anyhow::{Context, Result};
use arti_wrapper::{BootstrapEvent, BootstrapEventCallback, TorTunnel};
use auth::AuthState;
use bridge_line::BridgeLine;
use bridge_store::BridgeStore;
use proxy_config::{AllowedClients, BridgesConfig, PoolOverride};
use resocks5_net::connect::HostPort;
#[cfg(test)]
use resocks5_net::server::IncomingRequest;
use resocks5_net::server::{Reply, ServerError};
use time::OffsetDateTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// Maximum concurrent SOCKS5 connections.
///
/// Each connection may perform network I/O and hold a Tor circuit, so we bound
/// concurrency to avoid resource exhaustion under connection floods.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Pause before retrying after a failed `accept()`. Any accept error is
/// treated as transient: the loop logs it and retries instead of tearing
/// down the whole engine. The sleep also prevents a busy-spin (and a log
/// flood) if the error is persistent.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(500);

/// Keep channel warm-up bounded even when a bridge refresh has produced thousands of TCP-live
/// candidates. The full candidate set remains persisted and is re-probed on later runs; only the
/// best-ranked slice is worth holding open for immediate rotation.
const MAX_WARM_BRIDGES: usize = 16;

/// Keep the startup probe bounded. The complete configured list remains the background
/// discovery pool (the watchdog re-probes it periodically), while only the best bridges
/// known from the persisted health store participate in the latency-sensitive connect path.
const MAX_ACTIVE_BRIDGES: usize = 30;

/// Target size of the actively-warmed rotation pool.
///
/// Distinct from [`MAX_ACTIVE_BRIDGES`] even though they share a value today: that constant
/// bounds how many bridges get *reachability*-probed, this one is how many should end up
/// *channel*-proven. The two used to be conflated in practice -- the only warm attempt ran
/// once at connect time, over a slice of at most [`MAX_WARM_BRIDGES`] candidates, and never
/// again -- so a pool with plenty of reachable bridges could sit at a handful of proven ones
/// indefinitely (observed on a phone: 26 reachable, 3 proven). [`WARM_TOPUP_INTERVAL`] exists
/// to close that gap.
const TARGET_WARM_POOL_SIZE: usize = 30;

/// How many new candidates one top-up round attempts to warm while below [`TARGET_WARM_POOL_SIZE`].
/// Bounds concurrent channel-opens per round; the target is reached over several rounds.
const WARM_TOPUP_BATCH: usize = 10;

/// How many untried candidates a round still attempts once the pool is at
/// [`TARGET_WARM_POOL_SIZE`]. Small, since the goal has shifted from filling the pool to
/// occasionally finding something faster than its current slowest member.
const WARM_REFRESH_BATCH: usize = 2;

/// Cadence for the top-up/refresh round.
///
/// Deliberately its own interval, not [`MAINTENANCE_INTERVAL`] (a much tighter tick)
/// and not `recheck_interval_mins` (a reachability re-probe with its own
/// flood-protection concerns, see `arti-wrapper`'s `build_config` doc). Warming is inherently
/// bounded per round by [`WARM_TOPUP_BATCH`]/[`WARM_REFRESH_BATCH`], so this only controls how
/// quickly the pool fills, not how much load one round can generate.
const WARM_TOPUP_INTERVAL: Duration = Duration::from_secs(2 * 60);

/// Cadence for the background circuit-verify tick -- see `docs/design/real-connectivity-
/// bridge-verification.md`. Deliberately much longer than [`WARM_TOPUP_INTERVAL`]: a full
/// end-to-end check (throwaway client, PT handshake, circuit build, live probe) costs real Tor
/// network resources per bridge, not just a local socket, so it runs against a slow trickle of
/// the already channel-proven pool rather than the whole pool on every round.
const CIRCUIT_VERIFY_INTERVAL: Duration = Duration::from_secs(30 * 60);
/// How many channel-proven bridges one tick checks. Small on purpose -- see
/// [`CIRCUIT_VERIFY_INTERVAL`]'s doc; the whole channel-proven pool is covered gradually over
/// many ticks, oldest/never-verified first (`BridgeStore::needing_circuit_verification`).
const CIRCUIT_VERIFY_BATCH: usize = 2;
/// A bridge verified within this window is not due again yet.
const CIRCUIT_VERIFY_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// Same bootstrap budget as the QR-scan flow (`lib.rs`'s `VERIFY_BRIDGE_BOOTSTRAP_TIMEOUT`) --
/// a cold descriptor fetch for a never-contacted bridge needs real patience regardless of caller.
const CIRCUIT_VERIFY_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(60);
/// Shorter than the QR-scan flow's probe timeout (180s): this tick is a continuous background
/// signal, not a one-shot user-facing action -- a bridge that times out here simply stays "due"
/// and gets tried again next cycle, so there is no need to chase the same worst-case patience a
/// user actively watching a scan result needs.
const CIRCUIT_VERIFY_PROBE_TIMEOUT: Duration = Duration::from_secs(90);

const MAIN_RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Tear down the engine's Tokio runtime, waiting up to `timeout` for in-flight
/// tasks. Blocking tasks parked past the deadline are abandoned (their threads
/// are detached); the caller's thread always returns within `timeout` + epsilon.
fn shutdown_engine_runtime(rt: tokio::runtime::Runtime, timeout: Duration) {
    rt.shutdown_timeout(timeout);
}

#[cfg(test)]
mod shutdown_engine_runtime_tests {
    use super::*;

    /// A `spawn_blocking` task parked forever must not stall the helper: with a
    /// zero timeout, `shutdown_engine_runtime` returns promptly and the parked
    /// worker is only released afterwards, once the runtime is already down.
    #[test]
    fn zero_timeout_returns_despite_blocked_spawn_blocking() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("test runtime");
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (outcome_tx, outcome_rx) = std::sync::mpsc::channel::<()>();
        rt.spawn_blocking(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(30));
            let _ = outcome_tx.send(());
        });
        started_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("spawn_blocking task must start (test-timeout guard)");

        shutdown_engine_runtime(rt, Duration::ZERO);

        // The parked worker thread is still alive; releasing it lets the
        // detached blocking thread finish cleanly instead of leaking a parked
        // receiver forever.
        assert!(release_tx.send(()).is_ok());
        outcome_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("worker must finish after release");
    }
}

/// Engine status, used internally and formatted for the JNI status protocol.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum EngineStatus {
    /// Engine is not running and no error state.
    Off,
    /// Engine is starting, with bootstrap progress percentage (0-100).
    Starting(u8),
    /// Engine is fully operational, listening on the given address.
    On(SocketAddr),
    /// Engine is shutting down.
    Stopping,
    /// Engine encountered an error.
    Error(String),
}

impl std::fmt::Display for EngineStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineStatus::Off => write!(f, "Off"),
            EngineStatus::Starting(pct) => write!(f, "Starting:{}", pct),
            EngineStatus::On(addr) => write!(f, "On:{}", addr),
            EngineStatus::Stopping => write!(f, "Stopping"),
            EngineStatus::Error(msg) => write!(f, "Error:{}", msg),
        }
    }
}

/// Handle to a running engine thread.
///
/// Holds:
/// - A `watch::Sender` to signal shutdown.
/// - A `mpsc::Receiver` to wait for thread termination.
/// - A `JoinHandle` to join the thread (if needed).
///
/// `Debug` is derived because `EngineSlot` (lib.rs) derives it and needs this
/// type to be `Debug` too; all fields implement it.
#[derive(Debug)]
pub(crate) struct EngineHandle {
    pub stop_tx: tokio::sync::watch::Sender<bool>,
    pub done_rx: std::sync::mpsc::Receiver<()>,
    pub thread: std::thread::JoinHandle<()>,
}

/// Everything the engine thread needs to persist and rank bridge
/// reachability across restarts via the shared `bridge-store` crate.
/// Bundled into one struct so threading it through `engine_main`/
/// `engine_async` doesn't push either function over clippy's
/// `too_many_arguments` threshold.
#[derive(Clone)]
pub(crate) struct BridgeHealthContext {
    /// Path to the ktav config file (`tor-socks5.ktav`), used to derive the
    /// sibling `<stem>.alive-bridges.log` health-store path — see
    /// `BridgeStore::resolve_path`.
    pub config_path: Option<PathBuf>,
    /// `max_fails` / `fail_window_mins` / `max_circuit_fails` from the
    /// loaded config, needed by `BridgeStore::note_probe_round`.
    pub bridges_cfg: BridgesConfig,
    /// Resolver policy for hostname-bearing bridge lines.
    pub resolver_policy: bridge_probe::ResolverPolicy,
    pub(crate) stop: Option<tokio::sync::watch::Receiver<bool>>,
}

/// Connection policy shared by the accept loop and each spawned client task.
/// Keeping authentication and destination policy together also prevents the
/// engine entry points from accumulating unrelated boolean arguments.
#[derive(Clone)]
pub(crate) struct ConnectionPolicy {
    pub auth_state: Option<Arc<AuthState>>,
    pub block_onion: bool,
    /// Глобальный ingress-ACL для accept loop (клиентские IP).
    pub allowed_clients: AllowedClients,
    /// Post proxy pools: the global one and the rotation state.
    pub post: PostRouting,
}

/// Final status publication at the end of `engine_main`. Skipped when this
/// thread's generation is no longer current: a newer engine owns the global
/// status. `done_tx.send(())` stays unconditional — the receiver always
/// lives in the ENGINE slot's handle or in an in-flight nativeStop's parker,
/// so it is never orphaned while a consumer could still need it.
fn publish_final_status(generation: u64, status: EngineStatus) {
    let mut current = crate::get_status()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if crate::current_engine_generation() != generation {
        info!(
            generation,
            current = crate::current_engine_generation(),
            "stale engine generation: skipping final status publication for a newer engine"
        );
        return;
    }
    if fatal::is_fatal_status(&current) {
        return;
    }
    *current = status;
}

/// Status writes from nativeStop must not erase a fatal shutdown published for
/// the current engine. A later nativeStart still resets the status to Starting.
pub(crate) fn set_status_preserving_fatal(status: EngineStatus) {
    let mut current = crate::get_status()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !fatal::is_fatal_status(&current) {
        *current = status;
    }
}

/// `engine_async`'s teardown side effects (clear CURRENT_TUNNEL + the
/// active-bridges file). Skipped as a unit when the generation is stale, so
/// a late old engine can never wipe a newer engine's state. The early
/// JVM-attach-failure path in `engine_main` and the mid-flight writes
/// (`Starting(pct)` progress, `On(addr)`, startup `set_active_bridges`,
/// `set_current_tunnel(Some(..))`) stay unguarded on purpose: the ENGINE
/// slot only returns to `Idle` after the old thread was joined (see
/// `EngineSlot`'s invariant doc), so no newer engine can exist while this
/// thread is between those points.
fn clear_shared_state(generation: u64, config_path: Option<&std::path::Path>) {
    if crate::current_engine_generation() != generation {
        info!(
            generation,
            current = crate::current_engine_generation(),
            "stale engine generation: skipping teardown of shared state for a newer engine"
        );
        return;
    }
    set_current_tunnel(None);
    crate::close_active_bridges(config_path, generation);
}

struct ReadinessContext<'a> {
    generation: u64,
    tunnel: &'a TorTunnel,
    listen_addr: SocketAddr,
    config_path: Option<&'a std::path::Path>,
    bridges: &'a [BridgeLine],
    reached_ready: &'a AtomicBool,
    #[cfg(test)]
    install_observer: Option<&'a dyn Fn()>,
}

fn publish_readiness(
    notification_gate: &Mutex<()>,
    readiness: ReadinessContext<'_>,
    emit_ready: impl FnOnce(BootstrapEvent),
) -> Option<watchdog::Registration> {
    bootstrap::publish_ready(
        notification_gate,
        crate::get_status(),
        || crate::current_engine_generation() == readiness.generation,
        || {
            crate::set_active_bridges(readiness.config_path, readiness.bridges);
            set_current_tunnel(Some(readiness.tunnel.clone()));
            #[cfg(test)]
            if let Some(observer) = readiness.install_observer {
                observer();
            }
            watchdog::register()
        },
        || readiness.reached_ready.store(true, Ordering::SeqCst),
        EngineStatus::On(readiness.listen_addr),
        |event| {
            if matches!(event, BootstrapEvent::Ready) {
                emit_ready(event);
            }
        },
    )
}

/// Entry point for the dedicated engine thread.
///
/// This function:
/// 1. Attaches to the JVM for the lifetime of the thread.
/// 2. Creates a Tokio runtime with eight worker threads.
/// 3. Probes bridges for reachability.
/// 4. Bootstraps the Tor client with event callbacks.
/// 5. Binds the SOCKS5 listener.
/// 6. Runs the accept loop until stopped.
/// 7. Cleans up resources (drop tunnel, sleep 500ms).
/// 8. Sends done notification and sets final status.
///
/// All errors are caught and translated to an `Error` status; panics are
/// caught with `catch_unwind` and also translated to an error.
// 8 parameters including `generation` — lifecycle bookkeeping that
// belongs to neither existing struct (same rationale as
// `BridgeHealthContext`'s bundling, which doesn't fit here).
#[allow(clippy::too_many_arguments)]
pub(crate) fn engine_main(
    settings: arti_wrapper::Settings,
    listen_addr: SocketAddr,
    policy: ConnectionPolicy,
    stop_rx: tokio::sync::watch::Receiver<bool>,
    done_tx: std::sync::mpsc::Sender<()>,
    java_callback: Arc<JavaCallback>,
    bridge_health: BridgeHealthContext,
    generation: u64,
) {
    // Sweep stale verification scratch batches once during engine startup.
    if let Some(config) = bridge_health.config_path.as_deref() {
        if let Err(error) = crate::jni_verify::sweep_verification(config) {
            warn!(error = %error, "verification scratch sweep failed");
        }
    }

    let vm = java_callback.vm_arc();
    let _attach = match vm.attach_current_thread() {
        Ok(guard) => guard,
        Err(e) => {
            error!(error = %e, "failed to attach engine thread to JVM");
            set_final_status(EngineStatus::Error(format!("failed to attach to JVM: {e}")));
            let _ = done_tx.send(());
            return;
        }
    };

    // JavaCallback owns the per-run Failed latch; detached Failed delivery
    // claims it too, preventing fatal/bootstrap/catch-all duplicate callbacks.
    let failed_already_emitted = Arc::clone(&java_callback.failed);
    // Cloned out before `java_callback` moves into the async block below —
    // needed here, after `catch_unwind` returns, for the catch-all `emit`
    // calls. Both clones drop before `_attach` regardless (it is the first
    // local declared above), so this doesn't disturb the attach/detach
    // ordering invariant described in the comment on `_attach`.
    let java_callback_outer = Arc::clone(&java_callback);
    let failed_flag_outer = Arc::clone(&failed_already_emitted);

    // Build Tokio runtime with eight worker threads.
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .thread_name("torsocks5-rt")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let msg = format!("failed to create Tokio runtime: {e}");
            error!("{}", msg);
            set_final_status(EngineStatus::Error(msg.clone()));
            java_callback_outer.emit_detached(BootstrapEvent::Failed(msg.clone()), generation);
            let _ = done_tx.send(());
            return;
        }
    };

    // Wrap everything in catch_unwind to prevent panic unwinding. `&rt` is
    // captured; `AssertUnwindSafe` covers the future's owned state.
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        rt.block_on(async move {
            engine_async(
                settings,
                listen_addr,
                policy,
                stop_rx,
                java_callback,
                failed_already_emitted,
                bridge_health,
                generation,
            )
            .await
        })
    }));

    shutdown_engine_runtime(rt, MAIN_RUNTIME_SHUTDOWN_TIMEOUT);

    // Set final status based on result. Any error that reaches here without
    // having already gone through the bootstrap-event `Failed` path (e.g.
    // the bridge-probe-empty error, a listener bind failure, or a panic)
    // still needs to reach the Java `BootstrapCallback` -- without this,
    // `onFailed` is simply never called for those paths and the Kotlin side
    // has no way to learn the engine died.
    let final_status = match result {
        Ok(Ok(())) => EngineStatus::Off,
        Ok(Err(e)) => {
            let msg = format!("{:#}", e);
            error!("engine error: {}", msg);
            if !failed_flag_outer.load(Ordering::SeqCst) {
                java_callback_outer.emit_detached(BootstrapEvent::Failed(msg.clone()), generation);
            }
            EngineStatus::Error(msg)
        }
        Err(panic_info) => {
            let panic_msg = panic_info
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| panic_info.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            error!("engine panic: {}", panic_msg);
            let msg = format!("engine panicked: {}", panic_msg);
            java_callback_outer.emit_detached(BootstrapEvent::Failed(msg.clone()), generation);
            EngineStatus::Error(msg)
        }
    };

    publish_final_status(generation, final_status);

    // Notify the JNI side that we're done
    let _ = done_tx.send(());
}

/// Async engine body, runs inside a Tokio runtime.
// 8 parameters including `generation` — lifecycle bookkeeping that
// belongs to neither existing struct (same rationale as
// `BridgeHealthContext`'s bundling, which doesn't fit here).
#[allow(clippy::too_many_arguments)]
async fn engine_async(
    mut settings: arti_wrapper::Settings,
    listen_addr: SocketAddr,
    policy: ConnectionPolicy,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
    java_callback: Arc<JavaCallback>,
    failed_already_emitted: Arc<AtomicBool>,
    bridge_health: BridgeHealthContext,
    generation: u64,
) -> Result<()> {
    // A start is the one moment we know nothing about the current network:
    // the user may have switched carriers, moved to Wi-Fi, or simply be
    // retrying because the last attempt failed. Cached addresses and provider
    // scores from the previous attempt would be answers to a question about a
    // different network.
    bridge_probe::flush_dns_cache();
    // Deliberately separate from the wipe above: this loads into a store the
    // *live* cache never reads from directly, consulted only once every DoH
    // provider and the in-memory stale fallback have both failed this run.
    // Carrying it across a network change cannot shadow a fresh answer --
    // it can only provide one where a cold start would otherwise have none.
    // Blocking file read (incl. reader-side temp sweep) — must not run on an
    // async worker (TS19-01); same off-worker rule as every other store load.
    bridge_probe::load_persisted_dns_cache_async(&dns_cache_path(
        bridge_health.config_path.as_deref(),
    ))
    .await;

    // Create a shared callback that updates status AND emits to Java
    // Set once `engine_async` itself has declared the engine On (see the explicit
    // `set_final_status(EngineStatus::On(..))` below `verify_live_circuit`'s success), and
    // checked by `bootstrap::event_sink` to suppress any later `Progress` event.
    //
    // Without this, a real, sustained bug follows: `forward_bootstrap_events`'s subscription
    // is documented to stop delivering once "ready" fires, but that stream and our own
    // On-transition are driven by two different readiness notions -- arti's own
    // `bootstrap_status().ready_for_traffic()` heuristic, vs. this app's `verify_live_circuit`
    // probe -- and the two do not always agree on the same instant. When they don't, the
    // subscription can still be alive, still watching arti's *own* routine periodic
    // directory/cert refresh (harmless, and logged as "Attempted to bootstrap twice;
    // ignoring" -- ordinary Tor client maintenance, not a reconnect), and it keeps forwarding
    // every one of those refreshes as a fresh `Progress` event indefinitely. Each one used to
    // call `set_final_status(EngineStatus::Starting(pct))`, permanently regressing a fully
    // working connection's status back to "Connecting..." -- confirmed on-device via
    // `nativeGetStatus() == "Starting:100"` while circuits were actively carrying live
    // traffic. Once On, no further Progress is real news for the user; the connection does
    // not depend on arti's internal directory-freshness bookkeeping fluctuating.
    // The notification gate serializes progress and readiness from commit through Java emission.
    let notification_gate = Arc::new(Mutex::new(()));
    let ready_gate = Arc::clone(&notification_gate);
    let reached_ready = Arc::new(AtomicBool::new(false));

    // Bootstrap progress commits through the same status mutex as terminal lifecycle states.
    // Keep the generation check and monotonic Starting transition inside that critical section;
    // callbacks admitted before a stop/readiness transition must not publish afterwards.
    let status_generation = generation;
    let callback = bootstrap::event_sink(
        Arc::clone(&notification_gate),
        Arc::clone(&reached_ready),
        Arc::clone(&failed_already_emitted),
        move |status| {
            let EngineStatus::Starting(next) = status else {
                return false;
            };
            bootstrap::commit_progress(
                crate::get_status(),
                || crate::current_engine_generation() == status_generation,
                next,
            )
        },
        {
            let java = Arc::clone(&java_callback);
            move |event| java.emit(event)
        },
    );

    // Weak: the handler outlives this run and must not keep the callback alive.
    let java = Arc::downgrade(&java_callback);
    let failed = Arc::clone(&failed_already_emitted);
    let fatal_status = crate::get_status();
    let fatal_slot = crate::get_engine();
    arti_wrapper::set_fatal_shutdown_handler(move || {
        let Some(java) = java.upgrade() else { return };
        let failed = Arc::clone(&failed);
        let java_callback = Arc::clone(&java);
        if let Err(error) = std::thread::Builder::new()
            .name("torsocks5-callback".into())
            .spawn(move || {
                fatal::handle_fatal_shutdown(
                    fatal_status,
                    fatal_slot,
                    &failed,
                    generation,
                    crate::current_engine_generation,
                    move |event| java_callback.emit(event),
                );
            })
        {
            warn!(error = %error, "failed to spawn fatal callback thread");
        }
    });

    // Full, pristine set of configured bridges -- captured before the probe below narrows
    // `settings.bridges` down to just the ones alive at bootstrap time (see the reassignment
    // a few lines down). `stall_watchdog`'s periodic re-probe (docs/plans/circuit-speed-plan.md's
    // Tier 1) needs the *original* list: a bridge dead at bootstrap can come back later, and
    // that is exactly the information the persisted ranking should pick up for the next
    // connect.
    let configured: Arc<[BridgeLine]> = Arc::from(std::mem::take(&mut settings.bridges));
    let all_configured_bridges = Arc::clone(&configured);

    // Probe bridges for reachability (5s timeout per bridge), but only when bridges were
    // actually configured -- a direct connection (no bridges/PT at all) has nothing to probe,
    // and skipping this block entirely (rather than probing an empty list) matters: probing
    // zero bridges trivially returns zero alive ones, and the "alive.is_empty()" check below
    // would then reject a direct connection outright, even though "no bridges configured" was
    // the user's intent, not a reachability failure.
    //
    // Never with a pre proxy: these probes (and the rescue fetch below) are the engine's own
    // connections to bridges, outside the Tor client and so outside the proxy. The bridges go
    // to Tor as configured, and only Tor, through the proxy, tells whether they work.
    if !configured.is_empty() && engine_connects_to_bridges(settings.pre_endpoint.as_ref()) {
        // Cancellable: without this select!, a stop signal received while probing (which can
        // itself take up to 5s per bridge) is not observed until the accept-loop select!
        // further down, which is never reached if bridges never come up -- nativeStop would
        // then block for its full 10s timeout instead of returning immediately.
        let preferred = preferred_transport_bridges_shared(&configured, &bridge_health);
        let Ok(active_probe_bridges) = crate::jni_verify::cancel::cancellable(
            stop_rx.clone(),
            select_active_probe_bridges_async(preferred, &bridge_health),
        )
        .await
        else {
            return Ok(());
        };
        let probing_all_configured = active_probe_bridges.len() == configured.len();
        info!(
            count = active_probe_bridges.len(),
            configured = configured.len(),
            "probing active bridge pool for reachability"
        );
        let mut round = tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                info!("received stop signal while probing bridges");
                return Ok(());
            }
            round = probe_configured(active_probe_bridges.clone(), Duration::from_secs(5), &bridge_health) => round?,
        };
        let active_probe_count = active_probe_bridges.len();
        let active_probe_bridges: Arc<[BridgeLine]> = Arc::from(active_probe_bridges);

        if crate::jni_verify::cancel::cancellable(
            stop_rx.clone(),
            persist_and_rank_probe_async(active_probe_bridges, &mut round, &bridge_health),
        )
        .await
        .is_err()
        {
            return Ok(());
        }
        let mut alive = std::mem::take(&mut round.alive);

        // A stale health store must not make a new installation unusable. If none of the
        // ranked active candidates responds, probe the complete background pool once as a
        // deliberate fallback and persist that round. The common path never waits on all
        // thousands of imported bridges.
        if alive.is_empty() && !probing_all_configured {
            info!(
                active = active_probe_count,
                configured = configured.len(),
                "active bridge pool was unreachable; probing full background pool as fallback"
            );
            round = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    info!("received stop signal while probing bridge fallback pool");
                    return Ok(());
                }
                round = probe_configured(configured.to_vec(), Duration::from_secs(5), &bridge_health) => round?,
            };
            if crate::jni_verify::cancel::cancellable(
                stop_rx.clone(),
                persist_and_rank_probe_async(Arc::clone(&configured), &mut round, &bridge_health),
            )
            .await
            .is_err()
            {
                return Ok(());
            }
            alive = std::mem::take(&mut round.alive);
        }

        if alive.is_empty() {
            match cold_start_rescue_fetch(&bridge_health, &mut stop_rx).await {
                ColdStartRescue::Alive(found) => alive = found,
                ColdStartRescue::StopRequested => {
                    info!("received stop signal during cold-start rescue fetch");
                    return Ok(());
                }
            }
        }

        if alive.is_empty() {
            return Err(anyhow::anyhow!(
                "no reachable bridge responded to a TCP probe within 5s (configured bridges)"
            ));
        }

        info!(
            alive = alive.len(),
            total = configured.len(),
            "bridge probe complete"
        );

        // Rebuild settings with only reachable bridges (fastest first)
        settings.bridges = alive.into_iter().map(|(bridge, _)| bridge).collect();
    } else {
        settings.bridges = configured.to_vec();
    }

    // Bootstrap Tor with event notifications. The helper keeps the tunnel
    // alive for the stall watchdog while waiting and tears it down on stop or
    // timeout so the next retry starts with a fresh Arti client.
    // A TCP probe only proves that a socket can be opened; DPI can still kill
    // the subsequent obfs4/PT/TLS handshake. Try the latency-ranked active
    // slice first, but if Arti cannot bootstrap that slice within a bounded
    // attempt, retry with the complete background pool.
    let active_settings = settings.clone();
    let has_full_pool_fallback = all_configured_bridges.len() > active_settings.bridges.len();
    let (tunnel, bootstrap_bridges) = match bootstrap_tunnel_attempt(
        active_settings.clone(),
        &mut stop_rx,
        callback.clone(),
    )
    .await
    {
        Ok(Some(tunnel)) => (tunnel, active_settings.bridges.clone()),
        Ok(None) => return Ok(()),
        Err(active_error) if has_full_pool_fallback => {
            info!(
                active = active_settings.bridges.len(),
                configured = all_configured_bridges.len(),
                error = %active_error,
                "active bridge bootstrap failed; retrying with full background pool"
            );
            callback(BootstrapEvent::Blocked(
                "active bridge slice failed; retrying the full background pool".to_owned(),
            ));
            let mut fallback_settings = active_settings.clone();
            fallback_settings.bridges = all_configured_bridges.to_vec();
            match bootstrap_tunnel_attempt(fallback_settings, &mut stop_rx, callback.clone()).await
            {
                Ok(Some(tunnel)) => (tunnel, all_configured_bridges.to_vec()),
                Ok(None) => return Ok(()),
                Err(full_error) => {
                    return Err(full_error).context(format!(
                        "failed to bootstrap Tor with active slice ({active_error:#}) and full bridge pool"
                    ));
                }
            }
        }
        Err(error) => return Err(error).context("failed to bootstrap Tor"),
    };
    settings.bridges = bootstrap_bridges;
    // Deliberately no pool widening when this fails: a preferred transport that
    // cannot carry traffic should be visible as such, not silently papered over
    // by falling back to the other one. Switching transports stays a user
    // decision, made with the failure in front of them.
    info!("Tor bootstrap completed; verifying live circuit");
    if !verify_live_circuit(&tunnel, &mut stop_rx, &callback).await? {
        // A stop signal won the select while the live probe was in flight. The
        // caller owns the tunnel and will drop it as this function returns.
        return Ok(());
    }
    info!("live Tor circuit verified");

    // Bind the listener and advertise readiness as soon as the end-to-end Tor circuit is
    // verified. Channel warm-up is useful for rotation, but it is a background optimization:
    // holding the UI in Connecting while dead candidates consume their 20s timeouts makes a
    // working tunnel look broken and delays clients unnecessarily.
    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("failed to bind SOCKS5 listener to {}", listen_addr))?;

    let actual_addr = listener
        .local_addr()
        .context("failed to get listener address")?;

    info!(listen_addr = %actual_addr, "SOCKS5 proxy is listening");

    let Some(watchdog_link) = publish_readiness(
        &ready_gate,
        ReadinessContext {
            generation,
            tunnel: &tunnel,
            listen_addr: actual_addr,
            config_path: bridge_health.config_path.as_deref(),
            bridges: &settings.bridges,
            reached_ready: &reached_ready,
            #[cfg(test)]
            install_observer: None,
        },
        |event| java_callback.emit_detached(event, generation),
    ) else {
        clear_shared_state(generation, bridge_health.config_path.as_deref());
        return Ok(());
    };

    // A TorClient created with `create_unbootstrapped` is not in Arti's `running` state yet;
    // `TorTunnel::warm_bridge` consequently must run after bootstrap. Start it only after the
    // real circuit and listener are ready, and persist successful channels for the next start.
    // Not with a pre proxy: the warm-up's outcome feeds the bridge-health store, which holds
    // what was measured without a proxy, and a pre route's observations stay out of it.
    if engine_connects_to_bridges(settings.pre_endpoint.as_ref()) {
        let warm_bridges = settings.bridges.clone();
        let warm_health = bridge_health.clone();
        let warm_tunnel = tunnel.clone();
        let configured_count = all_configured_bridges.len();
        let mut warm_stop_rx = stop_rx.clone();
        info!(
            active = warm_bridges.len().min(MAX_WARM_BRIDGES),
            completed = 0,
            successful = 0,
            failed = 0,
            "parallel bridge warm-up started in background"
        );
        tokio::spawn(async move {
            let epoch = rotation::WARM_GATE.epoch();
            let pool = tokio::select! {
                biased;
                _ = warm_stop_rx.changed() => {
                    info!("received stop signal while warming bridges");
                    return;
                }
                pool = warm_bridge_pool(warm_tunnel, warm_bridges) => pool,
            };
            persist_warm_results_async(&pool, &warm_health).await;
            if let Some((fastest, latency)) = pool.warmed.first() {
                info!(
                    bridge = %fastest.addr,
                    latency_ms = latency.as_millis() as u64,
                    "selected fastest warmed bridge for rotation"
                );
            }
            for (rank, (bridge, latency)) in pool.warmed.iter().enumerate().skip(1) {
                debug!(
                    rank = rank + 1,
                    bridge = %bridge.addr,
                    latency_ms = latency.as_millis() as u64,
                    "kept warmed bridge as rotation fallback"
                );
            }
            if !pool.warmed.is_empty() {
                // Narrow the published set once channels have actually been opened:
                // now we know which bridges carry, not merely which bootstrapped.
                let warmed: Vec<BridgeLine> = pool
                    .warmed
                    .iter()
                    .map(|(bridge, _)| bridge.clone())
                    .collect();
                rotation::WARM_GATE.publish_if_current(epoch, || {
                    crate::set_active_bridges(warm_health.config_path.as_deref(), &warmed)
                });
            }
            info!(
                warmed = pool.warmed.len(),
                retired = pool.retired.len(),
                configured = configured_count,
                "parallel bridge warm pool ready for rotation"
            );
        });
    }

    // Stall watchdog: a real network interruption (Wi-Fi handoff, carrier
    // switch, a guard going stale) can leave arti's guard/circuit managers
    // stuck retrying a dead set with nothing to notice and force a reset --
    // arti has no automatic "rebuild everything" trigger of its own. Runs
    // for the lifetime of this connection; cancelled by the same stop
    // signal as the accept loop below.
    //
    // Its rotation pool starts empty rather than seeded with an unconfirmed guess: the
    // background warm-up above is already independently warming a first slice, and the
    // watchdog's own top-up round (see WARM_TOPUP_INTERVAL) fills the pool with real,
    // measured warm latencies within its first couple of ticks. A confirmed-empty pool
    // already falls back to the full configured list if a stall forces a rebuild before
    // that happens, so there is nothing to lose by not guessing here.
    let (reset_tx, reset_rx) = tokio::sync::watch::channel(0u64);
    tokio::spawn(watchdog::run(
        tunnel.clone(),
        stop_rx.clone(),
        watchdog_link,
        reset_tx,
    ));
    tokio::spawn(stall_watchdog(
        tunnel.clone(),
        reset_rx,
        stop_rx.clone(),
        all_configured_bridges,
        bridge_health.clone(),
        settings.pt_binary.clone(),
    ));

    // Quarantined post proxies are re-checked in the background so a revived
    // one returns to rotation. Only when a post pool can apply to a connection:
    // an idle ticker would wake a phone for nothing.
    let post_prober = policy.post.pools.clone().map(|pools| {
        let cancel = CancellationToken::new();
        let task = arti_wrapper::spawn_post_prober(
            pools,
            || async { get_current_tunnel() },
            cancel.clone(),
        );
        (cancel, task)
    });
    let egress = RoutedTor::new(tunnel.clone(), policy.post.clone());

    // Create semaphore for concurrency limiting
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    // Run accept loop until stopped. An accept-loop failure is recorded but
    // still falls through to the teardown below — skipping the tunnel drop
    // and the 500ms grace would leave arti's exclusive state-dir lock held
    // and break the next start.
    let accept_result = tokio::select! {
        biased;
        _ = stop_rx.changed() => {
            info!("received stop signal");
            Ok(())
        }
        res = accept_loop(&listener, egress, permits, policy) => {
            if let Err(e) = res {
                error!(error = %e, "accept loop exited with error");
                Err(e.context("accept loop failed"))
            } else {
                Ok(())
            }
        }
    };

    // The prober holds tunnel clones while it probes: stop it before the teardown.
    if let Some((cancel, task)) = post_prober {
        cancel.cancel();
        let _ = task.await;
    }

    // Teardown: drop tunnel, then sleep 500ms to release state-dir lock.
    // Clearing the shared handle *before* dropping the local one matters: a
    // clone left behind in CURRENT_TUNNEL would keep the tunnel alive and
    // could let a concurrent nativeRefreshBridges call reach it mid-teardown.
    clear_shared_state(generation, bridge_health.config_path.as_deref());
    info!("shutting down Tor client");
    drop(tunnel);
    tokio::time::sleep(Duration::from_millis(500)).await;

    info!("engine shutdown complete");
    accept_result
}

/// Give one active bridge slice enough time to make a real PT/TLS attempt,
/// then let the caller retry with the complete background pool. Without this
/// bound `wait_bootstrapped()` can keep retrying a dead set forever while the
/// UI remains in Connecting.
// A cold Android start may need several descriptor/consensus retries over a
// high-latency obfs4 channel.  The old 75s ceiling expired after the first
// usable channel had already been established, before the consensus could be
// downloaded.  Keep a finite upper bound, but make it long enough for a cold
// cache miss; the stall watchdog still resets genuinely idle channels.
const BOOTSTRAP_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(300);

#[path = "engine_bootstrap.rs"]
mod bootstrap;
#[path = "engine_bridges.rs"]
mod bridges;
#[path = "engine_egress.rs"]
mod egress;
#[path = "handoff.rs"]
mod handoff;
#[path = "relay/mod.rs"]
mod relay;
#[path = "rotation/mod.rs"]
mod rotation;
#[path = "engine_source_filter.rs"]
mod source_filter;
#[path = "session/verify.rs"]
mod verify;
use verify::AuthStateVerifier;

#[path = "watchdog/mod.rs"]
pub(crate) mod watchdog;

#[path = "engine_origins.rs"]
mod origins;
pub(crate) use origins::{mark_downloads, probe_configured, probe_while};

use bootstrap::*;
pub(crate) use bootstrap::{LIVE_PROBE_PORT, LIVE_PROBE_TARGET};
use bridges::*;
pub(crate) use bridges::{
    bridge_store_path, bridge_store_write_lock, get_current_tunnel, persist_and_rank_probe,
    take_auto_fetched_bridges, take_auto_fetched_bridges_for_path, take_pruned_bridges,
    take_pruned_bridges_for_path,
};
pub(crate) use egress::PostRouting;
use egress::RoutedTor;
pub(crate) use handoff::remember_config_path;
pub(crate) use source_filter::filter_fetch_sources;

#[cfg(test)]
#[path = "tests/engine_tests.rs"]
mod engine_tests;

#[cfg(test)]
#[path = "tests/engine_lifecycle_tests.rs"]
mod lifecycle_tests;

#[cfg(test)]
#[path = "tests/engine_pre_tests.rs"]
mod pre_tests;

#[cfg(test)]
#[path = "tests/engine_source_filter_tests.rs"]
mod source_filter_tests;

#[cfg(test)]
#[path = "tests/engine_isolation_tests.rs"]
mod isolation_tests;

#[cfg(test)]
#[path = "tests/session/auth_peer_tests.rs"]
mod session_auth_peer_tests;

#[cfg(test)]
#[path = "tests/session/pipeline_flush_tests.rs"]
mod session_pipeline_flush_tests;

#[cfg(test)]
#[path = "tests/rotation/mod.rs"]
mod rotation_tests;
