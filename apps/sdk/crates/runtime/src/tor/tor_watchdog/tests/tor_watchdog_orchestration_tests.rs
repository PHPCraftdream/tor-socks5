//! H19.3 orchestration tests for the stale-channel watchdog loop
//! ([`spawn_tor_watchdog`]): the per-tick status publication on the
//! `tokio::sync::watch` channel, and the rebuild cooldown — a failure that
//! performs a heal must not re-trigger on the immediately following ticks,
//! while after the cooldown expires the next qualifying tick acts again.
//!
//! These tests run on tokio's paused clock (virtual `check_interval` ticks,
//! no wall-clock waiting) against a real `TorTunnel` that never bootstraps:
//! its `terminate_all_channels` fails (no live `ChanMgr`), which surfaces as
//! `HealOutcome::TerminateFailed` — the observable "action" per tick. All
//! assertions read the status watch channel and the handle's health
//! counters; no logs are parsed.

use super::runtime::*;
use super::*;
use std::sync::Once;

/// Install rustls's process-wide `CryptoProvider` once (same rationale as
/// `tor_watchdog_tests::ensure_crypto_provider`: a fresh empty `state_dir`
/// reaches arti's directory-manager setup).
fn ensure_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// A real handle over an unbootstrapped tunnel (synchronous, no I/O) plus a
/// seeded health store naming one proven-alive bridge, so trigger condition
/// 3 (`alive > 0`) holds on every tick.
fn handle_with_seeded_alive_bridge(dir: &tempfile::TempDir, config_path: &Path) -> TorHandle {
    ensure_crypto_provider();
    let bridge: BridgeLine = "192.0.2.41:443 5555555555555555555555555555555555555555"
        .parse()
        .expect("valid bridge line");
    let mut store =
        BridgeStore::load(bridge_store::BridgeStore::resolve_path(config_path)).expect("load");
    store.note_probe_round(
        std::slice::from_ref(&bridge),
        &[(bridge.clone(), std::time::Duration::from_millis(1))],
        time::OffsetDateTime::now_utc(),
        std::time::Duration::ZERO,
        u32::MAX,
        u32::MAX,
    );
    store.save().expect("seed alive bridge");
    assert_eq!(store.alive_count(), 1, "seeded bridge must be proven alive");

    let settings = arti_wrapper::Settings {
        state_dir: Some(dir.path().join("arti-state")),
        ..Default::default()
    };
    let tor = TorTunnel::create_unbootstrapped_with(settings.clone())
        .expect("synchronous, no-I/O construction");
    TorHandle::new_with_settings(tor, &settings)
}

/// Await status publications until `predicate` holds on the latest snapshot,
/// bounded so a regression cannot hang the test (each wake is one tick).
async fn wait_for(
    run: &mut WatchdogRun,
    predicate: impl Fn(&WatchdogStatus) -> bool,
) -> WatchdogStatus {
    for _ in 0..50 {
        run.status.changed().await.expect("status sender alive");
        let snapshot = run.status.borrow().clone();
        if predicate(&snapshot) {
            return snapshot;
        }
    }
    panic!("watchdog status never reached the expected state");
}

/// Record enough connect attempts since the previous tick for trigger
/// condition 2 (`MIN_ATTEMPTS_TO_TRIGGER`) to hold.
fn record_three_attempts(handle: &TorHandle) {
    for _ in 0..MIN_ATTEMPTS_TO_TRIGGER {
        handle.health().record_attempt();
    }
}

/// H19.3 (status through `watch`): every loop tick publishes a snapshot on
/// the `WatchdogRun::status` watch channel; with the trigger conditions
/// unsatisfied (no attempts recorded) the loop only bumps `checks_started`
/// and never acts, all without any real time passing (paused clock).
///
/// ROLLBACK THAT FAILS THIS: removing the per-tick `status_tx` publication
/// (or the whole `checks_started` counter) leaves the channel quiescent and
/// `changed()` never resolves; a regression that heals on every tick without
/// attempts makes `last_heal` non-`None` here.
#[tokio::test(start_paused = true)]
async fn watchdog_publishes_one_status_snapshot_per_tick() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("proxy.ktav");
    let handle = handle_with_seeded_alive_bridge(&dir, &config_path);
    let token = CancellationToken::new();
    let watchdog_cfg = WatchdogConfig {
        check_interval_secs: 1,
        ..Default::default()
    };
    // The config file is never read: condition 2 (fresh attempts) never
    // holds, so the loop exits at condition 2 before any file access.
    let mut run = spawn_tor_watchdog(handle.clone(), config_path, watchdog_cfg, token.clone())
        .expect("enabled config must arm the watchdog");

    for expected in 1..=4u64 {
        run.status.changed().await.expect("status sender alive");
        let snapshot = run.status.borrow().clone();
        assert_eq!(snapshot.checks_started, expected, "one publish per tick");
        assert_eq!(snapshot.consecutive_failures, 0);
        assert_eq!(snapshot.last_heal, None);
    }

    token.cancel();
    run.join.await.expect("watchdog joins after cancel");
}

/// H19.3 (cooldown): the first tick with all trigger conditions holding
/// performs exactly one heal (failed on the unbootstrapped client); the
/// immediately following qualifying ticks — attempts still flowing, bridge
/// still alive — must NOT re-trigger while the cooldown lasts (exactly one
/// action total), and after the cooldown expires the next qualifying tick
/// acts again (`consecutive_failures` moves to 2).
///
/// ROLLBACK THAT FAILS THIS: losing the `last_rebuild` cooldown gate makes
/// every qualifying tick heal again (`consecutive_failures` reaches 2+ on
/// the second tick instead of staying 1); skipping the counter bump on a
/// performed heal keeps it at 1 forever and the expiry leg fails.
#[tokio::test(start_paused = true)]
async fn cooldown_suppresses_repeat_heals_until_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("proxy.ktav");
    let handle = handle_with_seeded_alive_bridge(&dir, &config_path);
    let token = CancellationToken::new();
    let watchdog_cfg = WatchdogConfig {
        check_interval_secs: 1,
        stale_after_secs: 0,
        rebuild_cooldown_secs: 60,
        ..Default::default()
    };
    let mut run = spawn_tor_watchdog(
        handle.clone(),
        config_path.clone(),
        watchdog_cfg,
        token.clone(),
    )
    .expect("enabled config must arm the watchdog");

    // First tick: stale (0 s window), 3 fresh attempts, bridge alive, no
    // classified failures (signature gate passes), no cooldown yet — the
    // heal runs and fails to terminate the dormant client's channels.
    // Start the loop first (its `prev_attempts` baseline is snapshotted on
    // the task's first poll, not at spawn), THEN record attempts so the
    // next tick sees a fresh >= MIN_ATTEMPTS_TO_TRIGGER delta.
    let _first_tick = wait_for(&mut run, |s| s.checks_started >= 1).await;
    record_three_attempts(&handle);
    let snapshot = wait_for(&mut run, |s| s.last_heal.is_some()).await;
    assert_eq!(
        snapshot.consecutive_failures, 1,
        "the failed heal must bump the consecutive-failure counter"
    );
    assert!(matches!(
        snapshot.last_heal,
        Some(HealOutcome::TerminateFailed(_)) | Some(HealOutcome::StillUnhealthy)
    ));

    // Inside the cooldown: more fully-qualifying ticks must not act. Ticks
    // publish `checks_started` without touching the heal state, so the
    // heal-related fields stay frozen at their post-heal values.
    let mut checks = snapshot.checks_started;
    for _ in 0..3 {
        record_three_attempts(&handle);
        let snapshot = wait_for(&mut run, |s| s.checks_started > checks).await;
        checks = snapshot.checks_started;
        assert_eq!(
            snapshot.consecutive_failures, 1,
            "cooldown must suppress repeat heals"
        );
        assert!(matches!(
            snapshot.last_heal,
            Some(HealOutcome::TerminateFailed(_)) | Some(HealOutcome::StillUnhealthy)
        ));
    }

    tokio::time::advance(Duration::from_secs(60)).await;
    record_three_attempts(&handle);
    let snapshot = wait_for(&mut run, |s| s.consecutive_failures >= 2).await;
    assert_eq!(
        snapshot.consecutive_failures, 2,
        "after cooldown expiry the next qualifying tick must act again"
    );

    token.cancel();
    run.join.await.expect("watchdog joins after cancel");
}

/// A window whose failures are all `NoPath`/`NoExit` is declined by the
/// signature gate on every tick: those failures are not a stale-channel
/// condition, so channels are never terminated. A `TorNetworkTimeout`-only
/// window IS the stale-channel signature and must still heal.
#[tokio::test(start_paused = true)]
async fn only_no_path_failures_never_terminate_channels_but_net_timeout_heals() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("proxy.ktav");
    let handle = handle_with_seeded_alive_bridge(&dir, &config_path);
    let token = CancellationToken::new();
    let watchdog_cfg = WatchdogConfig {
        check_interval_secs: 1,
        stale_after_secs: 0,
        rebuild_cooldown_secs: 60,
        ..Default::default()
    };
    let mut run = spawn_tor_watchdog(handle.clone(), config_path, watchdog_cfg, token.clone())
        .expect("enabled config must arm the watchdog");

    let mut checks = wait_for(&mut run, |s| s.checks_started >= 1)
        .await
        .checks_started;

    for _ in 0..5 {
        record_three_attempts(&handle);
        for _ in 0..3 {
            handle.health().record_no_path();
        }
        let snapshot = wait_for(&mut run, |s| s.checks_started > checks).await;
        checks = snapshot.checks_started;
        assert!(
            snapshot.last_heal.is_none(),
            "a NoPath-only window must not terminate channels"
        );
        assert_eq!(snapshot.consecutive_failures, 0);
    }

    record_three_attempts(&handle);
    for _ in 0..3 {
        handle.health().record_net_timeout();
    }
    let snapshot = wait_for(&mut run, |s| s.last_heal.is_some()).await;
    assert!(
        matches!(snapshot.last_heal, Some(HealOutcome::TerminateFailed(_))),
        "a TorNetworkTimeout-dominated window must still attempt the heal"
    );

    token.cancel();
    run.join.await.expect("watchdog joins after cancel");
}

/// A window whose failures are all post-proxy (`PostSocks*`/`PostHttp*`) is
/// declined by the signature gate on every tick: those failures happen after
/// Tor carried the traffic, so terminating channels cannot fix them.
#[tokio::test(start_paused = true)]
async fn only_post_proxy_failures_never_terminate_channels() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("proxy.ktav");
    let handle = handle_with_seeded_alive_bridge(&dir, &config_path);
    let token = CancellationToken::new();
    let watchdog_cfg = WatchdogConfig {
        check_interval_secs: 1,
        stale_after_secs: 0,
        rebuild_cooldown_secs: 60,
        ..Default::default()
    };
    let mut run = spawn_tor_watchdog(handle.clone(), config_path, watchdog_cfg, token.clone())
        .expect("enabled config must arm the watchdog");

    let mut checks = wait_for(&mut run, |s| s.checks_started >= 1)
        .await
        .checks_started;

    for _ in 0..5 {
        record_three_attempts(&handle);
        for _ in 0..3 {
            handle.health().record_post_proxy();
        }
        let snapshot = wait_for(&mut run, |s| s.checks_started > checks).await;
        checks = snapshot.checks_started;
        assert!(
            snapshot.last_heal.is_none(),
            "a post-proxy-only window must not terminate channels"
        );
        assert_eq!(snapshot.consecutive_failures, 0);
    }

    token.cancel();
    run.join.await.expect("watchdog joins after cancel");
}

/// A persistent `RemoteNetworkTimeout`-dominated ("total outage") window is
/// declined by the signature gate on the first tick, but a second consecutive
/// declined tick overrides the gate and heals anyway — the outage is proven,
/// so waiting longer helps nothing.
#[tokio::test(start_paused = true)]
async fn total_outage_still_overrides_after_gated_ticks() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("proxy.ktav");
    let handle = handle_with_seeded_alive_bridge(&dir, &config_path);
    let token = CancellationToken::new();
    let watchdog_cfg = WatchdogConfig {
        check_interval_secs: 1,
        stale_after_secs: 0,
        rebuild_cooldown_secs: 60,
        ..Default::default()
    };
    let mut run = spawn_tor_watchdog(handle.clone(), config_path, watchdog_cfg, token.clone())
        .expect("enabled config must arm the watchdog");

    let checks = wait_for(&mut run, |s| s.checks_started >= 1)
        .await
        .checks_started;

    // Tick 1: the gate declines the Tor-side failure window; one gated tick
    // is not yet enough to override.
    record_three_attempts(&handle);
    for _ in 0..3 {
        handle.health().record_remote_timeout();
    }
    let snapshot = wait_for(&mut run, |s| s.checks_started > checks).await;
    assert!(
        snapshot.last_heal.is_none(),
        "a single gated tick must not terminate channels"
    );

    // Tick 2: the second consecutive gated tick arms the total-outage
    // override and the heal runs.
    record_three_attempts(&handle);
    for _ in 0..3 {
        handle.health().record_remote_timeout();
    }
    let snapshot = wait_for(&mut run, |s| s.last_heal.is_some()).await;
    assert_eq!(
        snapshot.consecutive_failures, 1,
        "the override heal failure must bump the consecutive-failure counter"
    );

    token.cancel();
    run.join.await.expect("watchdog joins after cancel");
}

/// An `Unverified` heal is not recovery: with no successful connect arriving
/// after it, the next eligible tick counts it as a failed heal, and once the
/// consecutive-failure threshold is crossed the cooldown stretches from 60 s
/// to the 30-minute floor. A fresh successful connect clears the counter.
#[tokio::test(start_paused = true)]
async fn unverified_heals_without_success_engage_extended_cooldown() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("proxy.ktav");
    let handle = handle_with_seeded_alive_bridge(&dir, &config_path);
    handle
        .health()
        .force_unverified_heal
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let token = CancellationToken::new();
    let watchdog_cfg = WatchdogConfig {
        check_interval_secs: 1,
        stale_after_secs: 0,
        rebuild_cooldown_secs: 60,
        ..Default::default()
    };
    let mut run = spawn_tor_watchdog(handle.clone(), config_path, watchdog_cfg, token.clone())
        .expect("enabled config must arm the watchdog");

    wait_for(&mut run, |s| s.checks_started >= 1).await;

    // First heal: Unverified does not count as a failure yet — it settles on
    // the next eligible tick only if no success arrives.
    record_three_attempts(&handle);
    let snapshot = wait_for(&mut run, |s| s.last_heal == Some(HealOutcome::Unverified)).await;
    assert_eq!(snapshot.consecutive_failures, 0);

    // Cooldown #1 (60 s): the pending unverified heal settles as failure 1.
    tokio::time::advance(Duration::from_secs(60)).await;
    record_three_attempts(&handle);
    let snapshot = wait_for(&mut run, |s| s.consecutive_failures >= 1).await;
    assert_eq!(snapshot.consecutive_failures, 1);

    // Cooldown #2 (60 s): failure 2.
    tokio::time::advance(Duration::from_secs(60)).await;
    record_three_attempts(&handle);
    let snapshot = wait_for(&mut run, |s| s.consecutive_failures >= 2).await;
    assert_eq!(snapshot.consecutive_failures, 2);

    // Cooldown #3 (60 s): failure 3 — the extended cooldown engages.
    tokio::time::advance(Duration::from_secs(60)).await;
    record_three_attempts(&handle);
    let snapshot = wait_for(&mut run, |s| s.consecutive_failures >= 3).await;
    assert_eq!(snapshot.consecutive_failures, 3);
    let mut checks = snapshot.checks_started;

    // Inside the extended cooldown nothing is healed or settled. The ticker
    // skips missed ticks, so a tick may fire before the attempts are
    // recorded: waiting for later publications covers both orders.
    tokio::time::advance(Duration::from_secs(1700)).await;
    record_three_attempts(&handle);
    let snapshot = wait_for(&mut run, |s| s.checks_started >= checks + 2).await;
    assert_eq!(snapshot.consecutive_failures, 3);
    checks = snapshot.checks_started;

    // Past the 1800 s floor heal #4 runs; a publication after the one that
    // took the attempts means that iteration is complete.
    tokio::time::advance(Duration::from_secs(101)).await;
    record_three_attempts(&handle);
    wait_for(&mut run, |s| s.checks_started >= checks + 3).await;

    // One more full extended cooldown after heal #4 counts it as failure 4.
    tokio::time::advance(Duration::from_secs(1800)).await;
    record_three_attempts(&handle);
    let snapshot = wait_for(&mut run, |s| s.consecutive_failures >= 4).await;
    assert_eq!(snapshot.consecutive_failures, 4);

    // Actual evidence of recovery clears the backoff counter.
    handle.health().record_success();
    wait_for(&mut run, |s| s.consecutive_failures == 0).await;

    token.cancel();
    run.join.await.expect("watchdog joins after cancel");
}

#[tokio::test(start_paused = true)]
async fn cancellation_joins_watchdog_during_pending_pre_readiness() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let handle = handle_with_seeded_alive_bridge(&dir, &path);
    handle.set_active_bridges(vec![
        "192.0.2.41:443 5555555555555555555555555555555555555555"
            .parse()
            .unwrap(),
    ]);
    let entered = handle.health().pending_pre.get_or_init(Notify::new);
    let token = CancellationToken::new();
    let cfg = WatchdogConfig {
        check_interval_secs: 1,
        stale_after_secs: 0,
        ..Default::default()
    };
    let mut run = spawn_tor_watchdog(handle.clone(), path, cfg, token.clone()).unwrap();
    wait_for(&mut run, |s| s.checks_started >= 1).await;
    record_three_attempts(&handle);
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("pre probe started");
    let pending_since = tokio::time::Instant::now();
    token.cancel();
    run.join.await.expect("watchdog joins during pre readiness");
    assert_eq!(pending_since.elapsed(), Duration::ZERO);
    assert!(run.status.borrow().last_heal.is_none());
}
