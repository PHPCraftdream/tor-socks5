use std::time::Duration;

/// Regression test for the lost-update race on the shared bridge-health store:
/// `persist_warm_results` (writer A) and `persist_bridge_sources` (writer B)
/// used to each run load→mutate→save on their own `BridgeStore::load`
/// snapshot, so the last `save()` silently dropped the other writer's
/// observations.
///
/// Counterfactual: with the shared `BRIDGE_STORE_WRITE_LOCK` removed, the
/// choreography below freezes writer A right after its load (holding its stale
/// snapshot), lets writer B load the *pre-A* snapshot and fully publish, then
/// releases A last (GATE_B strictly before GATE_A). A's stale-save therefore
/// lands after B's save and wipes B's `src-B` attribution — assertion 2 fails.
/// With the lock in place, B's load only happens after A's save, so both
/// writers' updates (plus the seeded baseline) are present.
///
/// Residual: in the reverted (buggy) world the failure relies on the OS
/// scheduling B's load while A is frozen between load and save (the normal
/// case); the fixed world passes deterministically.
#[test]
fn concurrent_store_writers_do_not_lose_each_others_updates() {
    use std::sync::mpsc;
    use std::sync::Arc;

    // Items living in the parent `engine` module (including its private
    // imports and the `bridges` submodule, visible from this child module).
    use super::bridges::{persist_bridge_sources, persist_warm_results, set_store_test_hook};
    use super::BridgeHealthContext;
    use super::BridgeLine;
    use super::BridgeStore;
    use super::BridgesConfig;
    use super::WarmPool;

    let _test_serial = super::bridges::lock_store_test_serial();

    struct HookGuard;
    impl Drop for HookGuard {
        fn drop(&mut self) {
            set_store_test_hook(None);
        }
    }

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engine-store-lock-test-{}-{}-{}-{tag}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    let dir = unique_temp_dir("lost-update");
    let cfg_path = dir.join("cfg.ktav");
    let ctx = BridgeHealthContext {
        config_path: Some(cfg_path.clone()),
        bridges_cfg: BridgesConfig::default(),
        resolver_policy: bridge_probe::ResolverPolicy::default(),
        stop: None,
    };
    let store_path = BridgeStore::resolve_path(cfg_path.as_path());

    let parse = |ip: &str, fp: &str, url: &str| {
        format!("webtunnel {ip}:443 {fp} url={url}")
            .parse::<BridgeLine>()
            .expect("well-formed bridge line")
    };
    let baseline_bridge = parse(
        "192.0.2.10",
        "AAAA0000AAAA0000AAAA0000AAAA0000AAAA0000",
        "https://baseline.example.test/x",
    );
    let warm_bridge = parse(
        "192.0.2.11",
        "BBBB1111BBBB1111BBBB1111BBBB1111BBBB1111",
        "https://warm.example.test/x",
    );
    let source_bridge = parse(
        "192.0.2.12",
        "CCCC2222CCCC2222CCCC2222CCCC2222CCCC2222",
        "https://source.example.test/x",
    );

    // Seed entries via `note_source_at` -- the only mutator that creates an
    // entry for a bridge the store does not already track
    // (`note_channel_success_at` is a no-op for unknown bridges, so seeding
    // through it would silently write an empty store and the baseline
    // assertion would fail against an entry that never existed). Seeding
    // `warm_bridge` is what makes writer A's
    // `note_channel_success_at(&warm_bridge, ..)` observable: it bumps an
    // existing entry's counter from 0 to 1.
    let mut store = BridgeStore::load(store_path.clone()).expect("load empty store");
    let now = time::OffsetDateTime::now_utc();
    store.note_source_at(&baseline_bridge, "seed-source", now);
    store.note_source_at(&warm_bridge, "seed-source", now);
    store.save().expect("seed baseline store");

    // Receivers aren't `Sync`, but the hook must be — mutex-wrap the gate
    // receivers the closure blocks on.
    let (a_frozen_tx, a_frozen_rx) = mpsc::channel::<()>();
    let (b_loaded_tx, b_loaded_rx) = mpsc::channel::<()>();
    let (gate_a_tx, gate_a_rx) = mpsc::channel::<()>();
    let (gate_b_tx, gate_b_rx) = mpsc::channel::<()>();
    let gate_a_rx = std::sync::Mutex::new(gate_a_rx);
    let gate_b_rx = std::sync::Mutex::new(gate_b_rx);

    set_store_test_hook(Some(Arc::new(move |site| match site {
        "persist_warm_results:after_load" => {
            a_frozen_tx.send(()).expect("signal writer A frozen");
            gate_a_rx
                .lock()
                .expect("gate A mutex")
                .recv()
                .expect("gate A released");
        }
        "persist_bridge_sources:after_load" => {
            b_loaded_tx.send(()).expect("signal writer B loaded");
        }
        "persist_bridge_sources:before_save" => {
            gate_b_rx
                .lock()
                .expect("gate B mutex")
                .recv()
                .expect("gate B released");
        }
        _ => {}
    })));
    let _hook_guard = HookGuard;

    let warm_bridge_for_a = warm_bridge.clone();
    let a_handle = std::thread::spawn(move || {
        persist_warm_results(
            &WarmPool {
                warmed: vec![(warm_bridge_for_a, Duration::from_millis(1))],
                retired: Vec::new(),
            },
            &ctx,
        );
    });

    // Writer A is frozen after its load (post-fix, holding the store lock).
    // Only NOW spawn writer B. The mutex is unfair: a B spawned earlier could
    // win the lock race, block on GATE_B at its before-save hook *while
    // holding the lock*, and dead-lock the harness — A waits for the lock,
    // this thread waits for A's frozen signal — until the fail-fast timeout.
    // Spawned after A is confirmed frozen, B can only ever block ON the
    // lock, never hold it while gated.
    a_frozen_rx
        .recv_timeout(Duration::from_secs(60))
        .expect("writer A froze after load");
    let ctx_b = BridgeHealthContext {
        config_path: Some(cfg_path.clone()),
        bridges_cfg: BridgesConfig::default(),
        resolver_policy: bridge_probe::ResolverPolicy::default(),
        stop: None,
    };
    let source_bridge = source_bridge.clone();
    let b_handle = std::thread::spawn(move || {
        persist_bridge_sources(
            &[bridge_fetcher::FetchOutcome {
                label: "src-B".into(),
                bridges_extracted: 1,
                error: None,
                bridges: vec![source_bridge],
            }],
            &ctx_b,
        );
    });

    // GATE_B strictly before GATE_A: with the lock removed (counterfactual),
    // B's save lands before A's stale-save, and A's stale snapshot wipes B's
    // attribution — assertion 2 fails. Post-fix, B consumes GATE_B only
    // after A has released the store lock, so both worlds are deadlock-free.
    // The timeouts are only fail-fast guards against a regression-induced
    // hang.
    gate_b_tx.send(()).expect("release writer B");
    gate_a_tx.send(()).expect("release writer A");
    b_loaded_rx
        .recv_timeout(Duration::from_secs(60))
        .expect("writer B loaded");
    a_handle.join().expect("writer A panicked");
    b_handle.join().expect("writer B panicked");

    let store = BridgeStore::load(store_path).expect("reload store");
    // 1. Writer A's warm result survived B's publication.
    let warm_channel_oks = store.channel_ok_count(&warm_bridge);
    // 2. Writer B's attribution survived A's publication.
    assert!(
        store
            .source_summary()
            .iter()
            .any(|s| s.label == "src-B" && s.offered >= 1),
        "writer B's source attribution was lost to writer A's save"
    );
    // 3. Pre-existing seeded entries not wiped: both must still credit
    // "seed-source" (`baseline_bridge` + `warm_bridge` => offered == 2).
    // A stale-snapshot save from either writer would drop entries it never
    // touched, driving `offered` below 2.
    assert!(
        store
            .source_summary()
            .iter()
            .any(|s| s.label == "seed-source" && s.offered >= 2),
        "pre-existing seeded entries were wiped"
    );
    assert!(
        warm_channel_oks >= 1,
        "writer A's warm result was lost to writer B's save"
    );
}

/// TS3-06 regression: a failed background circuit-verify batch must still advance the
/// verification queue. Before the fix, `persist_circuit_verify_results` recorded only
/// successes (`note_circuit_verified_at`), so the first B channel-proven, never-verified
/// bridges with persistently failing checks stayed the first B candidates on every
/// watchdog tick, starving the rest of the pool. The re-load from disk before the second
/// selection covers the review's "survives re-reading the store" requirement.
///
/// Counterfactual: with the `note_verification_attempt_at` call in
/// `persist_circuit_verify_results` removed (the pre-fix behaviour), batch 2 is batch 1
/// again and the disjointness assertion below fails.
#[test]
fn failed_circuit_verify_batch_advances_the_due_queue() {
    use super::bridges::persist_circuit_verify_results;
    use super::{BridgeHealthContext, BridgeLine, BridgeStore, BridgesConfig};

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engine-circuit-verify-test-{}-{}-{}-{tag}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    let dir = unique_temp_dir("failed-batch-advances");
    let cfg_path = dir.join("cfg.ktav");
    let ctx = BridgeHealthContext {
        config_path: Some(cfg_path.clone()),
        bridges_cfg: BridgesConfig::default(),
        resolver_policy: bridge_probe::ResolverPolicy::default(),
        stop: None,
    };
    let store_path = BridgeStore::resolve_path(cfg_path.as_path());

    let parse = |ip: &str, fp: &str, url: &str| {
        format!("webtunnel {ip}:443 {fp} url={url}")
            .parse::<BridgeLine>()
            .expect("well-formed bridge line")
    };
    let fingerprints = [
        "1111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222",
        "3333333333333333333333333333333333333333",
        "4444444444444444444444444444444444444444",
    ];
    let bridges: Vec<BridgeLine> = fingerprints
        .iter()
        .enumerate()
        .map(|(i, fp)| {
            parse(
                &format!("192.0.2.2{i}"),
                fp,
                &format!("https://bridge-{i}.example.test/x"),
            )
        })
        .collect();

    // Seed four channel-proven, never-verified bridges: every one of them is due.
    let t0 = time::OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
    let mut store = BridgeStore::load(store_path.clone()).expect("load empty store");
    for bridge in &bridges {
        store.note_source_at(bridge, "seed", t0);
        store.note_channel_success_at(bridge, t0);
    }
    store.save().expect("seed store");

    let max_age = Duration::from_secs(24 * 60 * 60);
    let batch1 = store.needing_circuit_verification(t0, max_age, 2, |_| true);
    assert_eq!(
        batch1.len(),
        2,
        "batch limit selects two of the four due bridges"
    );

    // The tick runs the batch, every check fails: persist all-false results.
    let results: Vec<(BridgeLine, bool)> = batch1.iter().map(|b| (b.clone(), false)).collect();
    persist_circuit_verify_results(&results, &ctx);

    // Next tick re-reads the store from disk: the failed batch must no longer be
    // ahead of the never-attempted bridges, and a failed attempt is neither a
    // verification success nor a live outage.
    let reloaded = BridgeStore::load(store_path).expect("reload store");
    let batch2 = reloaded.needing_circuit_verification(t0, max_age, 2, |_| true);
    assert_eq!(batch2.len(), 2, "the rest of the pool takes the next batch");
    for attempted in &batch1 {
        assert!(
            !batch2.contains(attempted),
            "a failed check must not stay ahead of never-attempted bridges"
        );
        assert_eq!(
            reloaded.verified_count(attempted),
            0,
            "an attempt is not a verification success"
        );
        assert_eq!(
            reloaded.circuit_fails(attempted),
            0,
            "an isolated check failure is not a live outage"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Bridge-store persistence must not run its filesystem work on the Tokio worker.
#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)]
async fn async_bridge_store_persistence_runs_on_blocking_pool() {
    use super::bridges::{lock_store_test_serial, persist_warm_results_async, set_store_test_hook};
    use super::{BridgeHealthContext, BridgeLine, BridgesConfig, WarmPool};

    let _test_serial = lock_store_test_serial();

    struct HookGuard;
    impl Drop for HookGuard {
        fn drop(&mut self) {
            set_store_test_hook(None);
        }
    }

    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "engine-store-off-worker-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp dir");
    let cfg_path = dir.join("cfg.ktav");
    let health = BridgeHealthContext {
        config_path: Some(cfg_path),
        bridges_cfg: BridgesConfig::default(),
        resolver_policy: bridge_probe::ResolverPolicy::default(),
        stop: None,
    };
    let bridge = "webtunnel 192.0.2.44:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example.test/x"
        .parse::<BridgeLine>()
        .expect("well-formed bridge line");

    let executor_thread = std::thread::current().id();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let entered_tx_for_hook = std::sync::Arc::clone(&entered_tx);
    set_store_test_hook(Some(std::sync::Arc::new(move |site| {
        if site == "persist_warm_results:after_load" {
            if let Some(sender) = entered_tx_for_hook
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                let _ = sender.send(std::thread::current().id());
            }
        }
    })));
    let _hook_guard = HookGuard;

    let save = tokio::spawn(async move {
        persist_warm_results_async(
            &WarmPool {
                warmed: vec![(bridge, Duration::from_millis(1))],
                retired: Vec::new(),
            },
            &health,
        )
        .await;
    });
    let blocking_thread = tokio::time::timeout(Duration::from_secs(10), entered_rx)
        .await
        .expect("bridge-store job reaches its blocking phase")
        .expect("bridge-store job signals entry");
    assert_ne!(blocking_thread, executor_thread);
    save.await.expect("bridge-store task joins");

    let _ = std::fs::remove_dir_all(dir);
}

/// Serializes the generation-guard tests below: they touch the process-global
/// `STATUS` and `ENGINE_GENERATION` statics, so they must not interleave with
/// each other or readiness tests.
pub(super) static GENERATION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// TS3-05 regression -- "поздний статус не затрагивает новое поколение": a
/// stale engine generation's teardown (`clear_shared_state` +
/// `publish_final_status`) must be silently skipped once a newer generation
/// has been issued, so the NEW engine's live state (active-bridges file,
/// final status) is never wiped by the OLD engine exiting late.
///
/// HOW the counterfactual fails: without the `current_engine_generation()
/// != generation` guard, step 6 would clear the active-bridges file the new
/// engine wrote in step 4 and overwrite its `On(..)` status with `Off` --
/// both assertions in step 7 fail.
#[test]
fn stale_generation_teardown_does_not_touch_new_engine_state() {
    use super::BridgeLine;
    use crate::EngineStatus;

    let _serial = GENERATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engine-stale-generation-test-{}-{}-{}-{tag}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    let dir = unique_temp_dir("stale-teardown");
    let cfg_path = dir.join("cfg.ktav");
    let bridges_file = crate::active_bridges_path(Some(cfg_path.as_path()));

    // `stale` becomes a genuinely superseded generation the moment the next
    // one is issued; `_current` is the live generation that stands in for the
    // "new engine" in this choreography.
    let stale = crate::next_engine_generation();
    let _current = crate::next_engine_generation();

    let parse = |ip: &str, fp: &str, url: &str| {
        format!("webtunnel {ip}:443 {fp} url={url}")
            .parse::<BridgeLine>()
            .expect("well-formed bridge line")
    };
    let bridge = parse(
        "192.0.2.20",
        "DDDD3333DDDD3333DDDD3333DDDD3333DDDD3333",
        "https://stale-gen.example.test/x",
    );

    // Play the NEW engine: publish its state under the current generation.
    crate::set_active_bridges(Some(cfg_path.as_path()), &[bridge]);
    let on_status = EngineStatus::On("127.0.0.1:1080".parse().unwrap());
    super::set_final_status(on_status.clone());

    // Sanity: the preconditions the stale teardown must not disturb.
    let before = std::fs::read_to_string(&bridges_file).expect("read bridges file");
    assert!(!before.is_empty(), "active-bridges file must be non-empty");
    let observed = crate::get_status()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(
        observed, on_status,
        "status must be On before the stale teardown"
    );

    // The OLD generation's thread finally exits late: its teardown must be
    // a no-op against the new engine's state.
    super::clear_shared_state(stale, Some(cfg_path.as_path()));
    super::publish_final_status(stale, EngineStatus::Off);

    // Nothing changed: the file still carries the new engine's bridges and
    // the status is still On.
    let after = std::fs::read_to_string(&bridges_file).expect("read bridges file");
    assert!(
        !after.is_empty(),
        "stale teardown wiped the active-bridges file"
    );
    assert_eq!(
        after, before,
        "stale teardown modified the active-bridges file"
    );
    let observed = crate::get_status()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(
        observed, on_status,
        "stale teardown overwrote the new engine's status"
    );

    // `CURRENT_TUNNEL` sits behind the same single generation check inside
    // `clear_shared_state`, but `TorTunnel` cannot be constructed without a
    // live bootstrap, so the file + status observables stand in for it.

    // Tidy: restore the status via the CURRENT generation so the test does
    // not leave `On` behind for the rest of the suite.
    super::publish_final_status(_current, EngineStatus::Off);
    let _ = std::fs::remove_dir_all(dir);
}

/// The generation guard must not swallow the NORMAL teardown path: when the
/// generation still matches, `clear_shared_state` + `publish_final_status`
/// really do clear the shared state (active-bridges file, status, tunnel).
///
/// Counterfactual: an over-broad guard (e.g. comparing against the wrong
/// generation source, or skipping unconditionally after a refactor) would
/// leave the active-bridges file non-empty and the status stale -- the file
/// emptiness and `Off` assertions below fail. (The file is the real
/// observable here: the tunnel slot was `None` before the call, so its
/// clearing is only checked for absence of panic.)
#[test]
fn current_generation_teardown_still_clears_shared_state() {
    use super::BridgeLine;
    use crate::EngineStatus;

    let _serial = GENERATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engine-current-generation-test-{}-{}-{}-{tag}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    let dir = unique_temp_dir("current-teardown");
    let cfg_path = dir.join("cfg.ktav");
    let bridges_file = crate::active_bridges_path(Some(cfg_path.as_path()));

    let parse = |ip: &str, fp: &str, url: &str| {
        format!("webtunnel {ip}:443 {fp} url={url}")
            .parse::<BridgeLine>()
            .expect("well-formed bridge line")
    };
    let bridge = parse(
        "192.0.2.21",
        "EEEE4444EEEE4444EEEE4444EEEE4444EEEE4444",
        "https://current-gen.example.test/x",
    );

    crate::set_active_bridges(Some(cfg_path.as_path()), &[bridge]);
    let before = std::fs::read_to_string(&bridges_file).expect("read bridges file");
    assert!(!before.is_empty(), "active-bridges file must be non-empty");

    // Hold the templock section across teardown: the new cleanup removes the
    // active-bridges file outright instead of rewriting it through the
    // temp+rename writer, so a busy templock no longer makes it report the
    // section busy and leave the file behind.
    let templock = bridges_file.with_file_name(format!(
        "{}.templock",
        bridges_file.file_name().unwrap().to_string_lossy()
    ));
    let holder = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&templock)
        .expect("open templock");
    persist_lock::file_lock::lock(&holder).expect("lock templock");

    // The live generation; the teardown below must recognise it as current.
    let gen = crate::current_engine_generation();

    super::clear_shared_state(gen, Some(cfg_path.as_path()));
    drop(holder);
    assert!(
        !bridges_file.exists(),
        "current-generation teardown must remove the active-bridges file"
    );

    // A late warm-up of the closed generation must not bring the file back.
    let late: bridge_line::BridgeLine = before.parse().expect("published line parses");
    crate::set_active_bridges(Some(cfg_path.as_path()), std::slice::from_ref(&late));
    assert!(!bridges_file.exists(), "late write after teardown");
    // The next engine generation publishes normally.
    crate::next_engine_generation();
    crate::set_active_bridges(Some(cfg_path.as_path()), &[late]);
    assert!(bridges_file.exists(), "new generation must publish");

    super::publish_final_status(gen, EngineStatus::Off);
    let observed = crate::get_status()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(
        observed,
        EngineStatus::Off,
        "status must be Off after teardown"
    );

    // The cleared `set_current_tunnel(None)` ran without panic; it was
    // `None` before, so the file above is the real observable.
    assert!(
        super::get_current_tunnel().is_none(),
        "tunnel slot must be None after teardown"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// TS17-06: `persist_and_rank_probe` must order the round by historical
/// stability through the store's cached-key ranking — channel-proven count,
/// then ok_count, then latency, with fully tied bridges keeping their input
/// order — and a bridge with the worst latency in the round must still
/// outrank faster ones on counters alone.
#[test]
fn persist_and_rank_probe_ranks_alive_by_stability() {
    use super::bridges::persist_and_rank_probe;
    use super::{BridgeHealthContext, BridgeLine, BridgeStore, BridgesConfig};

    fn parse(line: &str) -> BridgeLine {
        line.parse().expect("test bridge line parses")
    }
    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engine-persist-rank-{}-{}-{tag}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    let dir = unique_temp_dir("persist-rank-order");
    let cfg_path = dir.join("cfg.ktav");
    let ctx = BridgeHealthContext {
        config_path: Some(cfg_path.clone()),
        bridges_cfg: BridgesConfig::default(),
        resolver_policy: bridge_probe::ResolverPolicy::default(),
        stop: None,
    };

    let ch2 =
        parse("obfs4 192.0.2.1:443 AAAA000000000000000000000000000000000AAA cert=Z iat-mode=0");
    let ch1 =
        parse("obfs4 192.0.2.2:443 AAAA000000000000000000000000000000000BBB cert=Z iat-mode=0");
    let okbig =
        parse("obfs4 192.0.2.3:443 AAAA000000000000000000000000000000000CCC cert=Z iat-mode=0");
    let tie_a =
        parse("obfs4 192.0.2.4:443 AAAA000000000000000000000000000000000DDD cert=Z iat-mode=0");
    let tie_b =
        parse("obfs4 192.0.2.5:443 AAAA000000000000000000000000000000000EEE cert=Z iat-mode=0");

    // Seed the store file: channel history for ch2 (2x) and ch1 (1x), a long
    // reachability history for okbig (10 probe rounds), nothing for the
    // tied pair.
    let store_path = BridgeStore::resolve_path(cfg_path.as_path());
    {
        let mut store = BridgeStore::load(store_path.clone()).expect("load empty store");
        let now = time::OffsetDateTime::now_utc();
        let fail_window = Duration::from_secs(3600);
        for _ in 0..10 {
            store.note_probe_round(
                std::slice::from_ref(&okbig),
                &[(okbig.clone(), Duration::from_millis(10))],
                now,
                fail_window,
                24,
                5,
            );
        }
        // `note_channel_success_at` is a no-op for bridges the store does
        // not track, so give ch1/ch2 a tracked entry first (one recorded
        // probe round).
        store.note_probe_round(
            &[ch2.clone(), ch1.clone()],
            &[
                (ch2.clone(), Duration::from_millis(10)),
                (ch1.clone(), Duration::from_millis(10)),
            ],
            now,
            fail_window,
            24,
            5,
        );
        for (b, times) in [(&ch2, 2u32), (&ch1, 1)] {
            for _ in 0..times {
                store.note_channel_success_at(b, now);
            }
        }
        store.save().expect("seed store");
    }

    let lat = |ms: u64| Duration::from_millis(ms);
    let mut round = bridge_probe::ProbeRound {
        alive: vec![
            (tie_b.clone(), lat(100)),
            (okbig.clone(), lat(900)),
            (ch2.clone(), lat(100)),
            (tie_a.clone(), lat(100)),
            (ch1.clone(), lat(100)),
        ],
        unmeasured: Vec::new(),
    };
    persist_and_rank_probe(
        &[
            ch2.clone(),
            ch1.clone(),
            okbig.clone(),
            tie_a.clone(),
            tie_b.clone(),
        ],
        &mut round,
        &ctx,
    );

    assert_eq!(
        round.alive,
        vec![
            (ch2.clone(), lat(100)),
            (ch1.clone(), lat(100)),
            (okbig.clone(), lat(900)),
            // The tied pair keeps its input order (tie_b was offered first),
            // and okbig's 900 ms latency does not sink it below either.
            (tie_b.clone(), lat(100)),
            (tie_a, lat(100)),
        ],
    );
    let _ = (&ch2, &ch1, &tie_b, &store_path);
    let _ = std::fs::remove_dir_all(dir);
}

/// The path half of `bridge_store_write_lock` must actually exclude other
/// writers: while it is held, a `Duration::ZERO` bounded `PathLock::acquire`
/// on the same store path fails immediately; once the guard is dropped the
/// same bounded acquire succeeds. Deterministic — no threads, no sleeps; the
/// bounded wait of zero means the second acquire either holds the lock or
/// fails at once.
#[test]
fn bridge_store_write_lock_path_guard_excludes_bounded_acquirers() {
    use super::bridge_store_write_lock;
    use std::time::Duration;

    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "engine-store-path-lock-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp dir");
    let path = dir.join("store.ktav");

    // Held: a zero-wait bounded acquire must be refused.
    let guards = bridge_store_write_lock(&path).expect("acquire store write lock");
    assert!(
        persist_lock::PathLock::acquire_bounded(&path, Duration::ZERO).is_err(),
        "bounded acquire must fail while bridge_store_write_lock holds the path lock"
    );

    // Released: the identical bounded acquire must now succeed.
    drop(guards);
    let reacquired = persist_lock::PathLock::acquire_bounded(&path, Duration::ZERO)
        .expect("bounded acquire must succeed once the write lock is released");
    drop(reacquired);

    let _ = std::fs::remove_dir_all(dir);
}

/// Regression: pruned-bridge handoff admission happens BEFORE the bridge
/// store save, and acquiring the handoff lock is stop-aware. Old behaviour
/// (record-then-save with the record's cancellation only logged) would push
/// the mutated store through `save()` even while the handoff write was
/// cancelled mid-contention, so the pruned bridges silently vanished from
/// both the store and the queue. Deterministic: the test holds the handoff
/// path lock, and the admission poll callback cancels the stop watch on the
/// first contended attempt -- no threads, no wall-clock waits.
#[test]
fn cancelled_handoff_admission_leaves_store_unsaved() {
    use super::bridges::persist_and_rank_probe_impl;
    use super::handoff::{pruned_queue_path, take_pruned};
    use super::{BridgeHealthContext, BridgeLine, BridgeStore, BridgesConfig};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "engine-handoff-admission-cancel-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp dir");
    let cfg_path = dir.join("cfg.ktav");
    let queue_path = pruned_queue_path(&cfg_path);

    let failing: BridgeLine = "192.0.2.10:443 1111111111111111111111111111111111111111"
        .parse()
        .expect("bridge");
    let healthy: BridgeLine = "192.0.2.11:443 2222222222222222222222222222222222222222"
        .parse()
        .expect("bridge");

    // Seed the store so it exists and the upcoming round prunes `failing`
    // (its first recorded failure, against max_fails=1).
    let store_path = BridgeStore::resolve_path(cfg_path.as_path());
    {
        let mut store = BridgeStore::load(store_path.clone()).expect("load empty store");
        store.note_probe_round(
            std::slice::from_ref(&healthy),
            &[(healthy.clone(), Duration::from_millis(10))],
            time::OffsetDateTime::now_utc(),
            Duration::from_secs(3600),
            24,
            5,
        );
        store.save().expect("seed store");
    }
    let saved_bytes = std::fs::read(&store_path).expect("seeded store bytes");

    // Hold the pruned handoff path lock so admission must contend.
    let held = persist_lock::PathLock::acquire_bounded(&queue_path, Duration::from_millis(50))
        .expect("hold handoff lock");

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let ctx = BridgeHealthContext {
        config_path: Some(cfg_path.clone()),
        bridges_cfg: BridgesConfig {
            max_fails: 1,
            ..BridgesConfig::default()
        },
        resolver_policy: bridge_probe::ResolverPolicy::default(),
        stop: Some(stop_rx.clone()),
    };
    let mut round = bridge_probe::ProbeRound {
        alive: vec![(healthy.clone(), Duration::from_millis(10))],
        unmeasured: Vec::new(),
    };
    // Cancel deterministically on the first contended lock attempt.
    persist_and_rank_probe_impl(
        &[failing.clone(), healthy.clone()],
        &mut round,
        &ctx,
        |attempt| {
            if attempt == 1 {
                stop_tx.send(true).expect("send stop");
            }
        },
    );
    assert!(
        *stop_rx.borrow(),
        "contention hook must have cancelled admission"
    );

    // The pruned batch must NOT have been published and, crucially, the
    // mutated store (failing bridge already recorded) must NOT have been
    // saved either -- the old implementation saved it here.
    assert!(!queue_path.exists(), "cancelled admission must not publish");
    assert_eq!(
        std::fs::read(&store_path).expect("store unchanged"),
        saved_bytes,
        "cancelled admission must abort the store save too"
    );
    drop(held);
    assert!(take_pruned(Some(cfg_path.as_path())).is_empty());
    drop(stop_tx);

    // Control: with the lock free and no stop, the same round admits,
    // saves, publishes exactly once, and the queue drains exactly once.
    let (live_tx, live_rx) = tokio::sync::watch::channel(false);
    let ctx = BridgeHealthContext {
        stop: Some(live_rx),
        ..ctx
    };
    let mut round = bridge_probe::ProbeRound {
        alive: vec![(healthy.clone(), Duration::from_millis(10))],
        unmeasured: Vec::new(),
    };
    persist_and_rank_probe_impl(
        &[failing.clone(), healthy.clone()],
        &mut round,
        &ctx,
        |_| {},
    );
    let drained = take_pruned(Some(cfg_path.as_path()));
    assert_eq!(
        drained,
        vec![failing.clone()],
        "drain must yield the pruned bridge once"
    );
    assert!(
        take_pruned(Some(cfg_path.as_path())).is_empty(),
        "second drain must be empty"
    );
    let store = BridgeStore::load(store_path).expect("reload saved store");
    assert_eq!(store.len(), 1, "only the healthy bridge must remain");
    assert_eq!(
        store.ok_count(&healthy),
        2,
        "healthy bridge must carry seed + control round"
    );
    drop(live_tx);
    let _ = std::fs::remove_dir_all(dir);
}
