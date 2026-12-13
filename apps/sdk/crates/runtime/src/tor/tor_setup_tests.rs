// Unit tests for tor_setup; included via `#[path]` from `tor_setup.rs`.
use super::*;
#[tokio::test(start_paused = true)]
async fn startup_probe_retries_after_exponential_backoff_then_succeeds() {
    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = attempts.clone();
    let delays = Arc::new(std::sync::Mutex::new(Vec::new()));
    let slept = delays.clone();
    retry_startup_probe_with_sleep(
        move || {
            let seen = seen.clone();
            async move {
                seen.lock().unwrap().push(tokio::time::Instant::now());
                match seen.lock().unwrap().len() {
                    1 | 2 => Ok(None),
                    _ => Ok(Some(())),
                }
            }
        },
        move |delay| {
            slept.lock().unwrap().push(delay);
            std::future::ready(())
        },
    )
    .await
    .expect("third startup probe succeeds after two retries");

    assert_eq!(
        attempts.lock().unwrap().len(),
        3,
        "two attempts without a success, then a success"
    );
    assert_eq!(
        *delays.lock().unwrap(),
        vec![STARTUP_RETRY_INITIAL_DELAY, Duration::from_secs(2)]
    );
    assert_eq!(
        next_startup_retry_delay(STARTUP_RETRY_INITIAL_DELAY),
        Duration::from_secs(2)
    );
    assert_eq!(
        next_startup_retry_delay(STARTUP_RETRY_MAX_DELAY),
        STARTUP_RETRY_MAX_DELAY
    );
}

#[tokio::test(start_paused = true)]
async fn startup_probe_retry_sleep_is_cancel_safe() {
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = attempts.clone();
    let token = tokio_util::sync::CancellationToken::new();
    let cancel = token.clone();
    let task = tokio::spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => {},
            result = retry_startup_probe(move || {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok::<Option<()>, anyhow::Error>(None) }
            }) => panic!("retry unexpectedly returned: {result:?}"),
        }
    });
    while attempts.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    token.cancel();
    task.await
        .expect("shutdown cancellation joins startup retry");
    tokio::time::advance(STARTUP_RETRY_INITIAL_DELAY * 4).await;
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn all_unmeasured_probe_results_leave_persisted_health_untouched() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    Config::default().write(&config_path).expect("write config");
    let bridge = obfs4_line("203.0.113.9:443");
    let store_path = BridgeStore::resolve_path(&config_path);
    let mut store = BridgeStore::load(store_path.clone()).expect("load store");
    store.note_probe_round(
        std::slice::from_ref(&bridge),
        &[(bridge.clone(), Duration::from_millis(7))],
        OffsetDateTime::now_utc(),
        Duration::ZERO,
        u32::MAX,
        u32::MAX,
    );
    store.save().expect("seed health record");
    let before = store.health_snapshot(&bridge).expect("seed snapshot");

    let unmeasured = bridge_probe::ProbeRound {
        alive: Vec::new(),
        unmeasured: vec![bridge.clone()],
    };
    let probed = filter_measured(vec![bridge.clone()], &unmeasured.unmeasured);
    assert!(probed.is_empty());
    let mut cfg = Config::default();
    cfg.bridges.fail_window_mins = 0;
    cfg.bridges.max_fails = u32::MAX;
    update_health_and_prune(&config_path, &probed, &[], &cfg, None, &[]).await;

    let after = BridgeStore::load(store_path)
        .expect("reload store")
        .health_snapshot(&bridge)
        .expect("health record remains");
    assert_eq!(after, before, "unmeasured rounds are not observations");
}

#[test]
fn settings_for_config_forwards_circuit_hops() {
    let cfg: Config = ktav::from_str("tor.circuit_hops: 2\n").expect("config parses");
    assert_eq!(settings_for_config(&cfg).circuit_hops, 2);
}

#[test]
fn settings_for_config_forwards_guard_spread() {
    for (value, expected) in [("1", 1), ("2", 2), ("3", 3)] {
        let cfg: Config =
            ktav::from_str(&format!("tor.guard_spread: {value}\n")).expect("config parses");
        assert_eq!(settings_for_config(&cfg).guard_spread, expected);
    }
}

#[test]
fn settings_for_config_defaults_guard_spread_to_one() {
    assert_eq!(settings_for_config(&Config::default()).guard_spread, 1);
}

fn config_with_service(enabled: bool, circuit_hops: u8) -> Config {
    Config {
        onion_services: vec![crate::config::OnionServiceEntry {
            nickname: "web".to_owned(),
            enabled,
            address: None,
            key: None,
            circuit_hops,
            bridge_group: None,
            bridges: None,
            ports: vec!["80=127.0.0.1:8080".parse().expect("a port mapping")],
        }],
        ..Default::default()
    }
}

#[test]
fn settings_for_config_forwards_service_circuit_hops() {
    let cfg = config_with_service(true, 2);
    assert_eq!(settings_for_config(&cfg).service_circuit_hops, 2);
}

#[test]
fn settings_for_config_defaults_service_circuit_hops_without_enabled_services() {
    let disabled = config_with_service(false, 2);
    assert_eq!(settings_for_config(&disabled).service_circuit_hops, 4);
    let empty = Config::default();
    assert_eq!(settings_for_config(&empty).service_circuit_hops, 4);
}

fn obfs4_line(addr: &str) -> BridgeLine {
    format!("obfs4 {addr} ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0")
        .parse()
        .expect("valid obfs4 bridge line")
}

fn webtunnel_line(addr: &str) -> BridgeLine {
    format!("webtunnel {addr} ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=https://example.com/x")
        .parse()
        .expect("valid webtunnel bridge line")
}

const CERT_OLD: &str = "EREREREREREREREREREREREREREiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIg";
const CERT_NEW: &str = "EREREREREREREREREREREREREREzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMw";

fn prune_test_config_path() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tor-socks5-prune-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create prune test directory");
    dir.join("config.ktav")
}

fn webtunnel_variant(path: &str) -> BridgeLine {
    format!(
            "webtunnel 192.0.2.10:443 1111111111111111111111111111111111111111 url=https://edge.example{path}"
        )
        .parse()
        .expect("valid WebTunnel bridge line")
}

fn obfs4_variant(cert: &str) -> BridgeLine {
    format!("obfs4 192.0.2.20:443 2222222222222222222222222222222222222222 cert={cert} iat-mode=0")
        .parse()
        .expect("valid obfs4 bridge line")
}

#[test]
fn prune_removes_only_dead_full_identity_and_preserves_neighbors() {
    let path = prune_test_config_path();
    let old_webtunnel = webtunnel_variant("/old");
    let new_webtunnel = webtunnel_variant("/new");
    let old_obfs4 = obfs4_variant(CERT_OLD);
    let new_obfs4 = obfs4_variant(CERT_NEW);
    let other_transport: BridgeLine = "192.0.2.20:443 2222222222222222222222222222222222222222"
        .parse()
        .expect("valid plain bridge line");
    let invalid = "this is not a bridge";

    let mut cfg = Config::default();
    cfg.bridges.lines = vec![
        old_webtunnel.to_string(),
        new_webtunnel.to_string(),
        old_obfs4.to_string(),
        new_obfs4.to_string(),
        other_transport.to_string(),
        invalid.to_owned(),
    ];
    cfg.write(&path).expect("save prune test config");

    let removed =
        prune_bridges_from_config(&path, &[old_webtunnel, old_obfs4]).expect("prune dead bridges");
    assert_eq!(removed, 2);

    let loaded = Config::load_with_override(Some(&path))
        .expect("reload pruned config")
        .into_config();
    assert_eq!(loaded.bridges.lines.len(), 4);
    assert!(loaded.bridges.lines.iter().any(|line| line == invalid));
    let parsed: Vec<BridgeLine> = loaded
        .bridges
        .lines
        .iter()
        .filter_map(|line| line.parse().ok())
        .collect();
    assert!(parsed.contains(&new_webtunnel));
    assert!(parsed.contains(&new_obfs4));
    assert!(parsed.contains(&other_transport));
    assert!(!parsed.contains(&webtunnel_variant("/old")));
    assert!(!parsed.contains(&obfs4_variant(CERT_OLD)));
    let _ = std::fs::remove_dir_all(path.parent().expect("test config parent"));
}

#[test]
fn prune_waits_for_config_transaction_and_preserves_its_concurrent_addition() {
    let dir = tempfile::tempdir().expect("create config directory");
    let path = dir.path().join("config.ktav");
    let dead = webtunnel_variant("/dead");
    let survivor = webtunnel_variant("/survivor");
    let newcomer = obfs4_variant(CERT_NEW);
    let mut cfg = Config::default();
    cfg.bridges.lines = vec![dead.to_string(), survivor.to_string()];
    cfg.write(&path).expect("save config");

    // Hold the same path lock that a promotion/migration writer uses.
    // The prune worker must load after this transaction publishes, so the
    // newcomer cannot be lost to a stale snapshot.
    let lock = PathLock::acquire(&path).expect("acquire config lock");
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let prune_path = path.clone();
    let dead_for_worker = dead.clone();
    let worker = std::thread::spawn(move || {
        started_tx.send(()).expect("signal prune start");
        prune_bridges_from_config(&prune_path, std::slice::from_ref(&dead_for_worker))
    });
    started_rx.recv().expect("wait for prune worker");

    let mut latest = Config::load_with_override(Some(&path))
        .expect("load config under transaction lock")
        .into_config();
    latest.bridges.lines.push(newcomer.to_string());
    latest.write(&path).expect("publish concurrent addition");
    drop(lock);

    assert_eq!(worker.join().expect("join prune worker").unwrap(), 1);
    let final_cfg = Config::load_with_override(Some(&path))
        .expect("reload final config")
        .into_config();
    let parsed = final_cfg.bridges.parsed().expect("parse final bridges");
    assert!(!parsed.bridges.contains(&dead));
    assert!(parsed.bridges.contains(&survivor));
    assert!(parsed.bridges.contains(&newcomer));
}

#[test]
fn preferred_transport_bridges_no_preference_keeps_full_list() {
    let bridges = vec![obfs4_line("1.2.3.4:443"), webtunnel_line("5.6.7.8:443")];
    let cfg = Config::default();
    assert_eq!(cfg.bridges.transport, "any");
    assert_eq!(preferred_transport_bridges(&bridges, &cfg), bridges);
}

#[test]
fn preferred_transport_bridges_narrows_to_matching_transport() {
    let bridges = vec![
        obfs4_line("1.2.3.4:443"),
        webtunnel_line("5.6.7.8:443"),
        obfs4_line("9.10.11.12:443"),
    ];
    let cfg = Config {
        bridges: proxy_config::BridgesConfig {
            transport: "webtunnel".to_owned(),
            ..Default::default()
        },
        ..Default::default()
    };
    let narrowed = preferred_transport_bridges(&bridges, &cfg);
    assert_eq!(narrowed.len(), 1);
    assert_eq!(narrowed[0].transport.as_deref(), Some("webtunnel"));
}

#[test]
fn preferred_transport_bridges_falls_back_when_nothing_matches() {
    let bridges = vec![obfs4_line("1.2.3.4:443")];
    let cfg = Config {
        bridges: proxy_config::BridgesConfig {
            transport: "webtunnel".to_owned(),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(preferred_transport_bridges(&bridges, &cfg), bridges);
}

#[tokio::test]
async fn select_active_probe_bridges_keeps_small_list_unchanged() {
    let bridges: Vec<BridgeLine> = (0..5)
        .map(|i| obfs4_line(&format!("10.0.0.{i}:443")))
        .collect();
    assert_eq!(
        select_active_probe_bridges(&bridges, Path::new("tor-socks5.ktav")).await,
        bridges
    );
}

#[tokio::test]
async fn select_active_probe_bridges_bounds_large_list_without_a_health_store() {
    let bridges: Vec<BridgeLine> = (0..(MAX_ACTIVE_BRIDGES + 10))
        .map(|i| obfs4_line(&format!("10.0.{}.{}:443", i / 256, i % 256)))
        .collect();
    // A path with no sibling `.alive-bridges.log` behaves like a fresh
    // install: the health store loads empty, so this falls back to the
    // first `MAX_ACTIVE_BRIDGES` bridges in configured order.
    let missing_config = Path::new("/nonexistent/does-not-exist/tor-socks5.ktav");
    let active = select_active_probe_bridges(&bridges, missing_config).await;
    assert_eq!(active.len(), MAX_ACTIVE_BRIDGES);
    assert_eq!(active, bridges[..MAX_ACTIVE_BRIDGES]);
}

#[test]
fn fallback_probe_pool_stays_within_formed_preferred_transport() {
    // The webtunnel preference matched (the slice is non-empty), but the
    // whole slice comes back unreachable at probing, while live obfs4
    // bridges exist in the full configured pool. The fallback re-probe
    // must stay inside the preferred slice — never widen to obfs4.
    let configured = vec![
        obfs4_line("1.2.3.4:443"),
        webtunnel_line("5.6.7.8:443"),
        webtunnel_line("9.10.11.12:443"),
        obfs4_line("13.14.15.16:443"),
    ];
    let cfg = Config {
        bridges: proxy_config::BridgesConfig {
            transport: "webtunnel".to_owned(),
            ..Default::default()
        },
        ..Default::default()
    };
    let preferred_bridges = preferred_transport_bridges(&configured, &cfg);
    assert_eq!(preferred_bridges.len(), 2);

    let pool = fallback_probe_pool(true, &preferred_bridges, false)
        .expect("dead preferred slice must produce a fallback probe");
    assert_eq!(pool, preferred_bridges);
    assert!(
        pool.iter()
            .all(|b| b.transport.as_deref() == Some("webtunnel")),
        "fallback must not widen to other transports"
    );
}

#[test]
fn fallback_probe_pool_skips_when_nothing_new_to_probe() {
    let preferred = vec![webtunnel_line("5.6.7.8:443")];
    // The startup probe already covered the whole preferred pool.
    assert_eq!(fallback_probe_pool(true, &preferred, true), None);
    // A still-live active slice never triggers the fallback.
    assert_eq!(fallback_probe_pool(false, &preferred, false), None);
}

#[test]
fn probe_indexes_keep_full_endpoint_identity_and_rank_order() {
    let old_webtunnel = webtunnel_variant("/old");
    let new_webtunnel = webtunnel_variant("/new");
    let old_obfs4 = obfs4_variant(CERT_OLD);
    let new_obfs4 = obfs4_variant(CERT_NEW);

    let measured = filter_measured(
        vec![
            old_webtunnel.clone(),
            new_webtunnel.clone(),
            old_obfs4.clone(),
            new_obfs4.clone(),
        ],
        &[old_webtunnel.clone(), old_obfs4.clone()],
    );
    assert_eq!(measured, vec![new_webtunnel.clone(), new_obfs4.clone()]);

    let mut probed = vec![old_webtunnel.clone(), new_webtunnel.clone()];
    retain_probe_observations(
        &mut probed,
        std::slice::from_ref(&old_webtunnel),
        &[(new_webtunnel.clone(), Duration::from_millis(1))],
    );
    assert_eq!(probed, vec![new_webtunnel.clone()]);

    let mut allowed = vec![
        (old_webtunnel.clone(), Duration::from_millis(4)),
        (new_webtunnel.clone(), Duration::from_millis(4)),
    ];
    retain_allowed_alive(&mut allowed, std::slice::from_ref(&new_webtunnel));
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0].0, new_webtunnel);

    let mut ranked = vec![
        (old_obfs4.clone(), Duration::from_millis(2)),
        (new_obfs4.clone(), Duration::from_millis(2)),
    ];
    retain_and_rank_alive(&mut ranked, &[new_obfs4.clone(), old_obfs4.clone()]);
    assert_eq!(ranked[0].0, new_obfs4);
    assert_eq!(ranked[1].0, old_obfs4);

    let mut duplicate = vec![
        (new_obfs4.clone(), Duration::from_millis(1)),
        (old_obfs4.clone(), Duration::from_millis(9)),
        (old_obfs4.clone(), Duration::from_millis(3)),
    ];
    retain_and_rank_alive(&mut duplicate, &[old_obfs4.clone(), new_obfs4, old_obfs4]);
    assert_eq!(
        duplicate
            .iter()
            .map(|(_, latency)| *latency)
            .collect::<Vec<_>>(),
        vec![
            Duration::from_millis(9),
            Duration::from_millis(3),
            Duration::from_millis(1)
        ]
    );
}

// R1 review #4: regression coverage through the REAL settings-building
// chain (`build_tor_settings*` -> retry -> probe rounds) with a scripted
// `probe_measured` seam and tokio virtual time.

fn builder_test_config(bridge: &BridgeLine) -> Config {
    let mut cfg = Config::default();
    cfg.bridges.lines = vec![bridge.to_string()];
    cfg.bridges.use_seeds = false;
    cfg.bridges.auto_fetch = false;
    cfg
}

fn dead_round() -> bridge_probe::ProbeRound {
    bridge_probe::ProbeRound {
        alive: Vec::new(),
        unmeasured: Vec::new(),
    }
}

#[tokio::test(start_paused = true)]
async fn cold_start_builder_retries_empty_first_round_then_yields_settings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let bridge = obfs4_line("203.0.113.21:443");
    let cfg = builder_test_config(&bridge);
    cfg.write(&config_path).expect("write config");

    // Counterfactual: a builder that answered an empty first round itself
    // (or rebuilt rounds from a stale bridge list) would fail here or lose
    // the second round's bridge.
    let sleeps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let settings = STARTUP_RETRY_SLEEP_SIGNAL
        .scope(
            sleeps.clone(),
            with_startup_probe_script(
                vec![
                    dead_round(),
                    bridge_probe::ProbeRound {
                        alive: vec![(bridge.clone(), Duration::from_millis(3))],
                        unmeasured: Vec::new(),
                    },
                ],
                build_tor_settings(&cfg, &config_path),
            ),
        )
        .await
        .expect("the second cold-start round succeeds and yields Settings");
    assert_eq!(settings.bridges, vec![bridge]);
    assert_eq!(
        *sleeps.lock().unwrap(),
        vec![STARTUP_RETRY_INITIAL_DELAY],
        "the builder waited once between the empty round and the successful one"
    );
}

// R1 review #2: a measured-dead round that prunes the bridge must not let a
// retry reuse the stale precomputed list. Round 2 would only ever be
// consumed by a stale-list retry (which must not happen). Once the last
// bridge is pruned there is nothing left to probe: that is a config problem,
// not a network outage, so the cold start ends with the familiar error
// instead of waiting for bridges nobody will add.
#[tokio::test(start_paused = true)]
async fn pruned_bridge_retry_returns_no_reachable_error_instead_of_stale_settings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let bridge = obfs4_line("203.0.113.24:443");
    let mut cfg = builder_test_config(&bridge);
    // One measured dead round reaches max_fails=1; a zero fail window means
    // the failure is never rate-limited.
    cfg.bridges.fail_window_mins = 0;
    cfg.bridges.max_fails = 1;
    cfg.write(&config_path).expect("write config");
    let store_path = BridgeStore::resolve_path(&config_path);

    // Round 1 measures the bridge dead (nothing alive, nothing unmeasured).
    // Round 2 would only be consumed if a retry probed the stale list again;
    // the fresh config has no bridge, so it must stay unused.
    let error = with_startup_probe_script(
        vec![dead_round(), dead_round()],
        build_tor_settings(&cfg, &config_path),
    )
    .await
    .expect_err("a fully pruned pool must fail, not resurrect a dead bridge");
    assert!(
        error.to_string().contains("no reachable bridge"),
        "the builder reports no reachable bridge: {error}"
    );

    let reloaded = Config::load_with_override(Some(&config_path))
        .expect("reload pruned config")
        .into_config();
    let parsed = reloaded.bridges.parsed().expect("parse final bridges");
    assert!(
        !parsed.bridges.contains(&bridge),
        "the measured-dead bridge was pruned from the on-disk config"
    );
    assert!(
        BridgeStore::load(store_path)
            .expect("reload store")
            .health_snapshot(&bridge)
            .is_none(),
        "the pruned bridge's health record was removed"
    );
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_retry_wait_stops_the_builder_chain() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let bridge = obfs4_line("203.0.113.22:443");
    let mut cfg = builder_test_config(&bridge);
    cfg.bridges.fail_window_mins = 0;
    cfg.bridges.max_fails = u32::MAX;
    cfg.write(&config_path).expect("write config");
    let store_path = BridgeStore::resolve_path(&config_path);

    let token = tokio_util::sync::CancellationToken::new();
    let cancel = token.clone();
    let script = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(
        vec![dead_round(), dead_round()],
    )));
    let sleep_log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task_script = script.clone();
    let task_sleeps = sleep_log.clone();
    let task_cfg = cfg.clone();
    let task_path = config_path.clone();
    let task = tokio::spawn(STARTUP_PROBE_SCRIPT.scope(
        task_script,
        STARTUP_RETRY_SLEEP_SIGNAL.scope(
            task_sleeps,
            STARTUP_PROBE_INPUTS.scope(Arc::new(std::sync::Mutex::new(Vec::new())), async move {
                tokio::select! {
                    _ = cancel.cancelled() => true,
                    result = build_tor_settings(&task_cfg, &task_path) => {
                        panic!("builder finished despite cancellation: {result:?}")
                    }
                }
            }),
        ),
    ));

    // Wait for the EXACT retry-sleep entry signal from the test seam: the
    // configured first retry delay, recorded before the sleep is awaited.
    // Store writes only prove a round finished, not that the sleep began.
    // Bounded by REAL time (the probe rounds touch disk on blocking threads),
    // and the task must still be alive: a builder that returned or panicked
    // before sleeping must fail this test instead of hanging it.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "the builder task ended before entering its retry sleep"
        );
        if sleep_log
            .lock()
            .unwrap()
            .contains(&STARTUP_RETRY_INITIAL_DELAY)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the builder never entered its first retry sleep"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        *sleep_log.lock().unwrap(),
        vec![STARTUP_RETRY_INITIAL_DELAY],
        "the builder is inside its first retry sleep, and only that one"
    );
    token.cancel();
    assert!(
        task.await.expect("cancelled builder task joins"),
        "shutdown cancellation stops the startup builder"
    );
    // No later scripted round ran: the second round is still queued.
    assert_eq!(
        script.lock().unwrap().len(),
        1,
        "no scripted probe round is consumed after cancellation"
    );
    // Counterfactual: a retry that survived cancellation would consume the
    // second scripted round and bump the failure counter again.
    tokio::time::advance(Duration::from_secs(120)).await;
    let after = BridgeStore::load(store_path)
        .expect("reload store")
        .health_snapshot(&bridge)
        .expect("health record")
        .tcp_fails;
    assert_eq!(after, 1, "no further probe round runs after cancellation");
}

#[tokio::test(start_paused = true)]
async fn preserving_live_returns_after_one_round_and_keeps_live_health_unchanged() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let bridge = obfs4_line("203.0.113.23:443");
    let mut cfg = builder_test_config(&bridge);
    // A zero fail window means an accidental `note_probe_round(..., dead)`
    // would bump the seeded snapshot immediately, so the equality assert
    // below catches any live-health write.
    cfg.bridges.fail_window_mins = 0;
    cfg.bridges.max_fails = u32::MAX;
    cfg.write(&config_path).expect("write config");
    let store_path = BridgeStore::resolve_path(&config_path);
    let mut store = BridgeStore::load(store_path.clone()).expect("load store");
    store.note_probe_round(
        std::slice::from_ref(&bridge),
        &[(bridge.clone(), Duration::from_millis(7))],
        OffsetDateTime::now_utc(),
        Duration::ZERO,
        u32::MAX,
        u32::MAX,
    );
    store.save().expect("seed health record");
    let before = store.health_snapshot(&bridge).expect("seed snapshot");

    // The script holds exactly ONE round: a retry here would pop from an
    // empty script and panic, proving the single-round requirement.
    let error = with_startup_probe_script(
        vec![dead_round()],
        build_tor_settings_preserving_live(&cfg, &config_path, std::slice::from_ref(&bridge)),
    )
    .await
    .expect_err("a no-alive preserving-live round returns the startup error");
    assert!(
        error.to_string().contains("no reachable bridge"),
        "the familiar startup error is preserved: {error}"
    );

    let after = BridgeStore::load(store_path)
        .expect("reload store")
        .health_snapshot(&bridge)
        .expect("live health record remains");
    assert_eq!(
        after, before,
        "a live identity must never be recorded as a probe failure"
    );
}

// R2 review #1: an explicit preserving-live call with an EMPTY live list
// must still run exactly one round and return — the empty list is not a
// cold-start signal and must never trigger the retry loop's backoff sleeps.
#[tokio::test(start_paused = true)]
async fn preserving_live_with_empty_live_runs_one_dead_round_without_retrying() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let bridge = obfs4_line("203.0.113.25:443");
    let mut cfg = builder_test_config(&bridge);
    cfg.bridges.fail_window_mins = 0;
    cfg.bridges.max_fails = u32::MAX;
    cfg.write(&config_path).expect("write config");

    let sleeps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task_sleeps = sleeps.clone();
    // The script holds exactly ONE round: a retry here would exhaust it and
    // panic at the fail-closed seam, proving the single-round requirement.
    let error = STARTUP_RETRY_SLEEP_SIGNAL
        .scope(
            task_sleeps,
            with_startup_probe_script(
                vec![dead_round()],
                build_tor_settings_preserving_live(&cfg, &config_path, &[]),
            ),
        )
        .await
        .expect_err("an empty-live preserving-live round returns the startup error");
    assert!(
        error.to_string().contains("no reachable bridge"),
        "the familiar startup error is preserved: {error}"
    );
    assert!(
        sleeps.lock().unwrap().is_empty(),
        "preserving-live never enters a retry sleep, even with an empty live list"
    );
}

// With nothing live, a preserving-live round keeps the pre-retry source set
// (seeds), still as ONE round; with a live bridge it does not widen to seeds.
#[tokio::test(start_paused = true)]
async fn preserving_live_with_empty_live_still_probes_seeds_in_its_single_round() {
    let bridge_b = obfs4_line("203.0.113.51:443");
    let bridge_d = obfs4_line("203.0.113.52:443");
    for (live, expected_inputs) in [
        (
            Vec::new(),
            vec![vec![bridge_b.clone()], vec![bridge_d.clone()]],
        ),
        (vec![bridge_b.clone()], vec![vec![bridge_b.clone()]]),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("tor.ktav");
        let mut cfg = builder_test_config(&bridge_b);
        cfg.bridges.use_seeds = true;
        cfg.bridges.fail_window_mins = 0;
        cfg.bridges.max_fails = u32::MAX;
        cfg.write(&config_path).expect("write config");
        std::fs::write(dir.path().join("tor.seeds"), format!("{bridge_d}\n"))
            .expect("write seed file");

        // The script holds exactly the rounds the expected inputs consume: a
        // further probe would exhaust it and panic.
        let rounds = expected_inputs.iter().map(|_| dead_round()).collect();
        let (result, inputs) = with_startup_probe_script_and_input_log(
            rounds,
            build_tor_settings_preserving_live(&cfg, &config_path, &live),
        )
        .await;
        assert!(result.is_err(), "a round with no alive bridge is an error");
        assert_eq!(*inputs.lock().unwrap(), expected_inputs, "live={live:?}");
    }
}

// A seed that was `Unmeasured` this round (so not in `probed`) but is removed
// by the store's prune pass (failures accumulated earlier) must stay excluded
// from the next round's seed probe.
#[tokio::test(start_paused = true)]
async fn unmeasured_seed_removed_by_the_prune_pass_is_not_reprobed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let bridge_b = obfs4_line("203.0.113.41:443");
    let bridge_d = obfs4_line("203.0.113.42:443");
    let mut cfg = builder_test_config(&bridge_b);
    cfg.bridges.use_seeds = true;
    cfg.bridges.fail_window_mins = 0;
    cfg.bridges.max_fails = 3;
    cfg.write(&config_path).expect("write config");
    std::fs::write(dir.path().join("tor.seeds"), format!("{bridge_d}\n")).expect("write seeds");

    // D already carries `max_fails` failures (kept by a looser threshold).
    let mut store = BridgeStore::load(BridgeStore::resolve_path(&config_path)).expect("load store");
    for _ in 0..3 {
        store.note_probe_round(
            std::slice::from_ref(&bridge_d),
            &[],
            OffsetDateTime::now_utc(),
            Duration::ZERO,
            u32::MAX,
            u32::MAX,
        );
    }
    store.save().expect("seed failures for D");

    let (settings, inputs) = with_startup_probe_script_and_input_log(
        vec![
            // Round 1: configured [B] dead, then seeds [D] unmeasured.
            dead_round(),
            bridge_probe::ProbeRound {
                alive: Vec::new(),
                unmeasured: vec![bridge_d.clone()],
            },
            // Round 2: [B] dead again; D must not come back from the seeds.
            dead_round(),
            // Round 3: [B] answers.
            bridge_probe::ProbeRound {
                alive: vec![(bridge_b.clone(), Duration::from_millis(2))],
                unmeasured: Vec::new(),
            },
        ],
        build_tor_settings(&cfg, &config_path),
    )
    .await;
    let settings = settings.expect("the configured bridge answers on the third round");
    assert_eq!(settings.bridges, vec![bridge_b.clone()]);
    assert_eq!(
        *inputs.lock().unwrap(),
        vec![
            vec![bridge_b.clone()],
            vec![bridge_d],
            vec![bridge_b.clone()],
            vec![bridge_b],
        ],
        "D, pruned in round 1 while unmeasured, is not probed again in round 2"
    );
}

// R2 review #2: a pruned identity must stay excluded across retries even
// when the `.seeds` file still lists it. B is BOTH a config row and a seed;
// D is a distinct seed-only survivor. The store is pre-seeded with ONE dead
// failure for B, so the round-1 configured probe (dead) reaches
// `max_fails=2` and prunes B from store+config immediately, while D has
// only one dead failure after its first probe and stays inside its window.
// Because alive is empty and `use_seeds=true`, the same round 1 also loads
// and probes the seeds `[B, D]` (the seed branch does not filter the
// current round's `probed_keys`); that second dead round prunes B from the
// seed path too. The retry (round 3, the one that survives because D is
// distinct) then probes only `[D]` — proving B is not re-probed from the
// seeds cross-round — and returns Settings backed by D, never failing.
// (Note: round 1's seed branch probes B as well; this test does NOT assert
// same-round exclusion of the just-probed B — that is not production
// behavior.)
#[tokio::test(start_paused = true)]
async fn pruned_bridge_is_not_reprobed_from_seeds_and_retry_survives_on_distinct_seed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let bridge_b = obfs4_line("203.0.113.31:443");
    let bridge_d = obfs4_line("203.0.113.32:443");
    let mut cfg = Config::default();
    cfg.bridges.lines = vec![bridge_b.to_string()];
    cfg.bridges.use_seeds = true;
    cfg.bridges.auto_fetch = false;
    // The pre-seeded failure below means the FIRST actual dead probe of the
    // configured bridge reaches max_fails and prunes it; one dead probe
    // alone must NOT count as pruned (D must stay eligible for later rounds
    // after one failure).
    cfg.bridges.fail_window_mins = 0;
    cfg.bridges.max_fails = 2;
    cfg.write(&config_path).expect("write config");
    std::fs::write(
        dir.path().join("tor.seeds"),
        format!("{bridge_b}\n{bridge_d}\n"),
    )
    .expect("write seed file");

    // Pre-seed the store with one dead failure for the configured bridge B:
    // a high threshold keeps it unpruned here, so the round-1 dead probe
    // bumps it to max_fails and prunes it. A zero fail window means the
    // seeded failure is never rate-limited.
    let mut store = BridgeStore::load(BridgeStore::resolve_path(&config_path)).expect("load store");
    store.note_probe_round(
        std::slice::from_ref(&bridge_b),
        &[],
        OffsetDateTime::now_utc(),
        Duration::ZERO,
        u32::MAX,
        u32::MAX,
    );
    store.save().expect("seed one dead failure for B");

    let (settings, inputs) = with_startup_probe_script_and_input_log(
        vec![
            dead_round(),
            dead_round(),
            bridge_probe::ProbeRound {
                alive: vec![(bridge_d.clone(), Duration::from_millis(2))],
                unmeasured: Vec::new(),
            },
        ],
        build_tor_settings(&cfg, &config_path),
    )
    .await;
    let settings = settings.expect("the survivor seed answers on the retry round");
    assert_eq!(
        settings.bridges,
        vec![bridge_d.clone()],
        "the surviving seed bridge backs the returned Settings"
    );

    // Exact probe-measured inputs per call, matching real production
    // behavior: (1) the configured pool only `[B]` — B's seeded failure
    // makes this dead round prune it; (2) the SAME round's seed branch
    // `[B, D]` — alive was empty and `use_seeds` is true, and the seed
    // branch does not filter the current round's `probed_keys`, so B is
    // probed again from seeds here (this dead round prunes B from the
    // seed path too); (3) the retry `[D]` — B is now excluded cross-round
    // (the pruned identity is not re-probed from the seeds; without that
    // fix this third input would be `[B, D]`).
    assert_eq!(
        *inputs.lock().unwrap(),
        vec![
            vec![bridge_b.clone()],
            vec![bridge_b.clone(), bridge_d.clone()],
            vec![bridge_d.clone()],
        ],
        "inputs must be [B], [B,D] (same-round seed branch probes the \
         current round's probed keys), then [D] on the retry: the pruned \
         B must not be re-probed from the seeds in a later round \
         (counterfactual: without the cross-round exclusion, input 3 \
         would be [B, D])"
    );

    let reloaded = Config::load_with_override(Some(&config_path))
        .expect("reload pruned config")
        .into_config();
    let parsed = reloaded.bridges.parsed().expect("parse final bridges");
    assert!(
        !parsed.bridges.contains(&bridge_b),
        "the pruned bridge was removed from the config"
    );
    let store = BridgeStore::load(BridgeStore::resolve_path(&config_path)).expect("reload store");
    assert!(
        store.health_snapshot(&bridge_b).is_none(),
        "the pruned bridge's store entry was removed"
    );
    assert!(
        store.health_snapshot(&bridge_d).is_some(),
        "the survivor keeps its store entry (one dead round is not a prune)"
    );
}

// G1: the maintenance loop swaps out a live bridge the probe measured dead, so
// the round reports exactly those, not a live bridge the probe could not
// measure (`unmeasured`); the live failure never reaches the health store.
#[tokio::test(start_paused = true)]
async fn preserving_live_reports_only_the_live_bridges_measured_dead() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let [dead_live, alive_live, unmeasured_live, free] =
        ["71", "72", "73", "74"].map(|n| obfs4_line(&format!("203.0.113.{n}:443")));
    let mut cfg = builder_test_config(&dead_live);
    cfg.bridges.lines = [&dead_live, &alive_live, &unmeasured_live, &free]
        .map(|b| b.to_string())
        .to_vec();
    cfg.bridges.fail_window_mins = 0;
    cfg.bridges.max_fails = u32::MAX;
    cfg.write(&config_path).expect("write config");
    let mut store = BridgeStore::load(BridgeStore::resolve_path(&config_path)).expect("load store");
    store.note_probe_round(
        std::slice::from_ref(&dead_live),
        &[(dead_live.clone(), Duration::from_millis(7))],
        OffsetDateTime::now_utc(),
        Duration::ZERO,
        u32::MAX,
        u32::MAX,
    );
    store.save().expect("seed health record");
    let before = store.health_snapshot(&dead_live).expect("seed snapshot");

    let round = bridge_probe::ProbeRound {
        alive: vec![
            (alive_live.clone(), Duration::from_millis(3)),
            (free.clone(), Duration::from_millis(4)),
        ],
        unmeasured: vec![unmeasured_live.clone()],
    };
    let live = [dead_live.clone(), alive_live.clone(), unmeasured_live];
    let (settings, reported) = with_startup_probe_script(
        vec![round],
        build_tor_settings_preserving_live_with_pt(
            &cfg,
            &config_path,
            &live,
            PtBinary::Environment,
        ),
    )
    .await
    .expect("two bridges answered");

    assert_eq!(reported, vec![dead_live.clone()]);
    let mut answered = settings.bridges;
    answered.sort_by_key(ToString::to_string);
    assert_eq!(answered, vec![alive_live, free]);
    let after = BridgeStore::load(BridgeStore::resolve_path(&config_path))
        .expect("reload store")
        .health_snapshot(&dead_live)
        .expect("live health record remains");
    assert_eq!(after, before, "a live failure must not reach the store");
}
