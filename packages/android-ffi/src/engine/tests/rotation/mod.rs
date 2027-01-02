use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::rotation::{
    needing_circuit_verification_async, reset_rotation_pool, select_topup_batch, PublishGate,
    ReprobeSweep,
};
use super::{BridgeHealthContext, BridgeLine, BridgeStore, BridgesConfig, WarmPool};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "engine-rotation-tests-{}-{}-{tag}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
    ));
    std::fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

fn parse_bridge(index: usize) -> BridgeLine {
    format!(
        "webtunnel 192.0.2.{}:443 {:040x} url=https://bridge-{index}.example.test/x",
        index + 1,
        index + 1
    )
    .parse()
    .expect("well-formed bridge line")
}

fn test_ctx(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, BridgeHealthContext) {
    let dir = unique_temp_dir(tag);
    let cfg_path = dir.join("cfg.ktav");
    let ctx = BridgeHealthContext {
        config_path: Some(cfg_path.clone()),
        bridges_cfg: BridgesConfig::default(),
        resolver_policy: bridge_probe::ResolverPolicy::default(),
        stop: None,
    };
    (dir, cfg_path, ctx)
}

/// Regression: the old `needing_circuit_verification_async` passed `|_| true`,
/// so store entries that are no longer configured could fill the batch.
#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)]
async fn circuit_verify_skips_unconfigured_bridges() {
    let _serial = super::bridges::lock_store_test_serial();
    let (dir, cfg_path, ctx) = test_ctx("circuit-verify-filter");
    let first = parse_bridge(0);
    let second = parse_bridge(1);
    let now = time::OffsetDateTime::now_utc();
    {
        let store_path = BridgeStore::resolve_path(cfg_path.as_path());
        let mut store = BridgeStore::load(store_path).expect("load empty store");
        store.note_probe_round(
            &[first.clone(), second.clone()],
            &[
                (first.clone(), Duration::from_millis(10)),
                (second.clone(), Duration::from_millis(20)),
            ],
            now,
            Duration::from_secs(3600),
            24,
            5,
        );
        store.note_channel_success_at(&first, now);
        store.note_channel_success_at(&second, now);
        store.save().expect("seed store");
    }

    let configured = vec![first.clone()];
    let due = needing_circuit_verification_async(&ctx, &configured).await;
    assert_eq!(due, vec![first]);
    let _ = std::fs::remove_dir_all(dir);
}

/// Regression: ranking only the proven-alive subset left the batch empty once
/// the proven bridges were all tried, so never-probed configured bridges were
/// never attempted again.
#[test]
fn topup_reaches_candidates_beyond_the_proven_top() {
    let _serial = super::bridges::lock_store_test_serial();
    let (dir, cfg_path, ctx) = test_ctx("topup-beyond-top");
    let all: Vec<BridgeLine> = (0..40).map(parse_bridge).collect();
    let first30 = &all[..30];
    let alive: Vec<(BridgeLine, Duration)> = first30
        .iter()
        .enumerate()
        .map(|(i, bridge)| (bridge.clone(), Duration::from_millis(10 + i as u64)))
        .collect();
    {
        let store_path = BridgeStore::resolve_path(cfg_path.as_path());
        let mut store = BridgeStore::load(store_path).expect("load empty store");
        store.note_probe_round(
            first30,
            &alive,
            time::OffsetDateTime::now_utc(),
            Duration::from_secs(3600),
            4,
            5,
        );
        store.save().expect("seed store");
    }

    let proven: HashSet<String> = first30.iter().map(|b| b.to_string()).collect();
    let mut exclude: HashSet<String> = HashSet::new();
    let mut rounds = Vec::new();
    for _ in 0..4 {
        let batch = select_topup_batch(&all, &ctx, &exclude, 10);
        for bridge in &batch {
            exclude.insert(bridge.to_string());
        }
        rounds.push(batch);
    }

    for round in &rounds[..3] {
        assert_eq!(round.len(), 10, "each round fills the batch");
        assert!(
            round.iter().all(|b| proven.contains(&b.to_string())),
            "rounds 1-3 stay within the proven top 30"
        );
    }
    assert_eq!(rounds[3], all[30..40].to_vec());
    let _ = std::fs::remove_dir_all(dir);
}

/// Regression: exclusion compared full strings while `healthiest_among`
/// matched canonical identities and returned stored lines, so a stored line
/// differing only in a non-identity param (e.g. `ver=`) bypassed the
/// exclusion and was returned again forever.
#[test]
fn topup_excludes_by_identity_and_returns_configured_lines() {
    let _serial = super::bridges::lock_store_test_serial();
    let (dir, cfg_path, ctx) = test_ctx("topup-identity-exclusion");
    let stored: BridgeLine =
        "webtunnel 192.0.2.1:443 0000000000000000000000000000000000000001 url=https://bridge-0.example.test/x ver=0.0.3"
            .parse()
            .expect("stored line parses");
    let configured: BridgeLine =
        "webtunnel 192.0.2.1:443 0000000000000000000000000000000000000001 url=https://bridge-0.example.test/x ver=0.0.4"
            .parse()
            .expect("configured line parses");
    assert_eq!(
        bridge_probe::bridge_identity(&stored),
        bridge_probe::bridge_identity(&configured)
    );
    assert_ne!(stored.to_string(), configured.to_string());
    {
        let store_path = BridgeStore::resolve_path(cfg_path.as_path());
        let mut store = BridgeStore::load(store_path).expect("load empty store");
        store.note_probe_round(
            std::slice::from_ref(&stored),
            &[(stored.clone(), Duration::from_millis(10))],
            time::OffsetDateTime::now_utc(),
            Duration::from_secs(3600),
            4,
            5,
        );
        store.save().expect("seed store");
    }
    let all = vec![configured.clone()];

    // The store ranks the bridge proven-alive; the caller must still get the
    // current configuration line, not the stored one.
    let first = select_topup_batch(&all, &ctx, &HashSet::new(), 10);
    assert_eq!(first, vec![configured.clone()]);

    // Excluding the configured line (what the watchdog does with a returned
    // line) must exclude the bridge even though the store's string differs.
    let exclude: HashSet<String> = HashSet::from([configured.to_string()]);
    assert!(
        select_topup_batch(&all, &ctx, &exclude, 10).is_empty(),
        "identity-based exclusion must drop the differently-spelled stored line"
    );

    // Excluding the stored spelling (what the old watchdog would have done)
    // must exclude the configured line too.
    let exclude: HashSet<String> = HashSet::from([stored.to_string()]);
    assert!(
        select_topup_batch(&all, &ctx, &exclude, 10).is_empty(),
        "a stored-spelling exclusion must still exclude the configured line"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Regression: the old reset branch kept the dead rotation list whenever the
/// warm-up produced nothing, so `set_active_bridges` was never called with the
/// now-empty pool.
#[test]
fn reset_with_nothing_warm_publishes_an_empty_list() {
    let dead = parse_bridge(0);
    let retired = parse_bridge(1);
    let fresh = parse_bridge(2);

    let mut rotation = vec![(dead.clone(), Duration::from_millis(50))];
    let pool = WarmPool {
        warmed: Vec::new(),
        retired: Vec::new(),
    };
    let published = reset_rotation_pool(&mut rotation, &pool);
    assert!(
        rotation.is_empty(),
        "nothing warm replaces the dead rotation list"
    );
    assert!(
        published.is_empty(),
        "an empty pool publishes an empty list"
    );

    let mut rotation = vec![
        (dead.clone(), Duration::from_millis(50)),
        (retired.clone(), Duration::from_millis(60)),
    ];
    let pool = WarmPool {
        warmed: Vec::new(),
        retired: vec![retired.clone()],
    };
    let published = reset_rotation_pool(&mut rotation, &pool);
    assert!(rotation.is_empty());
    assert!(published.is_empty());

    let mut rotation = vec![(retired.clone(), Duration::from_millis(60))];
    let pool = WarmPool {
        warmed: vec![(fresh.clone(), Duration::from_millis(5))],
        retired: vec![retired],
    };
    let published = reset_rotation_pool(&mut rotation, &pool);
    assert_eq!(rotation.len(), 1);
    assert_eq!(published, vec![fresh]);
}

/// Regression: overlapping re-probe sweeps were possible because nothing
/// tracked whether the previously spawned sweep was still running.
#[test]
fn reprobe_sweep_lock_blocks_overlap() {
    let flag = Arc::new(AtomicBool::new(false));
    let guard = ReprobeSweep::try_begin(&flag).expect("first sweep acquires the flag");
    assert!(flag.load(Ordering::SeqCst));
    assert!(ReprobeSweep::try_begin(&flag).is_none());
    drop(guard);
    assert!(!flag.load(Ordering::SeqCst));
    assert!(ReprobeSweep::try_begin(&flag).is_some());
}

/// A warm-up that finishes after a reset may not overwrite the list published
/// for the new channels.
#[test]
fn stale_publication_is_refused_after_reset() {
    let gate = PublishGate::new();
    let mut published = "";
    let before_reset = gate.epoch();
    gate.invalidate();
    let after_reset = gate.epoch();

    assert!(gate.publish_if_current(after_reset, || published = "post-reset"));
    assert!(!gate.publish_if_current(before_reset, || published = "pre-reset"));

    assert_eq!(published, "post-reset");
}

/// The check and the write share one critical section, so a reset cannot land
/// between them.
#[test]
fn a_reset_cannot_land_during_a_publication() {
    let gate = PublishGate::new();
    let epoch = gate.epoch();
    let mut held = false;

    assert!(gate.publish_if_current(epoch, || held = gate.is_held()));

    assert!(held);
    assert!(!gate.is_held());
}
