use super::*;
use crate::test_seams::{ParkedGate, Site, HANG_GUARD};
use crate::workers::{AdmissionWorkers, TestWorkers};
use std::sync::Arc;

fn variant(path: &str) -> BridgeLine {
    format!("webtunnel 9.9.9.9:443 1111111111111111111111111111111111111111 url=https://e.example/{path} ver=0.0.3")
        .parse()
        .unwrap()
}

#[test]
fn promotion_dedups_by_identity_in_config_and_within_batch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let mut cfg = Config::default();
    let old = variant("old");
    cfg.bridges.lines = vec![old.to_string()];
    cfg.write(&path).unwrap();
    let alias = |b: &BridgeLine| {
        let other: BridgeLine = b.to_string().replace("0.0.3", "0.0.4").parse().unwrap();
        assert_ne!(b.to_string(), other.to_string());
        assert_eq!(key_of(b), key_of(&other));
        other
    };
    let new = variant("new");
    let batch = [alias(&old), new.clone(), alias(&new)];
    assert_eq!(promote_bridges_in_config(&path, &batch, false).unwrap(), 1);
    let latest = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert_eq!(latest.bridges.lines, [old.to_string(), new.to_string()]);

    // A later promotion after removal must not erase the stale reader's mark.
    cfg.write_bridges(&path).unwrap();
    assert_eq!(
        promote_bridges_in_config(&path, &[variant("later")], false).unwrap(),
        1
    );
    let origins = bridge_store::DownloadedBridges::load(&path).unwrap();
    let stale = latest.bridges.parsed().unwrap().bridges;
    let marked: Vec<_> = stale.iter().filter(|b| origins.contains(b)).collect();
    assert_eq!(marked, [&new]);
    assert!(!origins.contains(&old));
    assert!(origins.contains(&alias(&new)));
    assert!(origins.contains(&variant("later")));
}

#[tokio::test]
async fn reloaded_promotion_denies_loopback_only_for_downloaded_identity() {
    // Same listening socket, distinct fingerprints: only provenance differs.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let manual: BridgeLine = format!("{addr} {}", "1".repeat(40)).parse().unwrap();
    let downloaded: BridgeLine = format!("{addr} {}", "2".repeat(40)).parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let mut cfg = Config::default();
    cfg.bridges.lines = vec![manual.to_string()];
    cfg.write(&path).unwrap();
    let batch = [manual.clone(), downloaded.clone()];
    assert_eq!(promote_bridges_in_config(&path, &batch, false).unwrap(), 1);

    let latest = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    let bridges = latest.bridges.parsed().unwrap().bridges;
    assert_eq!(bridges.len(), 2);
    assert!(bridges.contains(&manual) && bridges.contains(&downloaded));
    let origins = bridge_store::DownloadedBridges::load(&path).unwrap();
    assert!(origins.contains(&downloaded));
    assert!(!origins.contains(&manual));
    let policy = bridge_probe::ResolverPolicy {
        doh_enabled: false,
        system_fallback: false,
    };
    let round = origins.probe(bridges, Duration::from_secs(5), policy).await;
    assert!(round.unmeasured.is_empty());
    assert_eq!(round.alive.len(), 1);
    assert_eq!(round.alive[0].0, manual);
}

#[tokio::test]
async fn damaged_origins_block_promotion_and_startup_before_probing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let mut cfg = Config::default();
    cfg.bridges.lines = vec![variant("manual").to_string()];
    cfg.write(&path).unwrap();
    let companion = bridge_store::DownloadedBridges::resolve_path(&path);
    // Obstruct TempFileGuard creation without relying on platform permissions.
    let mut templock = companion.as_os_str().to_owned();
    templock.push(".templock");
    std::fs::create_dir(&templock).unwrap();
    let error = promote_bridges_in_config(&path, &[variant("blocked")], false).unwrap_err();
    assert!(error.to_string().contains("publishing downloaded origins"));
    std::fs::remove_dir(&templock).unwrap();
    let unchanged = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert_eq!(unchanged.bridges.lines, cfg.bridges.lines);
    std::fs::write(&companion, b"downloaded-bridges-v1\n").unwrap();
    assert!(promote_bridges_in_config(&path, &[variant("new")], false).is_err());
    let latest = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert_eq!(latest.bridges.lines, cfg.bridges.lines);
    let result = crate::tor_setup::FORBID_STARTUP_PROBE
        .scope((), crate::tor_setup::build_tor_settings(&latest, &path))
        .await;
    assert!(result
        .err()
        .unwrap()
        .to_string()
        .contains("downloaded bridge origins"));
}

#[tokio::test]
async fn confirmed_variant_retires_only_unproven_twins_in_both_lists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let pool = CandidatePool::resolve_path(&path);
    let mut cfg = Config::default();
    cfg.bridges.transport = "webtunnel".into();
    let old = variant("old");
    let proven = variant("proven");
    let new = variant("new");
    cfg.bridges.lines = vec![old.to_string()];
    cfg.write(&path).unwrap();
    let probe: ProbeCheck<'static> = Box::new(|_| {
        Box::pin(async {
            bridge_probe::Outcome::Reachable {
                latency: Duration::ZERO,
            }
        })
    });
    let channel: ChannelCheck<'static> =
        Box::new(|b, _| Box::pin(async move { *b != variant("old") }));
    let workers = AdmissionWorkers::default();
    for candidate in [&proven, &new] {
        CandidatePool::transaction(&pool, |p| {
            p.merge([old.clone(), candidate.clone()], &HashSet::new())
        })
        .unwrap();
        let added = drain_with(&path, 2, Some(&channel), &probe, &workers)
            .await
            .unwrap();
        assert_eq!(added, 1);
        assert!(CandidatePool::load(pool.clone()).unwrap().is_empty());
    }
    let latest = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert_eq!(latest.bridges.lines, [proven.to_string(), new.to_string()]);
}

#[tokio::test]
async fn prune_floor_keeps_proof_through_reload_and_twin_cleanup() {
    use bridge_store::BridgeStore;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let channel = variant("channel");
    let verified = variant("verified");
    let stale = variant("stale");
    let new = variant("new");
    let configured = [channel.clone(), verified.clone(), stale.clone()];
    let mut cfg = Config::default();
    cfg.bridges.transport = "webtunnel".into();
    cfg.bridges.max_fails = 1;
    cfg.bridges.max_circuit_fails = 1;
    cfg.bridges.lines = configured.iter().map(ToString::to_string).collect();
    cfg.write(&path).unwrap();

    let resolved = BridgeStore::resolve_path(&path);
    let mut store = BridgeStore::load(resolved.clone()).unwrap();
    let now = time::OffsetDateTime::from_unix_timestamp(3_000_000).unwrap();
    for b in [&channel, &verified, &stale, &new] {
        store.note_source_at(b, "fixture", now);
    }
    store.note_channel_success_at(&channel, now);
    store.note_circuit_verified_at(&verified, now);
    store.note_channel_success_at(&new, now);
    assert!(store.note_circuit_failure_at(&verified, now, Duration::ZERO));
    store.save().unwrap();
    drop(store);

    // Only stale would survive. The verified twin answers TCP but hits
    // the circuit threshold; the channel twin fails its TCP probe.
    let alive = [
        (verified.clone(), Duration::ZERO),
        (stale.clone(), Duration::ZERO),
    ];
    let ranked = crate::tor_setup::update_health_and_prune(
        &path,
        &configured,
        &alive,
        &cfg,
        None,
        &configured,
    )
    .await
    .unwrap();
    assert_eq!(ranked, [stale]);
    let reload = || {
        Config::load_with_override(Some(&path))
            .unwrap()
            .into_config()
    };
    assert_eq!(reload().bridges.lines, cfg.bridges.lines);
    let mut store = BridgeStore::load(resolved.clone()).unwrap();
    assert!(!store.has_confirmation_history(&configured[2]));
    for b in [&channel, &verified] {
        assert!(store.has_confirmation_history(b));
        assert!(store.health_snapshot(b).is_none());
        assert!(!store.is_retired(b));
    }
    assert_eq!(store.channel_proven_bridges(10), std::slice::from_ref(&new));

    // Fresh TCP observations restore eligibility without reviving channel
    // credit. Persist again so cleanup reads history alongside live rows.
    let retry = [channel.clone(), verified.clone()];
    let replies = retry.clone().map(|b| (b, Duration::ZERO));
    assert!(store
        .note_probe_round(&retry, &replies, now, Duration::ZERO, 1, 1)
        .is_empty());
    store.save().unwrap();
    let reloaded = BridgeStore::load(resolved).unwrap();
    assert_eq!(reloaded.healthiest_among(&retry, 2).len(), 2);
    assert_eq!(
        reloaded.channel_proven_bridges(10),
        std::slice::from_ref(&new)
    );
    for b in &retry {
        assert!(reloaded.has_confirmation_history(b));
        assert_eq!(reloaded.channel_ok_count(b), 0);
        assert_eq!(reloaded.verified_count(b), 0);
        assert_eq!(reloaded.ok_count(b), 1);
    }

    // Removing the TCP-only control proves cleanup actually ran.
    let promoted = std::slice::from_ref(&new);
    assert_eq!(promote_bridges_in_config(&path, promoted, true).unwrap(), 1);
    assert_eq!(
        reload().bridges.lines,
        [channel.to_string(), verified.to_string(), new.to_string()]
    );
}

#[tokio::test]
async fn acknowledged_confirmation_survives_delayed_publish_in_both_lists() {
    use crate::bridge_store_writer::StoreWriter;
    use bridge_store::BridgeStore;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let pool = CandidatePool::resolve_path(&path);
    let old = variant("old");
    let new = variant("new");
    let mut cfg = Config::default();
    cfg.bridges.transport = "webtunnel".into();
    cfg.bridges.lines = vec![old.to_string()];
    cfg.write(&path).unwrap();
    CandidatePool::transaction(&pool, |p| {
        p.merge([old.clone(), new.clone()], &HashSet::new())
    })
    .unwrap();

    // Pause after the replacement is recorded, before either retirement.
    let gate = ParkedGate::arm(Site::ConfigPromotion, &path);
    let drain_path = path.clone();
    let drain = tokio::spawn(async move {
        let probe: ProbeCheck<'static> = Box::new(|_| {
            Box::pin(async {
                bridge_probe::Outcome::Reachable {
                    latency: Duration::ZERO,
                }
            })
        });
        let channel: ChannelCheck<'static> =
            Box::new(|b, _| Box::pin(async move { *b == variant("new") }));
        drain_with(
            &drain_path,
            2,
            Some(&channel),
            &probe,
            &AdmissionWorkers::default(),
        )
        .await
    });
    let wait = gate.clone();
    tokio::task::spawn_blocking(move || wait.wait_parked(HANG_GUARD))
        .await
        .unwrap();
    let resolved = BridgeStore::resolve_path(&path);
    let (release, held) = tokio::sync::oneshot::channel::<()>();
    let held = std::sync::Mutex::new(Some(held));
    let writer = StoreWriter::spawn(
        resolved.clone(),
        Arc::new(move |store| {
            if let Some(rx) = held.lock().unwrap().take() {
                let _ = rx.blocking_recv();
            }
            store.save()
        }),
        Duration::from_millis(10),
    );
    let ack = writer
        .apply(|store| {
            let old = variant("old");
            let now = time::OffsetDateTime::now_utc();
            store.note_probe_round(
                std::slice::from_ref(&old),
                &[(old.clone(), Duration::ZERO)],
                now,
                Duration::ZERO,
                u32::MAX,
                u32::MAX,
            );
            store.note_channel_success_at(&old, now);
        })
        .await;
    gate.release();
    ack.unwrap();
    let result = tokio::time::timeout(HANG_GUARD, drain).await;
    let stale = BridgeStore::load(resolved.clone()).unwrap();
    release.send(()).unwrap();
    writer.close().await.unwrap();
    assert_eq!(result.unwrap().unwrap().unwrap(), 1);
    assert_eq!(stale.channel_ok_count(&old), 0);
    assert!(stale.channel_ok_count(&new) > 0);
    assert!(BridgeStore::load(resolved).unwrap().channel_ok_count(&old) > 0);
    let latest = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert_eq!(latest.bridges.lines, [old.to_string(), new.to_string()]);
    assert_eq!(CandidatePool::load(pool).unwrap().into_bridges(), vec![old]);
}

#[tokio::test]
async fn only_productive_rounds_spend_persistent_deferrals() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let pool = CandidatePool::resolve_path(&path);
    let mut cfg = Config::default();
    cfg.bridges.transport = "webtunnel".into();
    cfg.write(&path).unwrap();
    let retry = variant("retry");
    let probe: ProbeCheck<'static> = Box::new(|b| {
        Box::pin(async move {
            if *b == variant("retry") {
                bridge_probe::Outcome::Unmeasured {
                    reason: "offline".into(),
                }
            } else {
                bridge_probe::Outcome::Reachable {
                    latency: Duration::ZERO,
                }
            }
        })
    });
    let workers = AdmissionWorkers::default();
    for round in 1..=3 {
        let mut control = variant("control");
        control.fingerprint = Some(format!("{round:040x}"));
        CandidatePool::transaction(&pool, |p| {
            p.merge([retry.clone(), control], &HashSet::new())
        })
        .unwrap();
        assert_eq!(
            drain_with(&path, 2, None, &probe, &workers).await.unwrap(),
            1
        );
        for _ in 0..4 {
            assert_eq!(
                drain_with(&path, 2, None, &probe, &workers).await.unwrap(),
                0
            );
        }
        let left = CandidatePool::load(pool.clone()).unwrap().take(2);
        if round < 3 {
            assert_eq!(left, std::slice::from_ref(&retry));
        } else {
            assert!(left.is_empty());
        }
    }
}

#[tokio::test]
async fn cancelled_drain_keeps_promotion_worker_owned() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let mut cfg = Config::default();
    cfg.bridges.transport = "webtunnel".into();
    cfg.write(&path).unwrap();
    let candidate: BridgeLine = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/bridge".parse().unwrap();
    let pool_path = CandidatePool::resolve_path(&path);
    let mut pool = CandidatePool::load(pool_path.clone()).unwrap();
    assert_eq!(pool.merge([candidate.clone()], &HashSet::new()), 1);
    pool.save().unwrap();

    let gate = ParkedGate::arm(Site::ConfigPromotion, &path);
    let registry = Arc::new(TestWorkers::default());
    let owner = registry.clone();
    let drain_path = path.clone();
    let outer = tokio::spawn(async move {
        owner
            .scope(async move {
                let probe: ProbeCheck<'static> = Box::new(|_| {
                    Box::pin(async {
                        bridge_probe::Outcome::Reachable {
                            latency: Duration::from_millis(10),
                        }
                    })
                });
                drain_with(&drain_path, 1, None, &probe, &AdmissionWorkers::default()).await
            })
            .await
    });
    let wait = gate.clone();
    tokio::task::spawn_blocking(move || wait.wait_parked(HANG_GUARD))
        .await
        .unwrap();
    outer.abort();
    assert!(outer.await.unwrap_err().is_cancelled());
    let slot = gate
        .promotion_slot()
        .expect("promotion observed")
        .expect("tracked promotion");
    assert!(registry.owns_pending(&slot).await);
    let mut join = Box::pin(registry.join());
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(join.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(join);
    gate.release();
    tokio::time::timeout(HANG_GUARD, registry.join())
        .await
        .unwrap()
        .unwrap();
    assert!(registry.cleared(&slot).await);
    assert_eq!(registry.pending_count().await, 0);
    let latest = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert!(latest
        .bridges
        .parsed()
        .unwrap()
        .bridges
        .contains(&candidate));
    let mut pool = CandidatePool::load(pool_path).unwrap();
    assert_eq!(pool.take(1), vec![candidate]);
}
