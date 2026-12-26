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
