//! Regression tests for cached read-side bridge-store access and shared bridge lists.

use std::collections::HashSet;

use super::*;

fn parse_bridge(index: usize) -> BridgeLine {
    format!(
        "webtunnel 192.0.2.{}:443 {:040x} url=https://bridge-{index}.example.test/x",
        index + 1,
        index + 1
    )
    .parse()
    .expect("well-formed bridge line")
}

fn test_ctx(tag: &str) -> (tempfile::TempDir, BridgeHealthContext, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let cfg_path = dir.path().join(format!("cfg-{tag}.ktav"));
    let ctx = BridgeHealthContext {
        config_path: Some(cfg_path),
        bridges_cfg: BridgesConfig::default(),
        resolver_policy: bridge_probe::ResolverPolicy::default(),
        stop: None,
    };
    let store_path = bridge_store_path(ctx.config_path.as_deref());
    (dir, ctx, store_path)
}

/// The JNI-facing cached loader shares one Arc for an unchanged store file and
/// replaces it after an independent handle saves different-length content.
#[test]
fn cached_loader_reuses_unchanged_parse_and_notices_external_save() {
    let (_dir, _ctx, store_path) = test_ctx("cached");
    let first_bridge = parse_bridge(0);
    let second_bridge = parse_bridge(1);
    let now = time::OffsetDateTime::now_utc();

    {
        let mut seed = BridgeStore::load(store_path.clone()).unwrap();
        seed.note_probe_round(
            std::slice::from_ref(&first_bridge),
            &[(first_bridge.clone(), Duration::from_millis(10))],
            now,
            Duration::from_secs(3600),
            24,
            5,
        );
        seed.save().unwrap();
    }

    let first = crate::jni_engine::load_bridge_store_logged(store_path.clone()).unwrap();
    let second = crate::jni_engine::load_bridge_store_logged(store_path.clone()).unwrap();
    assert!(
        Arc::ptr_eq(&first, &second),
        "unchanged store must reuse the cached Arc"
    );
    assert_eq!(first.healthiest_bridges(10), vec![first_bridge.clone()]);

    // Independent writer handle: load -> mutate -> save (atomic rename) with a
    // second entry, so the file length changes.
    {
        let mut writer = BridgeStore::load(store_path.clone()).unwrap();
        writer.note_probe_round(
            &[first_bridge.clone(), second_bridge.clone()],
            &[
                (first_bridge.clone(), Duration::from_millis(10)),
                (second_bridge.clone(), Duration::from_millis(20)),
            ],
            now,
            Duration::from_secs(3600),
            24,
            5,
        );
        writer.save().unwrap();
    }

    let third = crate::jni_engine::load_bridge_store_logged(store_path.clone()).unwrap();
    assert!(
        !Arc::ptr_eq(&first, &third),
        "external save must replace the cached snapshot"
    );
    let healthy = third.healthiest_bridges(10);
    assert!(healthy.contains(&first_bridge));
    assert!(healthy.contains(&second_bridge));
}

/// The async selection wrapper takes a shared list without copying it and keeps
/// retired filtering plus the active-pool cap.
#[tokio::test]
async fn select_active_probe_bridges_async_filters_retired_and_caps_pool() {
    let (_dir, ctx, store_path) = test_ctx("shared");
    let retired = parse_bridge(0);
    let now = time::OffsetDateTime::now_utc();
    {
        let mut store = BridgeStore::load(store_path.clone()).unwrap();
        store.note_permanent_failure_at(&retired, now);
        store.save().unwrap();
    }

    let configured: Arc<[BridgeLine]> = Arc::from(
        (0..MAX_ACTIVE_BRIDGES + 5)
            .map(parse_bridge)
            .collect::<Vec<_>>(),
    );

    let selected = select_active_probe_bridges_async(Arc::clone(&configured), &ctx).await;
    assert_eq!(selected.len(), MAX_ACTIVE_BRIDGES);
    assert!(
        !selected.contains(&retired),
        "retired bridge must be excluded"
    );
    assert!(selected.iter().all(|bridge| configured.contains(bridge)));

    // Repeated sync reads over the unchanged store agree with the async result.
    let sync_first = select_active_probe_bridges(&configured, &ctx);
    let sync_second = select_active_probe_bridges(&configured, &ctx);
    assert_eq!(sync_first, sync_second);
    assert_eq!(sync_first, selected);
}

/// The rotation background read paths stay consistent over an unchanged store
/// and notice an independent handle's save.
#[tokio::test]
async fn rotation_read_paths_see_external_store_writes() {
    use crate::engine::rotation::{
        needing_circuit_verification_async, select_topup_batch, select_topup_batch_async,
    };

    let (_dir, ctx, store_path) = test_ctx("rotation-reads");
    let retiring = parse_bridge(0);
    let other = parse_bridge(1);
    let new_due = parse_bridge(2);
    let now = time::OffsetDateTime::now_utc();

    // Seed: `retiring` is channel-proven, so it heads the top-up batch and is
    // the only bridge due for circuit verification.
    {
        let mut seed = BridgeStore::load(store_path.clone()).unwrap();
        seed.note_probe_round(
            &[retiring.clone(), other.clone()],
            &[
                (retiring.clone(), Duration::from_millis(10)),
                (other.clone(), Duration::from_millis(20)),
            ],
            now,
            Duration::from_secs(3600),
            24,
            5,
        );
        seed.note_channel_success_at(&retiring, now);
        seed.save().unwrap();
    }

    let configured: Arc<[BridgeLine]> =
        Arc::from(vec![retiring.clone(), other.clone(), new_due.clone()]);
    let exclude: HashSet<String> = HashSet::new();

    let first_batch = select_topup_batch_async(Arc::clone(&configured), &ctx, &exclude, 10).await;
    let second_batch = select_topup_batch_async(Arc::clone(&configured), &ctx, &exclude, 10).await;
    let sync_first = select_topup_batch(&configured, &ctx, &exclude, 10);
    let sync_second = select_topup_batch(&configured, &ctx, &exclude, 10);
    assert_eq!(first_batch, second_batch);
    assert_eq!(first_batch, sync_first);
    assert_eq!(sync_first, sync_second);
    assert!(first_batch.contains(&retiring));
    assert!(first_batch.contains(&other));
    assert!(first_batch.contains(&new_due));

    let first_due = needing_circuit_verification_async(&ctx, &configured).await;
    let second_due = needing_circuit_verification_async(&ctx, &configured).await;
    assert_eq!(first_due, second_due);
    assert_eq!(first_due, vec![retiring.clone()]);

    // Independent writer handle: load -> retire `retiring`, channel-prove
    // `new_due`, save (atomic rename with different-length content).
    {
        let mut writer = BridgeStore::load(store_path.clone()).unwrap();
        writer.note_probe_round(
            std::slice::from_ref(&new_due),
            &[(new_due.clone(), Duration::from_millis(30))],
            now,
            Duration::from_secs(3600),
            24,
            5,
        );
        writer.note_channel_success_at(&new_due, now);
        writer.note_permanent_failure_at(&retiring, now);
        writer.save().unwrap();
    }

    let next_batch = select_topup_batch_async(Arc::clone(&configured), &ctx, &exclude, 10).await;
    let next_sync = select_topup_batch(&configured, &ctx, &exclude, 10);
    assert_eq!(next_batch, next_sync);
    assert!(
        !next_batch.contains(&retiring),
        "retired bridge must leave the top-up batch"
    );
    assert!(next_batch.contains(&other));
    assert!(next_batch.contains(&new_due));

    let next_due = needing_circuit_verification_async(&ctx, &configured).await;
    assert_eq!(next_due, vec![new_due]);
}
