use super::*;

/// A directory failure during storage acquisition must leave metadata clean
/// and recover through the background retry loop once the path is usable.
#[tokio::test(start_paused = true)]
async fn directory_failure_followed_by_success_creates_client() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("global/owners-v1");
    std::fs::create_dir_all(blocker.parent().unwrap()).unwrap();
    std::fs::write(&blocker, b"block").unwrap();
    let mut registry = registry(dir.path());
    registry.bootstrap_hook = Some(Arc::new(|| Box::pin(async {})));
    registry.retry_interval = START_RETRY_INTERVAL;
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    registry.test_spawn_counter = Some(Arc::clone(&starts));
    let started = move || starts.load(std::sync::atomic::Ordering::SeqCst);
    let registry = Arc::new(registry);
    let pre = endpoint("recovering");
    let handle = registry
        .start_background(vec![pre.clone()])
        .await
        .expect("batch");
    handle.await.unwrap();
    assert!(!registry.is_ready(&Some(pre.clone())).await);
    let entry = {
        let state = registry.state.lock().await;
        state
            .entries
            .iter()
            .find(|entry| entry.pre == Some(pre.clone()))
            .cloned()
            .expect("entry")
    };
    {
        let state = entry.state.lock().await;
        assert!(state.failed);
        assert!(!state.attempted);
        assert!(state.tunnel.is_none());
        assert!(state.slot.is_none());
    }
    assert_eq!(registry.state.lock().await.start_retries.len(), 1);
    // Let the retry loop register its first sleep at the current paused time.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    std::fs::remove_file(&blocker).unwrap();
    tokio::time::advance(START_RETRY_INTERVAL - Duration::from_secs(1)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(started(), 1, "the retry must wait for the full interval");
    let notified = registry.test_ready_notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_secs(5), notified)
        .await
        .expect("the failed owner never recovered");
    assert_eq!(started(), 2);
    {
        let state = entry.state.lock().await;
        assert!(state.tunnel.is_some());
        assert!(!state.failed);
    }
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
}

/// Selections and background batches over an already-ready pool must not
/// re-validate the PT proxy.
#[tokio::test]
async fn ready_pool_runs_no_pt_check() {
    let dir = tempfile::tempdir().unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let settings = Settings {
        pre_endpoint: Some(endpoint("global")),
        stock_pt_proxy: true,
        bridges: vec![
            "obfs4 192.0.2.1:443 1111111111111111111111111111111111111111 cert=AAA iat-mode=0"
                .parse()
                .unwrap(),
        ],
        pt_binary: Some(std::env::current_exe().unwrap()),
        state_dir: Some(dir.path().join("global")),
        ..Default::default()
    };
    let tor = TorTunnel::create_unbootstrapped_with(settings.clone()).unwrap();
    let mut registry = OwnerRegistry::new(TorHandle::new(tor), settings).unwrap();
    registry.bootstrap_hook = Some(Arc::new(|| Box::pin(async {})));
    let registry = Arc::new(registry);
    let handle = registry
        .start_background(vec![endpoint("a"), endpoint("b")])
        .await
        .expect("batch");
    handle.await.unwrap();
    assert!(registry.is_ready(&Some(endpoint("a"))).await);
    assert!(registry.is_ready(&Some(endpoint("b"))).await);
    let checks = |registry: &Arc<OwnerRegistry>| {
        registry
            .pt_check_count
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    assert!(checks(&registry) >= 1);
    let checks_before = checks(&registry);
    registry.select_endpoint(Some(endpoint("a"))).await.unwrap();
    assert_eq!(checks(&registry), checks_before);
    registry.select_endpoint(Some(endpoint("b"))).await.unwrap();
    assert_eq!(checks(&registry), checks_before);
    assert!(registry
        .start_background(vec![endpoint("a"), endpoint("b")])
        .await
        .is_none());
    assert_eq!(checks(&registry), checks_before);
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
    let error = registry
        .select_endpoint(Some(endpoint("a")))
        .await
        .err()
        .expect("registry is closed");
    assert!(error.to_string().contains("registry is closed"));
    let error = registry
        .reserve(Some(endpoint("a")))
        .await
        .err()
        .expect("registry is closed");
    assert!(error.to_string().contains("registry is closed"));
    assert_eq!(checks(&registry), checks_before);
}
