use super::*;

use std::future::Future;

fn endpoint(password: &str) -> Socks5PreEndpoint {
    Socks5PreEndpoint::new(
        "127.0.0.1:1080".parse().unwrap(),
        Some(("alice".into(), password.into())),
    )
}

fn registry(dir: &std::path::Path) -> OwnerRegistry {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let settings = Settings {
        pre_endpoint: Some(endpoint("global")),
        bridges: vec!["192.0.2.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01"
            .parse()
            .unwrap()],
        state_dir: Some(dir.join("global")),
        ..Default::default()
    };
    let tor = TorTunnel::create_unbootstrapped_with(settings.clone()).unwrap();
    OwnerRegistry::new(TorHandle::new(tor), settings).unwrap()
}

#[tokio::test]
async fn the_main_clients_own_endpoint_selects_the_main_client() {
    let dir = tempfile::tempdir().unwrap();
    let registry = registry(dir.path());
    let owner = registry
        .select_endpoint(Some(endpoint("global")))
        .await
        .unwrap();
    assert!(owner.global_handle().is_some());
    assert!(registry.state.lock().await.entries.is_empty());
}

async fn failed_entry_with_tunnel(
    registry: &OwnerRegistry,
    dir: &std::path::Path,
    name: &str,
) -> Arc<Entry> {
    let entry = registry
        .reserve(Some(endpoint(name)))
        .await
        .unwrap()
        .unwrap();
    let mut settings = registry.settings.as_ref().unwrap().clone();
    settings.state_dir = Some(dir.join(name));
    let tunnel = TorTunnel::create_unbootstrapped_with(settings).unwrap();
    {
        let mut state = entry.state.lock().await;
        state.attempted = true;
        state.failed = true;
        state.slot = Some(1);
        state.tunnel = Some(tunnel);
    }
    entry
}

#[tokio::test]
async fn readiness_follows_the_state_of_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let registry = registry(dir.path());
    assert!(registry.is_ready(&Some(endpoint("global"))).await);
    assert!(!registry.is_ready(&Some(endpoint("unknown"))).await);
    let entry = failed_entry_with_tunnel(&registry, dir.path(), "owner").await;
    let pre = Some(endpoint("owner"));
    assert!(
        !registry.is_ready(&pre).await,
        "a failed owner is not ready"
    );
    entry.state.lock().await.failed = false;
    entry
        .ready
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(registry.is_ready(&pre).await);
    let busy = entry.state.lock().await;
    assert!(
        registry.is_ready(&pre).await,
        "readiness is answered even while the state lock is held"
    );
    drop(busy);
}

/// `is_ready` must not depend on the entry state lock: it answers via the
/// atomic readiness flag even while a selection holds the entry locked.
#[tokio::test]
async fn is_ready_answers_while_an_entry_state_lock_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(registry(dir.path()));
    let pre = endpoint("adopted");
    let mut settings = registry.settings.as_ref().unwrap().clone();
    settings.state_dir = Some(dir.path().join("adopted"));
    let tunnel = TorTunnel::create_unbootstrapped_with(settings).unwrap();
    registry.adopt_started(pre.clone(), tunnel, false).await;
    assert!(registry.is_ready(&Some(pre.clone())).await);
    let entry = registry
        .state
        .lock()
        .await
        .entries
        .iter()
        .find(|entry| entry.pre == Some(pre.clone()))
        .cloned()
        .unwrap();
    let guard = entry.state.lock().await;
    assert!(
        registry.is_ready(&Some(pre)).await,
        "readiness must not depend on the entry state lock"
    );
    drop(guard);
    registry.close().await.unwrap();
}

#[tokio::test]
async fn sdk11_server_revive_tasks_are_retained_deduplicated_and_joined() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    registry.revive_hook = Some(Arc::new(|| Box::pin(std::future::pending())));
    let entry = failed_entry_with_tunnel(&registry, dir.path(), "sdk11-revive").await;
    let registry = Arc::new(registry);

    registry.revive(endpoint("sdk11-revive")).await;
    assert_eq!(registry.state.lock().await.revivals.len(), 1);
    registry.revive(endpoint("sdk11-revive")).await;
    assert_eq!(
        registry.state.lock().await.revivals.len(),
        1,
        "only one retry is retained for an endpoint"
    );

    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
    assert!(registry.state.lock().await.revivals.is_empty());
    assert!(entry.state.lock().await.tunnel.is_none());
}

#[tokio::test]
async fn a_successful_retry_revives_a_failed_owner_without_a_new_slot() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    registry.revive_hook = Some(Arc::new(|| Box::pin(async { Ok(()) })));
    let entry = failed_entry_with_tunnel(&registry, dir.path(), "revive").await;
    registry.revive_inner(endpoint("revive")).await;
    let state = entry.state.lock().await;
    assert!(!state.failed);
    assert_eq!(state.slot, Some(1), "the storage slot is reused");
    assert!(state.tunnel.is_some());
}

#[tokio::test]
async fn a_failed_retry_keeps_the_owner_failed() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    registry.revive_hook = Some(Arc::new(|| {
        Box::pin(async { Err(anyhow!("still unreachable")) })
    }));
    let entry = failed_entry_with_tunnel(&registry, dir.path(), "still-down").await;
    registry.revive_inner(endpoint("still-down")).await;
    assert!(entry.state.lock().await.failed);
}

#[tokio::test]
async fn retry_ignores_owners_that_never_built_a_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = calls.clone();
    registry.revive_hook = Some(Arc::new(move || {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }));
    let entry = registry
        .reserve(Some(endpoint("no-tunnel")))
        .await
        .unwrap()
        .unwrap();
    {
        let mut state = entry.state.lock().await;
        state.attempted = true;
        state.failed = true;
    }
    registry.revive_inner(endpoint("no-tunnel")).await;
    registry.revive_inner(endpoint("never-reserved")).await;
    assert!(entry.state.lock().await.failed);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn background_start_builds_only_clients_that_are_not_started() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    registry.bootstrap_hook = Some(Arc::new(|| Box::pin(async {})));
    let registry = Arc::new(registry);
    assert!(
        registry
            .start_background(vec![endpoint("global")])
            .await
            .is_none(),
        "the main client needs no owner"
    );
    let handle = registry
        .start_background(vec![endpoint("first"), endpoint("second")])
        .await
        .expect("two fresh clients");
    handle.await.unwrap();
    assert!(registry.is_ready(&Some(endpoint("first"))).await);
    assert!(registry.is_ready(&Some(endpoint("second"))).await);
    assert!(
        registry
            .start_background(vec![endpoint("first"), endpoint("second")])
            .await
            .is_none(),
        "started clients are not started again"
    );
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
}

/// RT-01: close joins stored backgrounds without holding the state lock across
/// the join, even when a background task ignores cancellation and parks close.
#[tokio::test]
async fn close_joins_backgrounds_without_holding_the_state_lock() {
    use tokio::task::JoinHandle;

    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(registry(dir.path()));
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let parked: JoinHandle<()> = tokio::spawn(async move {
        // Ignores cancellation: close must join it without holding the state lock.
        let _ = release_rx.await;
    });
    registry.joins.lock().await.push(parked);

    let closer = tokio::spawn({
        let registry = Arc::clone(&registry);
        async move { registry.close().await }
    });
    // Wait until close marks the registry closed (starts joining).
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let state = registry.state.lock().await;
            if state.closed {
                break;
            }
            drop(state);
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("close never marked the registry closed");
    // Parked handle is still unfinished while close is parked in the join.
    assert!(!closer.is_finished());
    // Close parked in the join: it must not hold the state lock across it.
    let state = tokio::time::timeout(Duration::from_millis(100), registry.state.lock())
        .await
        .expect("close holds the state lock while joining backgrounds");
    assert!(state.start_retries.is_empty());
    drop(state);

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), closer)
        .await
        .expect("close never finished after the background task ended")
        .unwrap()
        .unwrap();
    assert!(registry.joins.lock().await.is_empty());
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_failed_background_start_is_retried_until_the_member_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    registry.revive_hook = Some(Arc::new(|| Box::pin(async { Ok(()) })));
    registry.retry_interval = Duration::ZERO;
    let entry = failed_entry_with_tunnel(&registry, dir.path(), "retry-me").await;
    let registry = Arc::new(registry);

    let pre = Some(endpoint("retry-me"));
    let _ = registry.start_background(vec![endpoint("retry-me")]).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !registry.is_ready(&pre).await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the failed member never came back");
    assert!(!entry.state.lock().await.failed);
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
    assert!(registry.state.lock().await.start_retries.is_empty());
}

#[tokio::test]
async fn overlapping_background_starts_deduplicate_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&starts);
    registry.bootstrap_hook = Some(Arc::new(move || {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {})
    }));
    let registry = Arc::new(registry);
    let pres = vec![endpoint("first"), endpoint("second")];
    let (first, second) = {
        let (a, b) = (Arc::clone(&registry), Arc::clone(&registry));
        tokio::join!(a.start_background(pres.clone()), b.start_background(pres))
    };
    // Both batch futures completed inside a single poll (every inner await
    // was uncontended), so no spawned constructor has been driven yet.
    let monitors = [first.as_ref(), second.as_ref()]
        .into_iter()
        .filter(|handle| handle.is_some())
        .count();
    assert_eq!(monitors, 1, "exactly one batch scheduled the endpoints");
    for name in ["first", "second"] {
        let entry = registry
            .reserve(Some(endpoint(name)))
            .await
            .unwrap()
            .unwrap();
        let state = entry.state.lock().await;
        assert!(state.scheduled, "{name} was scheduled exactly once");
        assert!(
            !state.attempted,
            "{name} is not built before tasks are polled"
        );
    }
    assert_eq!(
        starts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no constructor ran before the schedule marks were observable"
    );
    for handle in [first, second].into_iter().flatten() {
        handle.await.unwrap();
    }
    assert_eq!(
        starts.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "each endpoint is built exactly once across the overlapping batches"
    );
    assert!(registry.is_ready(&Some(endpoint("first"))).await);
    assert!(registry.is_ready(&Some(endpoint("second"))).await);
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
}

#[tokio::test]
async fn background_start_limit_is_shared_across_batches() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let max_in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Counts hooks actually entered by blocking closures (not just spawned).
    let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (counter, max, hook_entered) = (
        Arc::clone(&in_flight),
        Arc::clone(&max_in_flight),
        Arc::clone(&entered),
    );
    registry.bootstrap_hook = Some(Arc::new(move || {
        let mut gate = gate_rx.clone();
        let (counter, max, hook_entered) = (
            Arc::clone(&counter),
            Arc::clone(&max),
            Arc::clone(&hook_entered),
        );
        Box::pin(async move {
            let now = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            max.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
            // Published last: `entered >= 3` must imply all three are counted
            // in-flight and parked, not merely entered.
            hook_entered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            while !*gate.borrow_and_update() {
                if gate.changed().await.is_err() {
                    break;
                }
            }
            counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        })
    }));
    // Registry-wide counter incremented exactly at constructor spawn.
    let spawned = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    registry.test_spawn_counter = Some(Arc::clone(&spawned));
    let registry = Arc::new(registry);
    let names = ["a1", "a2", "a3", "b1", "b2", "b3"];
    let mut entries = Vec::new();
    for name in names {
        entries.push(
            registry
                .reserve(Some(endpoint(name)))
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let (done_a, done_b) = {
        let (a, b) = (Arc::clone(&registry), Arc::clone(&registry));
        let batch_a: Vec<_> = names[..3].iter().map(|name| endpoint(name)).collect();
        let batch_b: Vec<_> = names[3..].iter().map(|name| endpoint(name)).collect();
        tokio::join!(a.start_background(batch_a), b.start_background(batch_b))
    };
    // Park every constructor before releasing any. All six entry locks held
    // means each select_inner branch was polled; with the shared semaphore
    // exactly three constructors have spawned — a removed or per-batch
    // semaphore lets all six spawn. Bounded so a regression cannot hang.
    let park = tokio::time::timeout_at(Instant::now() + Duration::from_secs(10), async {
        loop {
            let mut all_held = true;
            for entry in &entries {
                let Ok(uncontended) = entry.state.try_lock() else {
                    continue;
                };
                drop(uncontended);
                all_held = false;
            }
            if all_held && entered.load(std::sync::atomic::Ordering::SeqCst) >= 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        park.is_ok(),
        "constructors park before the gate opens: locks held, 3 hooks entered"
    );
    assert_eq!(
        spawned.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "only START_CONCURRENCY constructors spawn while the rest wait for permits"
    );
    // A real on-demand first-use selection now contends with the held
    // background slots. try_lock failing on an unfinished selection proves
    // it is queued on the shared limit (it holds the entry state lock).
    let on_demand = tokio::spawn({
        let registry = Arc::clone(&registry);
        async move { registry.select_endpoint(Some(endpoint("ondemand"))).await }
    });
    let queued = tokio::time::timeout_at(Instant::now() + Duration::from_secs(10), async {
        loop {
            let entry = {
                let state = registry.state.lock().await;
                state
                    .entries
                    .iter()
                    .find(|entry| entry.pre == Some(endpoint("ondemand")))
                    .cloned()
            };
            if entry.is_some_and(|entry| {
                entry.state.try_lock().is_err()
                    && !entry.ready.load(std::sync::atomic::Ordering::Acquire)
                    && !on_demand.is_finished()
            }) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        queued.is_ok(),
        "the on-demand selection must queue while the three background slots are held"
    );
    assert_eq!(
        spawned.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "the queued on-demand selection must not spawn a fourth constructor yet"
    );
    assert!(
        !registry.is_ready(&Some(endpoint("ondemand"))).await,
        "a queued owner is not ready"
    );
    // Release all six together: they still contend for one shared limit.
    gate_tx.send(true).ok();
    for handle in [done_a, done_b].into_iter().flatten() {
        handle.await.unwrap();
    }
    on_demand.await.unwrap().unwrap();
    assert_eq!(
        spawned.load(std::sync::atomic::Ordering::SeqCst),
        7,
        "all six endpoints and the on-demand selection spawned exactly one constructor"
    );
    assert_eq!(
        max_in_flight.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "overlapping batches together start at most START_CONCURRENCY clients"
    );
    for name in names {
        assert!(
            registry.is_ready(&Some(endpoint(name))).await,
            "{name} ready"
        );
    }
    assert!(
        registry.is_ready(&Some(endpoint("ondemand"))).await,
        "the on-demand owner becomes ready only after its constructor ran"
    );
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
}

/// In-memory tracing capture for supervision-event assertions.
#[derive(Clone, Default)]
struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Abnormal background batch (injected panic after its constructors really
/// completed): the supervision scan classifies the monitor as panicked,
/// retains it payload-free for the join, and close still fails via the
/// stored batch handle carrying the original panic.
#[tokio::test]
async fn abnormal_background_batch_is_visible_to_supervision_and_to_close() {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt::Subscriber::builder()
            .with_ansi(false)
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::ERROR)
            .finish(),
    );
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    registry.bootstrap_hook = Some(Arc::new(|| Box::pin(async {})));
    registry
        .test_panic_in_batch
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let registry = Arc::new(registry);
    let owner = producers::ProducerTasks::for_test(CancellationToken::new());
    let start = registry
        .start_background(vec![endpoint("abnormal")])
        .await
        .expect("one fresh client");
    // Production registration path: a finite named producer under supervision.
    owner.add_finite_named("pre-pool-start", start);

    // Actual supervision scan, driven repeatedly until the monitor is reaped.
    tokio::time::timeout(Duration::from_secs(60), async {
        while owner.has_retained_handle().await {
            owner.supervise_once().await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the abnormal batch must reach a terminal state");
    assert_eq!(
        owner.supervised_failure_count(),
        1,
        "supervision must retain the abnormal completion for the shutdown result"
    );
    // The retained abnormal completion survives into the shutdown join.
    let join = owner.join(Duration::from_secs(5)).await.unwrap_err();
    let join = join.downcast_ref::<producers::ProducerFailures>().unwrap();
    let retained = join.errors()[0]
        .downcast_ref::<tokio::task::JoinError>()
        .unwrap();
    assert!(retained.is_panic());
    // Payload-free: the retained error never carries the injected payload.
    assert!(!format!("{retained}").contains("injected"));
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    // Logged by `supervise_once`, called from this test directly.
    assert!(log.contains("panicked while serving"));
    assert!(log.contains("pre-pool-start"));
    assert!(log.contains("task_id"));
    // Nothing retained or logged leaks the injected payload.
    assert!(!log.contains("injected background batch panic"));

    // The original panic is preserved on the stored batch handle, reported
    // exactly once through `close_failed`.
    let close = registry.close().await;
    assert!(
        close.is_err(),
        "registry close must report the abnormal batch"
    );
    assert!(format!("{:?}", close.unwrap_err()).contains("owner task failed during shutdown"));
}

#[tokio::test]
async fn reservation_distinguishes_credentials_and_global_from_direct() {
    let dir = tempfile::tempdir().unwrap();
    let registry = registry(dir.path());
    assert!(registry
        .reserve(Some(endpoint("global")))
        .await
        .unwrap()
        .is_none());
    let direct = registry.reserve(None).await.unwrap().unwrap();
    let first = registry
        .reserve(Some(endpoint("first")))
        .await
        .unwrap()
        .unwrap();
    let again = registry
        .reserve(Some(endpoint("first")))
        .await
        .unwrap()
        .unwrap();
    let second = registry
        .reserve(Some(endpoint("second")))
        .await
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&first, &again));
    assert!(!Arc::ptr_eq(&first, &second));
    assert!(!Arc::ptr_eq(&first, &direct));
    assert!(first.state.lock().await.slot.is_none());
    assert!(second.state.lock().await.slot.is_none());
    assert!(!first.state.lock().await.attempted);
}

#[tokio::test]
async fn reserved_entries_count_toward_capacity_and_close_blocks_reserve() {
    let dir = tempfile::tempdir().unwrap();
    let registry = registry(dir.path());
    for n in 0..CAPACITY - 1 {
        let entry = registry
            .reserve(Some(endpoint(&n.to_string())))
            .await
            .unwrap()
            .unwrap();
        // Неудачная попытка также удерживает слот.
        entry.state.lock().await.attempted = true;
    }
    assert!(registry.reserve(Some(endpoint("overflow"))).await.is_err());
    assert!(registry
        .reserve(Some(endpoint("0")))
        .await
        .unwrap()
        .is_some());
    registry.close().await.unwrap();
    assert!(registry.reserve(Some(endpoint("global"))).await.is_err());
    assert!(registry.reserve(Some(endpoint("0"))).await.is_err());
}

#[tokio::test]
async fn production_constructor_retained_after_selection_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let mut registry = registry(dir.path());
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let gate = std::sync::Mutex::new(Some((started_tx, release_rx)));
    registry.bootstrap_hook = Some(Arc::new(move || {
        let (started, release) = gate.lock().unwrap().take().unwrap();
        Box::pin(async move {
            let _ = started.send(());
            let _ = release.await;
        })
    }));
    let pre = Some(endpoint("production"));
    let mut selection = Box::pin(registry.select_inner(pre.clone()));
    tokio::select! {
        result = &mut selection => panic!("неожиданное завершение: {}", result.err().unwrap()),
        result = started_rx => result.unwrap(),
    }
    drop(selection);
    let entry = registry.reserve(pre).await.unwrap().unwrap();
    assert!(entry.state.lock().await.constructing.is_some());
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(entry.state.lock().await.constructing.is_none());
    assert!(entry.state.lock().await.tunnel.is_none());
    drop(release_tx);
}

#[tokio::test]
async fn close_deadline_retains_handle_for_retry() {
    let dir = tempfile::tempdir().unwrap();
    let registry = registry(dir.path());
    let entry = registry
        .reserve(Some(endpoint("blocked-close")))
        .await
        .unwrap()
        .unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    {
        let mut state = entry.state.lock().await;
        state.attempted = true;
        state.constructing = Some(tokio::task::spawn_blocking(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
            Err(anyhow!("конструктор остановлен"))
        }));
    }
    started_rx.await.unwrap();
    assert!(registry
        .close_with_deadline(Instant::now() + Duration::from_millis(20))
        .await
        .is_err());
    assert!(entry.state.lock().await.constructing.is_some());
    assert!(registry.reserve(Some(endpoint("global"))).await.is_err());
    release_tx.send(()).unwrap();
    assert!(registry
        .close_with_deadline(Instant::now() + Duration::from_secs(5))
        .await
        .is_err());
    registry
        .close_with_deadline(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(entry.state.lock().await.constructing.is_none());
}

// Проверяется только сохранение вручную установленного дескриптора.
#[tokio::test]
async fn cancelled_wait_retains_blocking_constructor_until_close() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(registry(dir.path()));
    let pre = Some(endpoint("blocked"));
    let entry = registry.reserve(pre.clone()).await.unwrap().unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    {
        let mut state = entry.state.lock().await;
        state.attempted = true;
        state.constructing = Some(tokio::task::spawn_blocking(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
            Err(anyhow!("конструктор остановлен"))
        }));
    }
    started_rx.await.unwrap();
    let mut selection = Box::pin(registry.select_inner(pre));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(selection.as_mut().poll(cx).is_pending()))
            .await
    );
    drop(selection);
    assert!(entry.state.lock().await.constructing.is_some());
    let closing = tokio::spawn({
        let registry = registry.clone();
        async move { registry.close().await }
    });
    registry.cancelled().await;
    assert!(!closing.is_finished());
    release_tx.send(()).unwrap();
    assert!(closing.await.unwrap().is_err());
    registry.close().await.unwrap();
    assert!(entry.state.lock().await.constructing.is_none());
}
#[tokio::test]
async fn close_reports_constructed_outcome_failure_after_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let registry = registry(dir.path());
    let entry = registry
        .reserve(Some(endpoint("failed-outcome")))
        .await
        .unwrap()
        .unwrap();
    let mut settings = registry.settings.as_ref().unwrap().clone();
    settings.state_dir = Some(dir.path().join("constructed-outcome"));
    let tunnel = TorTunnel::create_unbootstrapped_with(settings).unwrap();
    {
        let mut state = entry.state.lock().await;
        state.attempted = true;
        state.constructing = Some(tokio::task::spawn_blocking(move || {
            Ok(Constructed {
                tunnel,
                slot: 1,
                outcome: Err(anyhow!("bootstrap failed")),
            })
        }));
    }

    assert!(registry.close().await.is_err());
    let state = entry.state.lock().await;
    assert!(state.constructing.is_none());
    assert_eq!(state.slot, Some(1));
    assert!(state.tunnel.is_none());
    assert!(state.teardown.is_none());
    drop(state);
    registry.close().await.unwrap();
}

#[cfg(test)]
mod pre_policy_tests {
    use crate::startup::validate_pre_compatibility;

    #[test]
    fn rejects_independent_egress_only_with_global_pre() {
        for (dns, onion, upstream) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert!(validate_pre_compatibility(true, dns, onion, upstream).is_err());
            assert!(validate_pre_compatibility(false, dns, onion, upstream).is_ok());
        }
        assert!(validate_pre_compatibility(true, false, false, false).is_ok());
    }
}

#[cfg(test)]
mod pt_policy_tests;

#[cfg(test)]
#[path = "restart_tests.rs"]
mod restart_tests;

mod handshake_log_tests;
#[cfg(test)]
#[path = "isolation_tests.rs"]
mod isolation_tests;

// Helpers shared by the restart and isolation suites below.
use crate::server::handlers::HandlerTasks;
use crate::server::{global_init, producers};
use crate::{Server, ServerError, ServerStatus};
use tor_socks5_runtime::{bridge_store_writer, workers};

use super::storage::quarantine_held;

#[derive(Debug, PartialEq)]
struct Slots {
    settings: bool,
    global_init: bool,
    producers: bool,
    handlers: bool,
    registry: bool,
    writer: bool,
    workers_busy: usize,
    quarantine: usize,
}

async fn slots() -> Slots {
    Slots {
        settings: global_init::settings_retained(),
        global_init: global_init::global_retained(),
        producers: producers::ProducerTasks::is_retained(),
        handlers: HandlerTasks::retained().is_some(),
        registry: OwnerRegistry::is_retained(),
        // The server owns the run slot (init_run/close_run); the app's global
        // writer slot is covered by isolation_tests.
        writer: !bridge_store_writer::run_is_idle(),
        workers_busy: workers::global_busy_count().await,
        quarantine: quarantine_held(),
    }
}

fn free(quarantine: usize) -> Slots {
    Slots {
        settings: false,
        global_init: false,
        producers: false,
        handlers: false,
        registry: false,
        writer: false,
        workers_busy: 0,
        quarantine,
    }
}

async fn assert_slots_free() {
    let mut last = None;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            // Reap finished registry slots (as the app's join would) so late
            // worker exits from the previous run do not mask a clear state.
            if workers::global_busy_count().await > 0 {
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    workers::join_blocking_workers(),
                )
                .await;
            }
            let current = slots().await;
            if current == free(current.quarantine) {
                return;
            }
            last = Some(current);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "server resources remained retained after shutdown: {:?}",
            last
        )
    });
}

fn test_config(dir: &std::path::Path, port: u16) -> (std::path::PathBuf, crate::config::Config) {
    let config = crate::config::Config {
        listen: vec![format!("127.0.0.1:{port}")],
        ..Default::default()
    };
    let path = dir.join("server.ktav");
    std::fs::write(&path, ktav::to_string(&config).unwrap()).unwrap();
    match crate::config::Config::load_with_override(Some(&path)).unwrap() {
        crate::config::Loaded::FromFile { path, config } => (path, config),
        crate::config::Loaded::Defaults(config) => (path, config),
    }
}

fn test_settings(dir: &std::path::Path) -> Settings {
    Settings {
        bridges: vec!["192.0.2.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01"
            .parse()
            .unwrap()],
        state_dir: Some(dir.join("state")),
        ..Default::default()
    }
}

fn shutdown_hook(
    settings: Settings,
    failure: Option<global_init::BootstrapFailure>,
) -> Arc<global_init::TestRunHooks> {
    Arc::new(global_init::TestRunHooks {
        startup: None,
        shutdown: Some(global_init::ShutdownHooks {
            settings,
            writer: None,
            failure,
            ready: std::sync::Mutex::new(None),
            launch_background: false,
        }),
        force_accept_loop_exit: false,
    })
}

fn builder(
    config: crate::config::Config,
    config_path: std::path::PathBuf,
    upstream: bool,
) -> crate::ServerBuilder {
    Server::builder(config).config_path(config_path).upstream(
        upstream.then(|| "127.0.0.1:1".to_string()),
        None,
        None,
    )
}

async fn start_server(
    config: crate::config::Config,
    config_path: std::path::PathBuf,
    settings: Settings,
    upstream: bool,
) -> std::result::Result<crate::ServerHandle, ServerError> {
    builder(config, config_path, upstream)
        .test_hooks(shutdown_hook(settings, None))
        .start()
        .await
}

fn assert_running_at(handle: &crate::ServerHandle, port: Option<u16>) {
    match handle.status() {
        ServerStatus::Running { listen_addrs } => {
            assert!(!listen_addrs.is_empty());
            assert_eq!(listen_addrs[0].ip(), std::net::Ipv4Addr::LOCALHOST);
            if let Some(port) = port {
                assert_eq!(listen_addrs[0].port(), port);
            } else {
                assert_ne!(
                    listen_addrs[0].port(),
                    0,
                    "port zero must report its bound port"
                );
            }
        }
        status => {
            panic!("expected Running with actual bound address, got {status:?}")
        }
    }
}
