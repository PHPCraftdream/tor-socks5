use super::*;
use hickory_proto::rr::{DNSClass, Name, RecordType};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;

const LOOPBACK: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

fn question(name: &str) -> Query {
    Query::query(Name::from_ascii(name).unwrap(), RecordType::A)
}

fn context(
    calls: Arc<AtomicUsize>,
    release: Arc<Notify>,
) -> QueryCtx<impl Fn() -> futures::future::BoxFuture<'static, Option<TorTunnel>> + Clone + Send> {
    QueryCtx {
        tunnel: move || -> futures::future::BoxFuture<'static, Option<TorTunnel>> {
            calls.fetch_add(1, Ordering::SeqCst);
            let release = release.clone();
            Box::pin(async move {
                release.notified().await;
                None // Stop before any transport is constructed.
            })
        },
        cache: Arc::new(DnsCache::new()),
        providers: Default::default(),
        overrides: Default::default(),
        endpoints: Default::default(),
        route_probe: local::route_probe(),
        statistics: Arc::default(),
        coalescer: Default::default(),
        pool: Default::default(),
        client_access: Default::default(),
        failure_warnings: Arc::new(FailureWarningGate::new()),
        peer_connections: Arc::new(PeerSlots::default()),
        peer_queries: Arc::new(PeerSlots::default()),
    }
}

#[tokio::test(start_paused = true)]
async fn followers_drive_one_backend_after_leader_cancellation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let ctx = context(calls.clone(), release.clone());
    let backend = Arc::new(Semaphore::new(1));
    let deadline = Instant::now() + RESOLUTION_TIMEOUT;
    let q = question("shared.example.");
    let mut leader =
        Box::pin(coalesced_miss(&ctx, LOOPBACK, q.clone(), deadline, &backend).unwrap());
    assert!(futures::poll!(&mut leader).is_pending());
    assert_eq!(backend.available_permits(), 0);
    let join = || {
        coalesced_miss(
            &ctx,
            LOOPBACK,
            question("SHARED.example"),
            deadline,
            &backend,
        )
        .unwrap()
    };
    let mut first = Box::pin(join());
    let second = join();
    assert!(futures::poll!(&mut first).is_pending());
    drop(leader);
    assert!(coalesce::active(&ctx.coalescer, &q));
    assert_eq!(backend.available_permits(), 0);
    release.notify_one();
    assert_eq!(futures::join!(first, second), (None, None));
    assert!(Instant::now() < deadline);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.available_permits(), 1);
    assert!(!coalesce::active(&ctx.coalescer, &q));
}

#[tokio::test(start_paused = true)]
async fn follower_timeout_then_last_drop_releases_pending_backend() {
    let ctx = context(Default::default(), Default::default());
    let backend = Arc::new(Semaphore::new(1));
    let q = question("cancel.example.");
    let deadline = Instant::now() + RESOLUTION_TIMEOUT;
    let mut leader =
        Box::pin(coalesced_miss(&ctx, LOOPBACK, q.clone(), deadline, &backend).unwrap());
    assert!(futures::poll!(&mut leader).is_pending());
    let early = Instant::now() + Duration::from_secs(1);
    let follower = coalesced_miss(&ctx, LOOPBACK, q.clone(), early, &backend).unwrap();
    assert!(follower.await.is_none());
    assert!(Instant::now() < deadline);
    assert_eq!(backend.available_permits(), 0);
    drop(leader);
    assert!(!coalesce::active(&ctx.coalescer, &q));
    assert_eq!(backend.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn bounded_registration_rejects_overflow_and_separates_classes() {
    let ctx = context(Default::default(), Default::default());
    let backend = Arc::new(Semaphore::new(2));
    let q = question("bounded.example.");
    let deadline = Instant::now() + RESOLUTION_TIMEOUT;
    let register = |query| coalesced_miss(&ctx, LOOPBACK, query, deadline, &backend);
    let mut participants: Vec<_> = (0..17).map(|_| register(q.clone()).unwrap()).collect();
    assert!(register(q.clone()).is_none());
    assert_eq!(backend.available_permits(), 1);
    drop(participants.pop());
    participants.push(register(q.clone()).unwrap());
    let mut other = q.clone();
    other.set_query_class(DNSClass::CH);
    let separate = register(other).unwrap();
    assert_eq!(backend.available_permits(), 0);
    let denied = question("denied.example.");
    assert!(register(denied.clone()).is_none());
    assert!(!coalesce::active(&ctx.coalescer, &denied));
    drop((participants, separate));
    assert_eq!(backend.available_permits(), 2);
    assert!(!coalesce::active(&ctx.coalescer, &q));
}
