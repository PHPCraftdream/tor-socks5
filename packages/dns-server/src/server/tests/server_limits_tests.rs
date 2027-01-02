//! H10 per-peer limits and first-frame deadline plus H9 warning rate limit.
use super::tests::request;
use super::*;
use futures::poll;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit};
use tokio::time::{advance, timeout};

fn acquire_ok(slots: &PeerSlots, peer: IpAddr, limit: usize) -> PeerSlot {
    match slots.try_acquire(peer, limit) {
        Ok(Some(slot)) => slot,
        _ => panic!("expected a counted slot for {peer}"),
    }
}

#[test]
fn tcp_peer_slots_quota_is_three_quarters_and_exempts_loopback() {
    let limit = per_peer_limit(listener::MAX_TCP_CONNECTIONS);
    assert_eq!(limit, 48);
    let slots = PeerSlots::default();
    let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
    let mut held: Vec<PeerSlot> = (0..limit)
        .map(|_| acquire_ok(&slots, peer, limit))
        .collect();
    assert!(matches!(slots.try_acquire(peer, limit), Err(())));
    let other_slot = acquire_ok(&slots, other, limit);
    drop(other_slot);
    assert!(matches!(
        slots.try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST), limit),
        Ok(None)
    ));
    assert!(matches!(
        slots.try_acquire(IpAddr::V6(Ipv6Addr::LOCALHOST), limit),
        Ok(None)
    ));
    held.pop();
    let _replacement = acquire_ok(&slots, peer, limit);
    assert!(matches!(slots.try_acquire(peer, limit), Err(())));
}

#[test]
fn tcp_peer_slots_group_ipv6_by_64_prefix() {
    let limit = per_peer_limit(listener::MAX_TCP_CONNECTIONS);
    let slots = PeerSlots::default();
    let first: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
    let sibling: IpAddr = "2001:db8:abcd:1::2".parse().unwrap();
    let other: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
    let mut held: Vec<PeerSlot> = (0..limit)
        .map(|_| acquire_ok(&slots, first, limit))
        .collect();
    assert!(matches!(slots.try_acquire(sibling, limit), Err(())));
    let other_slot = acquire_ok(&slots, other, limit);
    drop(other_slot);
    held.pop();
    let _sibling_slot = acquire_ok(&slots, sibling, limit);
    assert!(matches!(slots.try_acquire(sibling, limit), Err(())));
}

fn query(index: usize) -> Query {
    Query::query(
        Name::from_ascii(format!("q{index}.example.")).unwrap(),
        RecordType::A,
    )
}

fn pending_leader(
    permit: OwnedSemaphorePermit,
) -> std::pin::Pin<Box<dyn Future<Output = Option<ResolvedAnswer>> + Send>> {
    Box::pin(async move {
        let _permit = permit;
        std::future::pending::<Option<ResolvedAnswer>>().await
    })
}

fn leader(
    coalescer: &coalesce::MissCoalescer,
    query: &Query,
    peer: IpAddr,
    backend: &Arc<Semaphore>,
) -> coalesce::Registration {
    let registration = coalescer.register(query, peer, backend, pending_leader);
    assert!(matches!(&registration, coalesce::Registration::Leader(..)));
    registration
}

#[test]
fn resolution_peer_quota_is_three_quarters_and_exempts_loopback() {
    let limit = per_peer_limit(MAX_DNS_CONCURRENT_QUERIES);
    assert_eq!(limit, 48);
    let coalescer = coalesce::MissCoalescer::default();
    let backend = Arc::new(Semaphore::new(MAX_DNS_CONCURRENT_QUERIES));
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let mut registrations: Vec<_> = (0..limit)
        .map(|index| leader(&coalescer, &query(index), peer, &backend))
        .collect();
    assert!(matches!(
        coalescer.register(&query(limit), peer, &backend, pending_leader),
        coalesce::Registration::PeerSaturated
    ));
    let other_registration = leader(&coalescer, &query(limit + 1), other, &backend);
    drop(other_registration);
    let loopback_registration = leader(
        &coalescer,
        &query(limit + 2),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &backend,
    );
    drop(loopback_registration);
    registrations.pop();
    let _replacement = leader(&coalescer, &query(limit + 3), peer, &backend);
}

#[test]
fn resolution_peer_quota_groups_ipv6_by_64_prefix() {
    let limit = per_peer_limit(MAX_DNS_CONCURRENT_QUERIES);
    let coalescer = coalesce::MissCoalescer::default();
    let backend = Arc::new(Semaphore::new(MAX_DNS_CONCURRENT_QUERIES));
    let first: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
    let sibling: IpAddr = "2001:db8:abcd:1::2".parse().unwrap();
    let other: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
    let mut registrations: Vec<_> = (0..limit)
        .map(|index| leader(&coalescer, &query(index), first, &backend))
        .collect();
    assert!(matches!(
        coalescer.register(&query(limit), sibling, &backend, pending_leader),
        coalesce::Registration::PeerSaturated
    ));
    let other_registration = leader(&coalescer, &query(limit + 1), other, &backend);
    drop(other_registration);
    registrations.pop();
    let _sibling_registration = leader(&coalescer, &query(limit + 2), sibling, &backend);
}

fn listener_ctx(
    addr: SocketAddr,
) -> QueryCtx<impl Fn() -> std::future::Ready<Option<TorTunnel>> + Clone + Send> {
    QueryCtx {
        tunnel: || panic!("local query consulted Tor"),
        cache: Arc::new(DnsCache::new()),
        providers: Arc::new(vec![]),
        overrides: Arc::new(vec![]),
        endpoints: Arc::new(RwLock::new(vec![addr])),
        route_probe: local::route_probe(),
        statistics: Arc::default(),
        coalescer: Default::default(),
        pool: Default::default(),
        client_access: Arc::new(AllowedClients::default()),
        failure_warnings: Arc::new(FailureWarningGate::new()),
        peer_connections: Arc::new(PeerSlots::default()),
        peer_queries: Arc::new(PeerSlots::default()),
    }
}

async fn exchange(stream: &mut TcpStream, request: &Message) -> Message {
    let bytes = request.to_vec().unwrap();
    wire::write_framed_message(stream, &bytes, Duration::from_secs(5))
        .await
        .unwrap();
    let frame = wire::read_framed_message(stream, Duration::from_secs(5))
        .await
        .unwrap()
        .expect("EOF instead of reply");
    Message::from_vec(&frame).unwrap()
}

/// Lets the connection task run and the listener reap it, without moving time.
/// `advance` moves the clock before any task runs, so a deadline has to be
/// armed before it.
async fn settle<F: std::future::Future>(service: &mut std::pin::Pin<Box<F>>) {
    for _ in 0..8 {
        tokio::task::yield_now().await;
        assert!(poll!(&mut *service).is_pending());
    }
}

/// Timers have millisecond resolution and round up.
const TICK: Duration = Duration::from_millis(10);

#[tokio::test]
async fn tcp_first_frame_timeout_closes_idle_connection_at_five_seconds() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let backend = Arc::new(Semaphore::new(MAX_DNS_CONCURRENT_QUERIES));
    let connections = Arc::new(Semaphore::new(1));
    let (gate_tx, gate_rx) = oneshot::channel();
    let mut first_gate = Some(gate_rx);
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let mut accepted_sender = Some(accepted_tx);
    let (completed_tx, mut completed_rx) = mpsc::channel(1);
    let mut service = Box::pin(listener::tcp_loop_gated(
        tcp,
        listener_ctx(addr),
        backend.clone(),
        connections.clone(),
        move || {
            if let Some(tx) = accepted_sender.take() {
                let _ = tx.send(());
            }
            let mut gate = first_gate.take();
            move || {
                let gate = gate.take();
                async move {
                    if let Some(gate) = gate {
                        gate.await.unwrap();
                    }
                }
            }
        },
        move || completed_tx.try_send(()).unwrap(),
    ));
    let mut peer = timeout(Duration::from_secs(15), async {
        let peer = TcpStream::connect(addr).await.unwrap();
        tokio::select! {
            _ = &mut service => panic!("listener ended"),
            accepted = accepted_rx => accepted.expect("connection not accepted"),
        }
        peer
    })
    .await
    .expect("TCP connect/accept timed out");
    assert_eq!(connections.available_permits(), 0);
    assert_eq!(backend.available_permits(), MAX_DNS_CONCURRENT_QUERIES);
    tokio::time::pause();
    gate_tx.send(()).unwrap();
    settle(&mut service).await;
    advance(Duration::from_secs(4)).await;
    settle(&mut service).await;
    assert_eq!(connections.available_permits(), 0);
    assert!(completed_rx.try_recv().is_err());
    assert_eq!(listener::FIRST_FRAME_TIMEOUT, Duration::from_secs(5));
    advance(Duration::from_secs(1) + TICK).await;
    settle(&mut service).await;
    assert!(completed_rx.try_recv().is_ok());
    assert_eq!(connections.available_permits(), 1);
    assert_eq!(backend.available_permits(), MAX_DNS_CONCURRENT_QUERIES);
    tokio::time::resume();
    let mut byte = [0];
    match timeout(Duration::from_secs(15), peer.read(&mut byte))
        .await
        .expect("idle connection did not close")
    {
        Ok(0) => {}
        other => panic!("expected EOF on idle client, got {other:?}"),
    }
}

#[tokio::test]
async fn tcp_subsequent_frame_timeout_stays_at_thirty_seconds() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let backend = Arc::new(Semaphore::new(MAX_DNS_CONCURRENT_QUERIES));
    let connections = Arc::new(Semaphore::new(1));
    let (gate_tx, gate_rx) = oneshot::channel();
    let mut second_gate = Some(gate_rx);
    let (completed_tx, mut completed_rx) = mpsc::channel(1);
    let mut service = Box::pin(listener::tcp_loop_gated(
        tcp,
        listener_ctx(addr),
        backend.clone(),
        connections.clone(),
        move || {
            let mut gate = second_gate.take();
            let mut frames = 0usize;
            move || {
                frames += 1;
                let gate = if frames == 2 { gate.take() } else { None };
                async move {
                    if let Some(gate) = gate {
                        gate.await.unwrap();
                    }
                }
            }
        },
        move || completed_tx.try_send(()).unwrap(),
    ));
    let (mut peer, reply) = timeout(Duration::from_secs(15), async {
        let mut peer = TcpStream::connect(addr).await.unwrap();
        let req = request("localhost.", RecordType::A, 41);
        let reply = tokio::select! {
            _ = &mut service => panic!("listener ended"),
            reply = exchange(&mut peer, &req) => reply,
        };
        (peer, reply)
    })
    .await
    .expect("first TCP exchange timed out");
    assert_eq!(reply.metadata.id, 41);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(
        reply.answers[0].data,
        RData::A(A("127.0.0.1".parse().unwrap()))
    );
    assert_eq!(connections.available_permits(), 0);
    tokio::time::pause();
    gate_tx.send(()).unwrap();
    settle(&mut service).await;
    advance(Duration::from_secs(29)).await;
    settle(&mut service).await;
    assert_eq!(connections.available_permits(), 0);
    assert_eq!(backend.available_permits(), MAX_DNS_CONCURRENT_QUERIES);
    assert!(completed_rx.try_recv().is_err());
    assert_eq!(listener::IO_TIMEOUT, Duration::from_secs(30));
    advance(Duration::from_secs(1) + TICK).await;
    settle(&mut service).await;
    assert!(completed_rx.try_recv().is_ok());
    assert_eq!(connections.available_permits(), 1);
    tokio::time::resume();
    let mut byte = [0];
    match timeout(Duration::from_secs(15), peer.read(&mut byte))
        .await
        .expect("idle second-frame connection did not close")
    {
        Ok(0) => {}
        other => panic!("expected EOF on client after IO timeout, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn failure_warning_gate_rate_limits_and_counts_suppressed_warnings() {
    let gate = FailureWarningGate::new();
    let t0 = Instant::now();
    assert_eq!(gate.record(t0), Some(0));
    for millis in 1..=1000u64 {
        assert_eq!(gate.record(t0 + Duration::from_millis(millis)), None);
    }
    advance(FAILURE_WARN_INTERVAL).await;
    assert_eq!(Instant::now() - t0, FAILURE_WARN_INTERVAL);
    assert_eq!(gate.record(Instant::now()), Some(1000));
    advance(Duration::from_secs(29)).await;
    assert_eq!(gate.record(Instant::now()), None);
    advance(Duration::from_secs(1)).await;
    assert_eq!(gate.record(Instant::now()), Some(1));
}
