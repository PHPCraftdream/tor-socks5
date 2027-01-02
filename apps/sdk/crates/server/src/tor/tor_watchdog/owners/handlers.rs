use super::auth_controls::{LoginSecurity, WarningReason};
use super::*;
use anyhow::bail;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use tokio::task::JoinSet;
use tracing::{debug, error};

static RETAINED_HANDLERS: std::sync::Mutex<Option<Arc<HandlerTasks>>> = std::sync::Mutex::new(None);

/// Emits the final per-connection warning. The caller must classify with
/// `classify_conn_failure` and call `conn_health.record_failure` *before*
/// invoking this — the counter-before-warning order is preserved from the
/// original code. `accepted_at` is the `Instant` captured at accept: every
/// final record carries `elapsed` since accept (permit wait included),
/// including handshake/connect failures. Relay failures (and established-but-
/// not-relaying failures) also carry sanitized final metadata (byte counts/
/// close attribution, no addresses or raw error text) as a downcastable
/// `anyhow` context (`RelayFinalMeta`); its `handler_elapsed` is measured
/// from handler entry. Final records carry no raw error text or cause chain
/// in any branch — only the sanitized fields (plus the io error's `kind`,
/// never its message) for relay failures, and only stage/kind/elapsed for
/// non-relay failures.
fn log_connection_error(
    conn_id: u64,
    peer: std::net::SocketAddr,
    accepted_at: std::time::Instant,
    error: &anyhow::Error,
    stage: tor_socks5_runtime::conn_health::ConnStage,
    kind: tor_socks5_runtime::conn_health::ConnErrorKind,
) {
    debug!(conn_id, %peer, "connection handler finished");
    if let Some(meta) = error.downcast_ref::<RelayFinalMeta>() {
        warn!(
            conn_id,
            stage = ?stage,
            kind = ?kind,
            elapsed = ?accepted_at.elapsed(),
            // From handler entry, not relay start and not accept — see
            // `RelayFinalMeta`.
            handler_elapsed = ?meta.elapsed,
            bytes_client_to_remote = meta.bytes_client_to_remote,
            bytes_remote_to_client = meta.bytes_remote_to_client,
            first_closing_party = meta.first_closing_party,
            io_error_side = meta.io_error_side,
            // The SDK wraps its io errors, so look through the whole chain.
            io_kind = ?error
                .chain()
                .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                .map(|e| e.kind()),
            "connection finished with error"
        );
    } else {
        // No raw error text or cause chain in the final record; the caller
        // classifies the failure into `stage`/`kind` and the structured
        // fields below are the only diagnostic content emitted.
        warn!(
            conn_id,
            stage = ?stage,
            kind = ?kind,
            elapsed = ?accepted_at.elapsed(),
            "connection finished with error"
        );
    }
}

/// A handshake failure raised before any login: any non-authentication
/// `resocks5_net::server::ServerError` in the chain. These are the
/// scanner/probe noise this file throttles; authentication failures have
/// their own gate, and post-login failures keep the plain warning.
fn is_pre_login_handshake_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<resocks5_net::server::ServerError>(),
            Some(err) if !matches!(err, resocks5_net::server::ServerError::Authentication(_))
        )
    })
}

/// Pre-login handshake failures are expected client noise (port scanners,
/// TLS probes): they share a global rate-limited gate with a suppression counter.
pub(super) const HANDSHAKE_WARN_INTERVAL: Duration = Duration::from_secs(30);

pub(super) struct HandshakeWarningGate {
    state: Mutex<(Option<tokio::time::Instant>, u64)>,
}

impl HandshakeWarningGate {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new((None, 0)),
        }
    }

    /// `None` when suppressed (counter incremented); `Some(n)` when a warning
    /// is due, `n` being the number of records suppressed since the last one.
    pub(super) fn record(&self, now: tokio::time::Instant) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state
            .0
            .is_some_and(|t| now.saturating_duration_since(t) < HANDSHAKE_WARN_INTERVAL)
        {
            state.1 += 1;
            return None;
        }
        state.0 = Some(now);
        Some(std::mem::replace(&mut state.1, 0))
    }
}

const HANDLER_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(super) struct ConnectionTracking {
    pub(super) conn_health: ConnHealthCounters,
    pub(super) next_conn_id: Arc<AtomicU64>,
}

// Leave a quarter of the global slots for other IPs. Local applications
// commonly multiplex all their connections through one loopback address.
const fn per_ip_limit(connections: usize) -> usize {
    connections / 4 * 3
}
const SATURATION_WARN_INTERVAL: Duration = Duration::from_secs(30);

fn accept_backoff(kind: ErrorKind) -> Option<Duration> {
    match kind {
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::Interrupted => None,
        // Includes descriptor and memory exhaustion, which can persist.
        _ => Some(ACCEPT_ERROR_BACKOFF),
    }
}

fn configure_client(client: &TcpStream) {
    if let Err(e) = client.set_nodelay(true) {
        debug!(kind = ?e.kind(), "could not enable TCP_NODELAY");
    }
    let keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(60));
    if let Err(e) = socket2::SockRef::from(client).set_tcp_keepalive(&keepalive) {
        debug!(kind = ?e.kind(), "could not configure TCP keepalive");
    }
}

fn peer_limit_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
    }
}

// No reference back to HandlerTasks: its JoinSet owns the guard. Only live
// handlers and at most one waiting socket per listener can hold entries.
type PeerCounts = Arc<Mutex<HashMap<IpAddr, usize>>>;

struct PeerSlot {
    counts: PeerCounts,
    ip: IpAddr,
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

pub(super) struct HandlerTasks {
    peers: PeerCounts,
    max_per_ip: usize,
    security: Arc<LoginSecurity>,
    last_warning: Mutex<Option<tokio::time::Instant>>,
    handshake_gate: Arc<HandshakeWarningGate>,
    #[cfg(test)]
    waiting: tokio::sync::Notify,
    closed: AtomicBool,
    tasks: tokio::sync::Mutex<JoinSet<()>>,
}

impl HandlerTasks {
    pub(super) fn new() -> Self {
        Self::with_security(Arc::new(LoginSecurity::default()))
    }

    pub(super) fn with_security(security: Arc<LoginSecurity>) -> Self {
        Self {
            peers: PeerCounts::default(),
            max_per_ip: per_ip_limit(256),
            security,
            last_warning: Mutex::new(None),
            handshake_gate: Arc::new(HandshakeWarningGate::new()),
            #[cfg(test)]
            waiting: tokio::sync::Notify::new(),
            closed: AtomicBool::new(false),
            tasks: tokio::sync::Mutex::new(JoinSet::new()),
        }
    }

    /// `connections`: the global slots the per-IP share is taken from.
    pub(super) fn with_connection_limit(mut self, connections: usize) -> Self {
        self.max_per_ip = per_ip_limit(connections);
        self
    }

    fn reserve_peer(&self, ip: IpAddr) -> std::result::Result<Option<PeerSlot>, ()> {
        let canonical = ip.to_canonical();
        if canonical.is_loopback() {
            return Ok(None);
        }
        let ip = peer_limit_key(canonical);
        let mut counts = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(ip).or_default();
        if *count >= self.max_per_ip {
            return Err(());
        }
        *count += 1;
        Ok(Some(PeerSlot {
            counts: self.peers.clone(),
            ip,
        }))
    }

    fn warning_due(&self, now: tokio::time::Instant) -> bool {
        let mut last = self.last_warning.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| now.saturating_duration_since(t) < SATURATION_WARN_INTERVAL) {
            return false;
        }
        *last = Some(now);
        true
    }

    fn report(result: std::result::Result<(), tokio::task::JoinError>) {
        if let Err(error) = result {
            if !error.is_cancelled() {
                warn!(%error, "connection task failed");
            }
        }
    }

    pub(super) async fn reap(&self) {
        let mut tasks = self.tasks.lock().await;
        while let Some(result) = tasks.try_join_next() {
            Self::report(result);
        }
    }

    async fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        #[cfg(test)]
        {
            // Measure the actual JoinSet payload to keep handler futures boxed.
            let size = std::mem::size_of_val(&task);
            assert!(
                size <= 16 * 1024,
                "supervised handler task payload is {size} bytes; expected at most 16384"
            );
        }
        let mut tasks = self.tasks.lock().await;
        while let Some(result) = tasks.try_join_next() {
            Self::report(result);
        }
        // Concurrency is bounded by the connection-permit semaphore
        // (`MAX_CONCURRENT_CONNECTIONS` permits); the JoinSet only holds tasks
        // whose permit was already released, so it must never reject.
        if self.closed.load(Ordering::Acquire) {
            warn!("connection admission closed");
            return;
        }
        tasks.spawn(task);
    }

    pub(super) fn begin_shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut tasks) = self.tasks.try_lock() {
            tasks.abort_all();
        }
    }

    pub(super) fn retain(self: &Arc<Self>) -> Result<()> {
        let mut retained = RETAINED_HANDLERS
            .lock()
            .map_err(|_| anyhow!("handler storage is corrupted"))?;
        if retained.is_some() {
            bail!("previous handlers are still held");
        }
        *retained = Some(self.clone());
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn retained() -> Option<Arc<Self>> {
        RETAINED_HANDLERS.lock().unwrap().clone()
    }

    pub(super) async fn recover() -> Result<()> {
        let retained = RETAINED_HANDLERS
            .lock()
            .map_err(|_| anyhow!("handler storage is corrupted"))?
            .clone();
        if let Some(tasks) = retained {
            tasks.shutdown().await?;
        }
        Ok(())
    }

    pub(super) async fn shutdown(&self) -> Result<()> {
        self.begin_shutdown();
        let deadline = tokio::time::Instant::now() + HANDLER_JOIN_TIMEOUT;
        tokio::time::timeout_at(deadline, async {
            let mut tasks = self.tasks.lock().await;
            tasks.abort_all();
            while let Some(result) = tasks.join_next().await {
                Self::report(result);
            }
        })
        .await
        .map_err(|_| anyhow!("handler shutdown timed out"))?;
        let mut retained = RETAINED_HANDLERS
            .lock()
            .map_err(|_| anyhow!("handler storage is corrupted"))?;
        if retained
            .as_ref()
            .is_some_and(|tasks| std::ptr::eq(tasks.as_ref(), self))
        {
            *retained = None;
        }
        Ok(())
    }

    /// Accept connections on `listener` forever, spawning one task per
    /// connection. Retry peer disconnects and interruptions immediately;
    /// back off on persistent failures until shutdown drops the loop.
    ///
    /// `next_conn_id` is the shared, monotonic per-connection identifier for
    /// log correlation — shared across every listener's accept loop, since
    /// per-loop counters would hand out colliding conn_ids once several
    /// listeners are bound. Wraps only after 2^64 connections — never, in
    /// practice.
    pub(super) fn accept_loop_tracked(
        self: Arc<Self>,
        listener: TcpListener,
        egress: Arc<Egress>,
        auth: Option<Arc<AuthState>>,
        permits: Arc<tokio::sync::Semaphore>,
        tracking: ConnectionTracking,
        security: SecurityConfig,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        // Keep the handler-heavy accept-loop state off the FuturesUnordered owner stack.
        Box::pin(async move {
            let ConnectionTracking {
                conn_health,
                next_conn_id,
            } = tracking;
            loop {
                let (client, peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(delay) = accept_backoff(e.kind()) {
                            error!(?e, "accept failed; retrying in {delay:?}");
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                };
                // Глобальный ingress-ACL: deny до permit/spawn — drop без ответных байт.
                if !security.client_access.allowed_clients.allows(peer.ip()) {
                    self.security
                        .warn(peer.ip(), WarningReason::GlobalClientAcl);
                    debug!(%peer, "client rejected by security.client_access.allowed_clients");
                    drop(client);
                    continue;
                }
                // Reject over-quota peers before they can queue for a global slot.
                let Ok(peer_slot) = self.reserve_peer(peer.ip()) else {
                    if self.warning_due(tokio::time::Instant::now()) {
                        warn!(
                            limit = self.max_per_ip,
                            "per-IP connection limit reached; rejecting client"
                        );
                    }
                    continue;
                };
                let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                // Captured at accept so every final error record below can
                // report the connection elapsed duration, even when the
                // failure happens before Tor/upstream is established.
                let accepted_at = std::time::Instant::now();
                configure_client(&client);
                let permit = match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(tokio::sync::TryAcquireError::Closed) => return,
                    Err(tokio::sync::TryAcquireError::NoPermits) => {
                        if self.warning_due(tokio::time::Instant::now()) {
                            warn!("connection admission saturated; waiting for a permit");
                        }
                        #[cfg(test)]
                        self.waiting.notify_one();
                        let Ok(permit) = permits.clone().acquire_owned().await else {
                            return;
                        };
                        permit
                    }
                };
                let egress = Arc::clone(&egress);
                let auth = auth.clone();
                let login_security = Arc::clone(&self.security);
                let handshake_gate = Arc::clone(&self.handshake_gate);
                // Clone before the Arc is moved into `handle_client_with_security`, so
                // the failure path can emit the throttled auth warning.
                let login_security_warn = Arc::clone(&login_security);
                let conn_health = conn_health.clone();
                self.spawn(async move {
                    debug!(conn_id, %peer, "new connection");
                    // RAII gauge: moved into the task so `pending` is decremented
                    // wherever the task ends — error, success, or panic.
                    let pending_guard = conn_health.record_started();
                    // Defer handler-future construction to the supervised worker task.
                    if let Err(e) = Box::pin(handle_client_with_security(
                        client,
                        egress,
                        auth,
                        conn_health.clone(),
                        security.block_onion,
                        conn_id,
                        login_security,
                    ))
                    .await
                    {
                        // Counter update strictly before the final warning,
                        // preserving the original record ordering.
                        let (stage, kind) = classify_conn_failure(&e);
                        conn_health.record_failure(stage, kind);
                        // Authentication failures are expected noise: the unthrottled
                        // final WARN would let one client flood the log. Route them
                        // through the per-reason rate-limited security gate; everything
                        // else keeps its normal warning.
                        if matches!(
                            e.downcast_ref::<resocks5_net::server::ServerError>(),
                            Some(resocks5_net::server::ServerError::Authentication(_))
                        ) {
                            login_security_warn
                                .warn(peer.ip(), WarningReason::ProtocolAuthentication);
                            debug!(conn_id, %peer, "authentication failed");
                        } else if is_pre_login_handshake_failure(&e) {
                            // Full sanitized record at DEBUG; the bounded WARN surfaces the peer.
                            debug!(
                                conn_id,
                                stage = ?stage,
                                kind = ?kind,
                                elapsed = ?accepted_at.elapsed(),
                                "connection handshake rejected"
                            );
                            let due = handshake_gate.record(tokio::time::Instant::now());
                            if let Some(suppressed) = due {
                                warn!(
                                    conn_id,
                                    peer = %peer,
                                    reason = "prelogin_handshake",
                                    suppressed,
                                    "connection handshake rejected"
                                );
                            }
                        } else {
                            log_connection_error(conn_id, peer, accepted_at, &e, stage, kind);
                        }
                    }
                    drop(peer_slot);
                    drop(permit);
                    drop(pending_guard);
                })
                .await;
            }
        })
    }
}

#[cfg(test)]
pub(super) async fn accept_loop(
    listener: TcpListener,
    egress: Egress,
    auth: Option<Arc<AuthState>>,
    permits: Arc<tokio::sync::Semaphore>,
    conn_health: ConnHealthCounters,
    next_conn_id: Arc<AtomicU64>,
    security: SecurityConfig,
) {
    Arc::new(HandlerTasks::new())
        .accept_loop_tracked(
            listener,
            Arc::new(egress),
            auth,
            permits,
            ConnectionTracking {
                conn_health,
                next_conn_id,
            },
            security,
        )
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_transient_accept_errors_skip_backoff() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::Interrupted,
        ] {
            assert_eq!(accept_backoff(kind), None);
        }
        for kind in [
            ErrorKind::OutOfMemory,
            ErrorKind::Other,
            ErrorKind::PermissionDenied,
        ] {
            assert_eq!(accept_backoff(kind), Some(Duration::from_millis(500)));
        }
    }

    #[test]
    fn peer_slots_are_shared_by_listeners_and_reclaimed_on_drop() {
        let handlers = Arc::new(HandlerTasks::new());
        let other_listener = handlers.clone();
        let ip = IpAddr::from([192, 0, 2, 1]);
        let mut slots: Vec<_> = (0..192)
            .map(|_| handlers.reserve_peer(ip).unwrap().unwrap())
            .collect();
        assert!(other_listener.reserve_peer(ip).is_err());
        assert!(other_listener
            .reserve_peer("::ffff:192.0.2.1".parse().unwrap())
            .is_err());
        for other in ["192.0.2.2", "2001:db8::1"] {
            let slot = other_listener
                .reserve_peer(other.parse().unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(handlers.peers.lock().unwrap().len(), 2);
            drop(slot);
        }
        for local in ["127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            assert!(handlers
                .reserve_peer(local.parse().unwrap())
                .unwrap()
                .is_none());
        }
        drop(slots.pop().unwrap());
        slots.push(other_listener.reserve_peer(ip).unwrap().unwrap());
        assert!(handlers.reserve_peer(ip).is_err());
        drop(slots);
        assert!(handlers.peers.lock().unwrap().is_empty());
    }

    #[test]
    fn saturation_warning_is_shared_and_suppression_does_not_extend_the_window() {
        let handlers = Arc::new(HandlerTasks::new());
        let other_listener = handlers.clone();
        let start = tokio::time::Instant::now();
        assert!(handlers.warning_due(start));
        assert!(!other_listener.warning_due(start));
        let next = start + SATURATION_WARN_INTERVAL;
        assert!(!handlers.warning_due(next - Duration::from_millis(1)));
        assert!(other_listener.warning_due(next));
        assert!(!handlers.warning_due(next));
    }

    #[tokio::test]
    async fn accepted_socket_enables_nodelay_and_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(false).unwrap();
        let options = socket2::SockRef::from(&socket);
        options.set_keepalive(false).unwrap();
        configure_client(&socket);
        assert!(socket.nodelay().unwrap());
        assert!(options.keepalive().unwrap());
    }

    #[tokio::test]
    async fn accept_loop_future_is_small_and_dropping_it_releases_listener() {
        fn assert_send<T: Send>(_: &T) {}

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let future = Arc::new(HandlerTasks::new()).accept_loop_tracked(
            listener,
            Arc::new(Egress::Upstream(Arc::new(upstream::Upstream::new(
                "127.0.0.1:0".to_owned(),
                None,
            )))),
            None,
            Arc::new(tokio::sync::Semaphore::new(1)),
            ConnectionTracking {
                conn_health: ConnHealthCounters::default(),
                next_conn_id: Arc::new(AtomicU64::new(1)),
            },
            Default::default(),
        );

        assert_send(&future);
        let future_size = std::mem::size_of_val(&future);
        // FuturesUnordered stores this ownership handle inline, not accept-loop state.
        assert!(
            future_size <= 2 * std::mem::size_of::<usize>(),
            "accept-loop future is {future_size} bytes; expected at most two machine words"
        );
        drop(future);
        drop(TcpListener::bind(address).await.unwrap());
    }

    #[tokio::test]
    async fn accept_loop_in_futures_unordered_supervises_handler_and_releases_resources() {
        use futures::StreamExt;
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(Duration::from_secs(5), async {
            let handlers = Arc::new(HandlerTasks::new());
            let permits = Arc::new(tokio::sync::Semaphore::new(1));
            let conn_health = ConnHealthCounters::default();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut accept_loops = futures::stream::FuturesUnordered::new();
            accept_loops.push(handlers.clone().accept_loop_tracked(
                listener,
                Arc::new(Egress::Upstream(Arc::new(upstream::Upstream::new(
                    "127.0.0.1:0".to_owned(),
                    None,
                )))),
                None,
                permits.clone(),
                ConnectionTracking {
                    conn_health: conn_health.clone(),
                    next_conn_id: Arc::new(AtomicU64::new(1)),
                },
                Default::default(),
            ));

            let mut client = TcpStream::connect(address).await.unwrap();
            // Greeting sync only; without CONNECT, this test cannot reach egress or DNS.
            let greeting = tokio::select! {
                result = accept_loops.next() => {
                    panic!("accept loop exited unexpectedly: {result:?}");
                }
                result = async {
                    client.write_all(&[5, 1, 0]).await?;
                    let mut reply = [0; 2];
                    client.read_exact(&mut reply).await?;
                    Ok::<_, std::io::Error>(reply)
                } => result.unwrap(),
            };
            assert_eq!(greeting, [5, 0]);
            assert_eq!(handlers.tasks.lock().await.len(), 1);
            assert_eq!(permits.available_permits(), 0);
            assert_eq!(conn_health.snapshot_and_reset().pending, 1);

            drop(accept_loops);
            handlers.shutdown().await.unwrap();
            assert_eq!(permits.available_permits(), 1);
            assert_eq!(conn_health.snapshot_and_reset().pending, 0);
            let mut byte = [0; 1];
            assert_eq!(client.read(&mut byte).await.unwrap(), 0);
            drop(client);
            drop(TcpListener::bind(address).await.unwrap());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_aborts_handler_releases_permit_and_rejects_late_spawn() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let handlers = HandlerTasks::new();
            let permits = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permits.clone().acquire_owned().await.unwrap();
            let peer_slot = handlers
                .reserve_peer(IpAddr::from([192, 0, 2, 1]))
                .unwrap()
                .unwrap();
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (_release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
            handlers
                .spawn(async move {
                    let _peer_slot = peer_slot;
                    let _permit = permit;
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                })
                .await;
            started_rx.await.unwrap();
            assert_eq!(permits.available_permits(), 0);
            assert_eq!(handlers.peers.lock().unwrap().len(), 1);
            handlers.shutdown().await.unwrap();
            assert!(handlers.peers.lock().unwrap().is_empty());
            assert_eq!(permits.available_permits(), 1);
            let (late_tx, late_rx) = tokio::sync::oneshot::channel();
            handlers
                .spawn(async move {
                    let _ = late_tx.send(());
                })
                .await;
            assert!(late_rx.await.is_err());
        })
        .await
        .unwrap();
    }

    #[test]
    fn the_per_ip_share_follows_the_connection_limit() {
        let handlers = HandlerTasks::new().with_connection_limit(16);
        let ip = IpAddr::from([192, 0, 2, 1]);
        let slots: Vec<_> = (0..12)
            .map(|_| handlers.reserve_peer(ip).unwrap().unwrap())
            .collect();
        assert!(handlers.reserve_peer(ip).is_err());
        assert!(handlers
            .reserve_peer(IpAddr::from([192, 0, 2, 2]))
            .is_ok_and(|slot| slot.is_some()));
        drop(slots);
        assert_eq!(per_ip_limit(256), 192);
    }

    #[test]
    fn ipv6_peers_share_per_ip_limit_by_slash_64_prefix() {
        let handlers = HandlerTasks::new().with_connection_limit(16);
        let a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let same_prefix: IpAddr = "2001:db8:abcd:1:ffff:ffff:ffff:ffff".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
        let slots: Vec<_> = (0..12)
            .map(|_| handlers.reserve_peer(a).unwrap().unwrap())
            .collect();
        assert!(
            handlers.reserve_peer(same_prefix).is_err(),
            "two addresses in one /64 must share the per-IP limit"
        );
        assert!(
            handlers
                .reserve_peer(other_prefix)
                .is_ok_and(|slot| slot.is_some()),
            "an address in another /64 must have its own limit"
        );
        drop(slots);
        assert!(handlers.peers.lock().unwrap().is_empty());
    }

    /// A permit released while its handler task still sits in the JoinSet must
    /// not make the next connection fail admission: the waiting client has to
    /// be served (SOCKS greeting) once the slot frees, never closed silently.
    #[tokio::test]
    async fn a_freed_slot_serves_a_connection_that_waited_out_the_saturation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(10), async {
            let handlers = Arc::new(HandlerTasks::new());
            let permits = Arc::new(tokio::sync::Semaphore::new(1));
            // An upstream that completes the TCP connect (listener backlog) but
            // never answers the SOCKS handshake: the first handler hangs, holding
            // the only permit.
            let hang = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hang_addr = hang.local_addr().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            // Drive the accept loop in the background: a `FuturesUnordered`
            // only progresses while polled.
            let mut accept_loops = futures::stream::FuturesUnordered::new();
            accept_loops.push(handlers.clone().accept_loop_tracked(
                listener,
                Arc::new(Egress::Upstream(Arc::new(upstream::Upstream::new(
                    hang_addr.to_string(),
                    None,
                )))),
                None,
                permits.clone(),
                ConnectionTracking {
                    conn_health: ConnHealthCounters::default(),
                    next_conn_id: Arc::new(AtomicU64::new(1)),
                },
                Default::default(),
            ));
            let driver = tokio::spawn(async move {
                use futures::StreamExt;
                while accept_loops.next().await.is_some() {}
            });
            // First client: greeting + CONNECT; its handler hangs in the upstream.
            let mut first = TcpStream::connect(address).await.unwrap();
            first.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0u8; 2];
            first.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
            first
                .write_all(&[
                    5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o',
                    b'm', 0x01, 0xbb,
                ])
                .await
                .unwrap();
            // Keep the upstream silent until the second greeting has succeeded.
            let (hang_conn, _) = hang.accept().await.unwrap();
            assert_eq!(handlers.tasks.lock().await.len(), 1);
            // Second client arrives while saturated: its greeting must NOT be
            // answered yet (the accept loop is parked in permit acquisition).
            let mut second = TcpStream::connect(address).await.unwrap();
            second.write_all(&[5, 1, 0]).await.unwrap();
            handlers.waiting.notified().await;
            assert_eq!(permits.available_permits(), 0);
            assert_eq!(
                second.try_read(&mut [0; 1]).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            // Only client disconnect can cancel the hung handshake. The next
            // handler may consume the permit immediately, so observe its reply.
            drop(first);
            let reply = tokio::time::timeout(Duration::from_secs(5), async {
                let mut reply = [0u8; 2];
                second.read_exact(&mut reply).await.unwrap();
                reply
            })
            .await
            .unwrap();
            assert_eq!(reply, [5, 0]);
            drop(hang_conn);
            drop(hang);
            driver.abort();
            assert!(driver.await.unwrap_err().is_cancelled());
            handlers.shutdown().await.unwrap();
            drop(second);
        })
        .await
        .unwrap();
    }

    #[test]
    fn final_connection_error_record_includes_relay_final_meta() {
        use std::io::Write;
        use std::sync::Mutex;

        struct LogBuffer(Arc<Mutex<Vec<u8>>>);
        impl Write for LogBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || LogBuffer(Arc::clone(&writer)))
            .finish();

        // Same construction the relay error-return path in `server.rs` performs.
        // The cause text is a stand-in for private detail that must never reach
        // the final record.
        let io_err =
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "private-error-marker");
        let meta = RelayFinalMeta {
            elapsed: Duration::from_millis(34),
            bytes_client_to_remote: 19,
            bytes_remote_to_client: 23,
            first_closing_party: "tor",
            io_error_side: "tor",
        };
        let error = anyhow::Error::new(io_err)
            .context(meta)
            .context(STAGE_RELAY);

        tracing::subscriber::with_default(subscriber, || {
            // Same order as the caller: classify first, then emit the final
            // warning via the actual log emitter (the caller records the
            // counter in between — see `accept_loop_tracked`).
            let (stage, kind) = classify_conn_failure(&error);
            log_connection_error(
                21,
                "127.0.0.1:0".parse().unwrap(),
                std::time::Instant::now(),
                &error,
                stage,
                kind,
            );
            assert_eq!(stage, ConnStage::Relay);
            assert_eq!(kind, ConnErrorKind::Relay);
        });

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = logs.lines().collect();
        assert_eq!(lines.len(), 1, "{logs}");
        let line = lines[0];
        // This is the actual last per-connection error record.
        assert!(line.contains("connection finished with error"), "{line}");
        assert!(line.contains("conn_id=21"), "{line}");
        assert!(!line.contains("127.0.0.1:0"), "{line}");
        assert!(line.contains("handler_elapsed=34ms"), "{line}");
        assert!(line.contains("bytes_client_to_remote=19"), "{line}");
        assert!(line.contains("bytes_remote_to_client=23"), "{line}");
        assert!(line.contains("first_closing_party=\"tor\""), "{line}");
        assert!(line.contains("io_error_side=\"tor\""), "{line}");
        // Classification fields are preserved.
        assert!(line.contains("stage=Relay"), "{line}");
        assert!(line.contains("kind=Relay"), "{line}");
        // Only the sanitized io error kind is present — no error-text field,
        // no cause chain, no private detail.
        assert!(line.contains("io_kind=Some(ConnectionReset)"), "{line}");
        assert!(!line.contains("private-error-marker"), "{line}");
        assert!(!line.contains("error="), "{line}");
    }

    /// A handshake-stage failure (no relay, no final metadata) must still
    /// produce a final `connection finished with error` record that carries
    /// the connection elapsed duration, stage and kind — and must never
    /// leak the raw error text or cause chain into the record.
    #[test]
    fn non_relay_final_record_includes_accept_elapsed() {
        use std::io::Write;
        use std::sync::Mutex;

        struct LogBuffer(Arc<Mutex<Vec<u8>>>);
        impl Write for LogBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || LogBuffer(Arc::clone(&writer)))
            .finish();

        // A plain handshake-stage error: no RelayFinalMeta in the chain.
        let error = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "client hung up mid-greeting private-error-marker-nonrelay-9f3a",
        ))
        .context(STAGE_HANDSHAKE);
        let accepted_at = std::time::Instant::now();

        tracing::subscriber::with_default(subscriber, || {
            let (stage, kind) = classify_conn_failure(&error);
            log_connection_error(
                22,
                "127.0.0.1:0".parse().unwrap(),
                accepted_at,
                &error,
                stage,
                kind,
            );
            assert_eq!(stage, ConnStage::Handshake);
        });

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = logs.lines().collect();
        assert_eq!(lines.len(), 1, "{logs}");
        let line = lines[0];
        assert!(line.contains("connection finished with error"), "{line}");
        assert!(!line.contains("127.0.0.1:0"), "{line}");
        // Every final record carries the connection elapsed duration —
        // including handshake failures that never reached the relay.
        assert!(line.contains("elapsed="), "{line}");
        assert!(line.contains("stage=Handshake"), "{line}");
        assert!(line.contains("kind="), "{line}");
        // The unique private marker from the io error's message must not
        // appear anywhere in the final record, and there must be no
        // `error=` field at all (no raw text, no cause chain).
        assert!(
            !line.contains("private-error-marker-nonrelay-9f3a"),
            "{line}"
        );
        assert!(!line.contains("error="), "{line}");
    }
}
