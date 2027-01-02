//! Plain DNS frontend. Local policy and cache hits bypass backend admission.
//! Misses share 64 slots and one absolute 30-second resolution deadline.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use arti_wrapper::TorTunnel;
use client_acl::AllowedClients;
use futures::stream::FuturesUnordered;
use futures::StreamExt;
use hickory_proto::op::{Message, Query, ResponseCode};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::{interval, timeout_at, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

#[derive(Debug)]
struct SharedStartupError(Arc<anyhow::Error>);

impl std::fmt::Display for SharedStartupError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for SharedStartupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.chain().next()
    }
}

fn shared_startup_error(error: anyhow::Error) -> (anyhow::Error, anyhow::Error) {
    let shared = Arc::new(error);
    (
        anyhow::Error::new(SharedStartupError(shared.clone())),
        anyhow::Error::new(SharedStartupError(shared)),
    )
}

use self::lifecycle::serve_owned_lifecycle;
use crate::cache::DnsCache;
use crate::doh_client::{resolve_pooled, ConnectionPool};
use crate::error::DnsServerError;
use crate::overrides::{
    find_override, resolve_via_dns_server, resolve_via_system, DnsOverride, OverrideResolver,
};
use crate::query_statistics::{QueryStatistics, RecordOutcome, StatisticsPaths, StatisticsWorker};
use crate::types::{DohProvider, ResolvedAnswer};

#[cfg(test)]
#[path = "tests/listeners/server_acl_tests.rs"]
mod acl_tests;
#[path = "server_coalesce.rs"]
mod coalesce;
#[cfg(test)]
#[path = "tests/server_coalesce_tests.rs"]
mod coalesce_tests;
#[path = "server_lifecycle.rs"]
mod lifecycle;
#[cfg(test)]
#[path = "tests/server_limits_tests.rs"]
mod limits_tests;
#[path = "server_listener.rs"]
mod listener;
#[path = "server_local.rs"]
mod local;
#[path = "server_socket_options.rs"]
mod socket_options;
#[cfg(test)]
#[path = "tests/listeners/server_tcp_diag_tests.rs"]
mod tcp_diag_tests;
#[cfg(test)]
#[path = "tests/server_tests.rs"]
mod tests;
#[path = "server_wire.rs"]
mod wire;

#[path = "startup/wrappers.rs"]
mod startup;
pub use startup::{run_with_client_access_and_options, run_with_listener_updates, DnsOptions};

const MAX_DNS_CONCURRENT_QUERIES: usize = 64;
const RESOLUTION_TIMEOUT: Duration = Duration::from_secs(30);
const CACHE_SAVE_INTERVAL: Duration = Duration::from_secs(300);
const LISTENER_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const FAILURE_WARN_INTERVAL: Duration = Duration::from_secs(30);

/// Rate-limits DNS resolution failure warnings while counting suppressed ones.
struct FailureWarningGate {
    state: Mutex<(Option<Instant>, u64)>,
}

impl FailureWarningGate {
    fn new() -> Self {
        Self {
            state: Mutex::new((None, 0)),
        }
    }

    /// `None` when suppressed (counter incremented); `Some(n)` when a warning
    /// is due, `n` being the number of records suppressed since the last one.
    fn record(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state
            .0
            .is_some_and(|t| now.saturating_duration_since(t) < FAILURE_WARN_INTERVAL)
        {
            state.1 += 1;
            return None;
        }
        state.0 = Some(now);
        Some(std::mem::replace(&mut state.1, 0))
    }
}

/// Groups IPv4 peers by address and IPv6 peers by /64 prefix.
fn peer_limit_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

/// Per-peer share is 3/4 of the global limit, rounded down.
const fn per_peer_limit(total: usize) -> usize {
    total / 4 * 3
}

#[derive(Clone, Default)]
pub(super) struct PeerSlots {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

pub(super) struct PeerSlot {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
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

impl PeerSlots {
    /// Loopback peers are exempt from per-peer quotas (`Ok(None)`).
    pub(super) fn try_acquire(&self, ip: IpAddr, limit: usize) -> Result<Option<PeerSlot>, ()> {
        let canonical = ip.to_canonical();
        if canonical.is_loopback() {
            return Ok(None);
        }
        let key = peer_limit_key(canonical);
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(key).or_insert(0);
        if *count >= limit {
            return Err(());
        }
        *count += 1;
        drop(counts);
        Ok(Some(PeerSlot {
            counts: self.counts.clone(),
            ip: key,
        }))
    }
}

struct QueryCtx<T> {
    tunnel: T,
    cache: Arc<DnsCache>,
    providers: Arc<Vec<DohProvider>>,
    overrides: Arc<Vec<DnsOverride>>,
    /// Actual UDP and TCP endpoints, never configured port-zero placeholders.
    endpoints: Arc<RwLock<Vec<SocketAddr>>>,
    route_probe: local::RouteProbe,
    statistics: Arc<OnceLock<QueryStatistics>>,
    coalescer: coalesce::MissCoalescer,
    pool: Arc<ConnectionPool>,
    // Политика доступа клиентов компилируется из конфига один раз (serde-
    // валидация до старта); в hot path разбора пакета её нет — только проверка
    // скомпилированных правил.
    client_access: Arc<AllowedClients>,
    failure_warnings: Arc<FailureWarningGate>,
    peer_connections: Arc<PeerSlots>,
    peer_queries: Arc<PeerSlots>,
}

impl<T: Clone> Clone for QueryCtx<T> {
    fn clone(&self) -> Self {
        Self {
            tunnel: self.tunnel.clone(),
            cache: self.cache.clone(),
            providers: self.providers.clone(),
            overrides: self.overrides.clone(),
            endpoints: self.endpoints.clone(),
            route_probe: self.route_probe.clone(),
            statistics: self.statistics.clone(),
            coalescer: self.coalescer.clone(),
            pool: self.pool.clone(),
            client_access: self.client_access.clone(),
            failure_warnings: self.failure_warnings.clone(),
            peer_connections: self.peer_connections.clone(),
            peer_queries: self.peer_queries.clone(),
        }
    }
}

/// Serve DNS on all requested UDP/TCP endpoints until cancellation.
/// cancel-safe: NO for forced cancellation during persistence: socket work is
/// scoped and dropped, but statistics/cache publication can outlive this future.
/// Explicit shutdown stops networking, joins prefetch and drains statistics,
/// then drains active cache publication before the final save.
pub async fn run<T, F>(
    listen: &[String],
    tunnel: T,
    cache: Arc<DnsCache>,
    providers: Vec<DohProvider>,
    overrides: Vec<DnsOverride>,
    cache_path: PathBuf,
    shutdown: CancellationToken,
) -> Result<()>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    // Политика по умолчанию — `*` (разрешить всех); фильтрация клиентов через
    // конфиг включается через `run_with_client_access`.
    run_with_client_access_and_options(
        listen,
        tunnel,
        cache,
        providers,
        overrides,
        cache_path,
        shutdown,
        AllowedClients::default(),
        DnsOptions::default(),
        None,
    )
    .await
}

/// То же, что [`run`], но с независимой DNS client ACL: политика передаётся
/// последним параметром `client_access` и применяется к UDP и TCP слушателям
/// по реальному source-адресу пира. Публичная сигнатура `run` не меняется.
pub use startup::{run_with_client_access, run_with_client_access_and_ready};

/// Like [`run_with_client_access_and_options`], additionally reporting latest
/// bound socket addresses (including recovery rebinds) through the updates
/// watch channel when provided. The updates sender closes when networking stops.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_listener_updates_and_options<T, F>(
    listen: &[String],
    tunnel: T,
    cache: Arc<DnsCache>,
    providers: Vec<DohProvider>,
    overrides: Vec<DnsOverride>,
    cache_path: PathBuf,
    shutdown: CancellationToken,
    client_access: AllowedClients,
    options: DnsOptions,
    mut ready: Option<tokio::sync::oneshot::Sender<Result<Vec<SocketAddr>>>>,
    updates: Option<tokio::sync::watch::Sender<Vec<SocketAddr>>>,
) -> Result<()>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    let bound = match bind_listeners(listen).await {
        Ok(bound) => bound,
        Err(error) => {
            if let Some(ready) = ready.take() {
                error!(%error, "dns server exited");
                let (reported, returned) = shared_startup_error(error);
                let _ = ready.send(Err(reported));
                return Err(returned);
            }
            return Err(error);
        }
    };
    let BoundListeners {
        udp: udp_sockets,
        tcp: tcp_listeners,
        endpoints,
        retry,
    } = bound;
    if ready.is_some() || updates.is_some() {
        let addresses = udp_sockets
            .iter()
            .map(|socket| socket.local_addr())
            .chain(tcp_listeners.iter().map(TcpListener::local_addr))
            .collect::<std::io::Result<Vec<_>>>();
        let addresses = match addresses {
            Ok(addresses) => addresses,
            Err(error) => {
                let error =
                    anyhow::Error::new(error).context("getting bound DNS listener addresses");
                error!(%error, "dns server exited");
                let (reported, returned) = shared_startup_error(error);
                if let Some(ready) = ready {
                    let _ = ready.send(Err(reported));
                }
                return Err(returned);
            }
        };
        if let Some(tx) = &updates {
            tx.send_replace(addresses.clone());
        }
        if let Some(ready) = ready {
            let _ = ready.send(Ok(addresses));
        }
    }
    let opening = async {
        if options.history_enabled {
            StatisticsWorker::open(StatisticsPaths::from_cache_path(&cache_path))
                .await
                .map(Some)
        } else {
            Ok(None)
        }
    };
    let ctx = QueryCtx {
        tunnel,
        cache: cache.clone(),
        providers: Arc::new(providers),
        overrides: Arc::new(overrides),
        endpoints: Arc::new(RwLock::new(endpoints)),
        route_probe: local::route_probe(),
        statistics: Arc::default(),
        coalescer: coalesce::MissCoalescer::default(),
        pool: Arc::new(ConnectionPool::default()),
        client_access: Arc::new(client_access),
        failure_warnings: Arc::new(FailureWarningGate::new()),
        peer_connections: Arc::new(PeerSlots::default()),
        peer_queries: Arc::new(PeerSlots::default()),
    };
    serve_owned_lifecycle(
        (udp_sockets, tcp_listeners, retry, updates),
        ctx,
        opening,
        options.history_enabled && options.prefetch_enabled,
        shutdown,
        |worker| async move {
            if let Some(worker) = worker {
                worker.shutdown().await?;
            }
            Ok(())
        },
        || {},
        || cache.save(&cache_path),
    )
    .await
}

/// Owns networking under the lifecycle's cancellation select.
/// cancel-safe: yes — dropping it drops all listener and retry futures.
async fn run_networking<T, F, R, I>(
    udp_sockets: Vec<Arc<UdpSocket>>,
    tcp_listeners: Vec<TcpListener>,
    retry: I,
    updates: Option<tokio::sync::watch::Sender<Vec<SocketAddr>>>,
    ctx: QueryCtx<T>,
    backend: Arc<Semaphore>,
    connections: Arc<Semaphore>,
) -> Result<()>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
    R: Future<Output = ListenerPair>,
    I: IntoIterator<Item = R>,
{
    let mut udp_loops: FuturesUnordered<_> = udp_sockets
        .into_iter()
        .map(|socket| listener::udp_loop(socket, ctx.clone(), backend.clone()))
        .collect::<FuturesUnordered<_>>();
    let mut tcp_loops: FuturesUnordered<_> = tcp_listeners
        .into_iter()
        .map(|socket| listener::tcp_loop(socket, ctx.clone(), backend.clone(), connections.clone()))
        .collect::<FuturesUnordered<_>>();
    let mut retries: FuturesUnordered<R> = retry.into_iter().collect();
    loop {
        tokio::select! {
            _ = udp_loops.next() => return Err(anyhow::anyhow!("UDP DNS listener loop exited unexpectedly")),
            _ = tcp_loops.next() => return Err(anyhow::anyhow!("TCP DNS listener loop exited unexpectedly")),
            pair = retries.next(), if !retries.is_empty() => {
                if let Some((addr, udp, tcp)) = pair {
                    publish_listener_endpoints(&ctx, &udp, &tcp)?;
                    if let Some(tx) = &updates {
                        let pair = [udp.local_addr()?, tcp.local_addr()?];
                        tx.send_modify(|addresses| addresses.extend(pair));
                    }
                    info!(listen_addr = %addr, "DNS listener pair recovered");
                    udp_loops.push(listener::udp_loop(Arc::new(udp), ctx.clone(), backend.clone()));
                    tcp_loops.push(listener::tcp_loop(tcp, ctx.clone(), backend.clone(), connections.clone()));
                }
            }
        }
    }
}

#[derive(Debug)]
struct BoundListeners {
    udp: Vec<Arc<UdpSocket>>,
    tcp: Vec<TcpListener>,
    endpoints: Vec<SocketAddr>,
    retry: Vec<String>,
}

/// cancel-safe: yes — every bind owns its pair; errors/cancellation drop all
/// accumulated sockets, and a failed TCP bind releases its UDP half.
async fn bind_listeners(listen: &[String]) -> Result<BoundListeners> {
    if listen.is_empty() {
        bail!("no listen addresses configured for the DNS server");
    }
    let mut udp_sockets = Vec::with_capacity(listen.len());
    let mut tcp_listeners = Vec::with_capacity(listen.len());
    let mut endpoints = Vec::with_capacity(listen.len() * 2);
    let mut skipped = Vec::new();
    let mut retry = Vec::new();
    for addr in listen {
        let (udp, tcp) = match bind_pair(addr).await {
            Ok(pair) => pair,
            Err(error) => match skipped_bind_reason(&error) {
                Some((protocol, reason)) => {
                    warn!(listen_addr = %addr, protocol, kind = ?reason.kind(),
                        os_error = ?reason.raw_os_error(), os_reason = %reason,
                        "skipping unavailable DNS listener pair");
                    skipped.push(format!("{addr}: {error:#} (kind: {:?})", reason.kind()));
                    if reason.kind() == std::io::ErrorKind::AddrNotAvailable {
                        retry.push(addr.clone());
                    }
                    continue;
                }
                None => return Err(error),
            },
        };
        let bound = udp.local_addr()?;
        endpoints.extend(listener_endpoints(&udp, &tcp)?);
        info!(listen_addr = %bound, "DNS server listening (UDP + TCP)");
        udp_sockets.push(Arc::new(udp));
        tcp_listeners.push(tcp);
    }
    if udp_sockets.is_empty() {
        bail!(
            "no DNS listener pairs could be bound: {}",
            skipped.join("; ")
        );
    }
    Ok(BoundListeners {
        udp: udp_sockets,
        tcp: tcp_listeners,
        endpoints,
        retry,
    })
}

// Only bind failures are eligible, never address parsing or option/getter errors.
// Keep bind_pair's existing anyhow context and wording intact for hard failures.
fn skipped_bind_reason(error: &anyhow::Error) -> Option<(&'static str, &std::io::Error)> {
    let reason = error.downcast_ref::<std::io::Error>()?;
    if !matches!(
        reason.kind(),
        std::io::ErrorKind::AddrInUse
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::AddrNotAvailable
    ) {
        return None;
    }
    let context = error.to_string();
    let protocol = if context.starts_with("failed to bind UDP DNS listener on ") {
        "UDP"
    } else if context.starts_with("failed to bind TCP DNS listener on ") {
        "TCP"
    } else {
        return None;
    };
    Some((protocol, reason))
}

type ListenerPair = (String, UdpSocket, TcpListener);

/// Retries only startup-skipped addresses and stays owned by networking.
/// cancel-safe: yes — dropping this future drops its delay/bind_pair future and
/// any partially bound UDP half, while `bind_pair` owns both pair resources.
async fn retry_listener_pair(addr: String) -> ListenerPair {
    let delay = || tokio::time::sleep(LISTENER_RETRY_INTERVAL);
    let bind_addr = addr.clone();
    let (addr, (udp, tcp)) = retry_listener_pair_with(addr, delay, move |_| {
        let bind_addr = bind_addr.clone();
        async move { bind_pair(&bind_addr).await }
    })
    .await;
    (addr, udp, tcp)
}

/// Test seam for owned retry timing and pair binding.
/// cancel-safe: yes — dropping it drops both pending operations and their owned
/// resources; no retry task is detached.
async fn retry_listener_pair_with<B, BF, D, DF, T>(
    addr: String,
    mut delay: D,
    mut bind: B,
) -> (String, T)
where
    B: FnMut(&str) -> BF,
    BF: Future<Output = Result<T>>,
    D: FnMut() -> DF,
    DF: Future<Output = ()>,
{
    loop {
        delay().await;
        match bind(&addr).await {
            Ok(value) => return (addr, value),
            Err(error) => debug!(listen_addr = %addr, %error, "DNS listener retry failed"),
        }
    }
}

/// Bind attempts for an ephemeral (port 0) UDP+TCP pair.
const EPHEMERAL_BIND_ATTEMPTS: usize = 32;

/// First port of the IANA dynamic range and its size.
const DYNAMIC_PORT_START: u16 = 49152;
const DYNAMIC_PORT_COUNT: u64 = 16384;

/// cancel-safe: yes — a failed/cancelled TCP bind drops the already bound UDP socket.
pub(crate) async fn bind_pair(addr: &str) -> Result<(UdpSocket, TcpListener)> {
    bind_pair_with(addr, TcpListener::bind).await
}

fn port_collision(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
    )
}

/// An unpredictable port of the dynamic range. The OS hands out ephemeral
/// ports almost sequentially, so inside a wide reserved band (Windows excludes
/// whole 100-port blocks per protocol, UDP and TCP differently) retrying port 0
/// keeps landing in the same band.
fn random_dynamic_port() -> u16 {
    use std::hash::BuildHasher;
    let random = std::collections::hash_map::RandomState::new().hash_one(());
    DYNAMIC_PORT_START + (random % DYNAMIC_PORT_COUNT) as u16
}

/// Bind a UDP socket and a TCP listener on the same address. For a requested
/// port of 0 the first attempt lets the OS choose; a port collision on either
/// protocol (`AddrInUse`, or `PermissionDenied` for a reserved port, i.e.
/// `WSAEACCES`) is retried on a random dynamic port. A fixed port and any other
/// error fail at once.
/// cancel-safe: yes — each attempt owns its sockets and drops them on failure.
async fn bind_pair_with<B, Fut>(addr: &str, mut bind_tcp: B) -> Result<(UdpSocket, TcpListener)>
where
    B: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = std::io::Result<TcpListener>>,
{
    let requested = addr.parse::<SocketAddr>().ok();
    let ephemeral = requested.is_some_and(|a| a.port() == 0);
    let mut target = addr.to_owned();
    for attempt in 1..=EPHEMERAL_BIND_ATTEMPTS {
        let retry = ephemeral && attempt < EPHEMERAL_BIND_ATTEMPTS;
        let retry_with_random_port = |target: &mut String| {
            if let Some(requested) = requested {
                *target = SocketAddr::new(requested.ip(), random_dynamic_port()).to_string();
            }
        };
        let udp = match UdpSocket::bind(&target).await {
            Ok(udp) => udp,
            Err(error) if retry && port_collision(&error) => {
                retry_with_random_port(&mut target);
                continue;
            }
            Err(error) => {
                return Err(anyhow::Error::new(error)
                    .context(format!("failed to bind UDP DNS listener on {target}")));
            }
        };
        let bound = udp.local_addr()?;
        match bind_tcp(bound).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(error) if retry && port_collision(&error) => retry_with_random_port(&mut target),
            Err(error) => {
                return Err(anyhow::Error::new(error)
                    .context(format!("failed to bind TCP DNS listener on {bound}")));
            }
        }
    }
    unreachable!("the last attempt returns its own error")
}

fn publish_listener_endpoints<T>(
    ctx: &QueryCtx<T>,
    udp: &UdpSocket,
    tcp: &TcpListener,
) -> Result<()> {
    let endpoints = listener_endpoints(udp, tcp)?;
    ctx.endpoints
        .write()
        .expect("DNS endpoints lock poisoned")
        .extend(endpoints);
    Ok(())
}

/// Keep backend SocketAddr APIs while recording actual per-socket coverage.
fn listener_endpoints(udp: &UdpSocket, tcp: &TcpListener) -> Result<Vec<SocketAddr>> {
    let mut endpoints = Vec::with_capacity(4);
    for (bound, socket) in [
        (udp.local_addr()?, socket2::SockRef::from(udp)),
        (tcp.local_addr()?, socket2::SockRef::from(tcp)),
    ] {
        endpoints.push(bound);
        if bound.is_ipv6() {
            let only_v6 = socket_options::only_v6(&socket)
                .with_context(|| format!("failed to read DNS listener IPV6_V6ONLY on {bound}"))?;
            if bound.ip().is_unspecified() && !only_v6 {
                endpoints.push(SocketAddr::from((
                    std::net::Ipv4Addr::UNSPECIFIED,
                    bound.port(),
                )));
            }
        }
    }
    Ok(endpoints)
}

/// cancel-safe: NO for forced cancellation during a cache publication: the
/// cache's blocking worker owns the serialization guard until publication ends.
/// Explicit shutdown stops socket work first and drains the one active save.
async fn serve_with_saves<L, S, Make>(
    listeners: L,
    mut save: Make,
    shutdown: CancellationToken,
) -> Result<()>
where
    L: Future<Output = Result<()>>,
    S: Future<Output = Result<(), DnsServerError>>,
    Make: FnMut() -> S,
{
    let mut listeners = Box::pin(listeners);
    let mut saves = FuturesUnordered::new();
    let mut ticker = interval(CACHE_SAVE_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ticker.tick().await;
    let result = loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break Ok(()),
            result = &mut listeners => break result,
            result = saves.next(), if !saves.is_empty() => {
                if let Some(Err(error)) = result { warn!(%error, "periodic dns cache save failed"); }
            }
            _ = ticker.tick() => {
                if saves.is_empty() { saves.push(save()); }
            }
        }
    };
    drop(listeners);
    while let Some(result) = saves.next().await {
        if let Err(error) = result {
            warn!(%error, "periodic dns cache save failed during drain");
        }
    }
    if let Err(error) = save().await {
        warn!(%error, "final dns cache save failed at shutdown");
    }
    result
}

/// Local answers always precede every external route, even a wildcard override.
/// Explicit overrides only bypass the non-loopback own-address PTR suppression.
/// cancel-safe: yes — local preflight owns its bounded, payload-free probe.
fn inline_answer<'a, T>(
    ctx: &QueryCtx<T>,
    question: &'a Query,
) -> impl Future<Output = Option<ResolvedAnswer>> + Send + 'a {
    let host = wire::hostname_of(question);
    let explicit_override = find_override(&ctx.overrides, &host).is_some();
    // Snapshot only local-policy/cache state before constructing the future:
    // borrowing QueryCtx across await would require the tunnel factory to be Sync.
    let endpoints = ctx
        .endpoints
        .read()
        .expect("DNS endpoints lock poisoned")
        .clone();
    let cache = Arc::clone(&ctx.cache);
    let probe = ctx.route_probe.clone();
    async move {
        local::preflight_with_probe(question, &host, &endpoints, explicit_override, move |ip| {
            probe(ip)
        })
        .await
        .or_else(|| cache.get(question))
    }
}

/// cancel-safe: yes — timeout drops tunnel acquisition and the current owned
/// transport future. No detached resolution task exists. Cache insertion occurs
/// synchronously only after a complete DNS result, including NXDOMAIN/NODATA.
async fn resolve_miss<T, F>(
    ctx: QueryCtx<T>,
    question: Query,
    deadline: Instant,
) -> Option<ResolvedAnswer>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    let endpoints = ctx
        .endpoints
        .read()
        .expect("DNS endpoints lock poisoned")
        .clone();
    finish_miss(deadline, &ctx.failure_warnings, async move {
        let host = wire::hostname_of(&question);
        let answer = if let Some(entry) = find_override(&ctx.overrides, &host) {
            match &entry.resolver {
                OverrideResolver::Dns { server } => {
                    resolve_via_dns_server(&question, *server, &endpoints).await?
                }
                OverrideResolver::System => resolve_via_system(&question, &endpoints).await?,
            }
        } else {
            let Some(answer) = acquire_then_resolve(ctx.tunnel, |tor| {
                pool_exchange(&question, tor, &ctx.providers, &ctx.pool)
            })
            .await?
            else {
                return Ok(None);
            };
            answer
        };
        ctx.cache.insert(&question, &answer);
        Ok::<_, DnsServerError>(Some(answer))
    })
    .await
}

// Erase TLS/provider future layout at the exchange boundary, not by raising
// recursion_limit. The owning box is dropped by the same absolute miss deadline.
fn pool_exchange<'a>(
    question: &'a Query,
    tor: TorTunnel,
    providers: &'a [DohProvider],
    pool: &'a ConnectionPool,
) -> futures::future::BoxFuture<'a, Result<ResolvedAnswer, DnsServerError>> {
    Box::pin(async move { resolve_pooled(question, &tor, providers, pool).await })
}

/// cancel-safe: yes — dropping this future drops only this caller's guard and
/// deadline-wait on the shared handle.
fn coalesced_miss<T, F>(
    ctx: &QueryCtx<T>,
    peer_ip: IpAddr,
    question: Query,
    deadline: Instant,
    backend: &Arc<Semaphore>,
) -> Option<impl Future<Output = Option<ResolvedAnswer>> + Send + 'static + use<T, F>>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    use coalesce::Registration;

    let registration = ctx
        .coalescer
        .register(&question, peer_ip, backend, |permit| {
            let ctx = ctx.clone();
            let question = question.clone();
            async move {
                let answer = resolve_miss(ctx, question, deadline).await;
                drop(permit);
                answer
            }
        });
    let (shared, guard) = match registration {
        Registration::Leader(shared, guard) | Registration::Follower(shared, guard) => {
            (shared, guard)
        }
        Registration::Saturated | Registration::PeerSaturated | Registration::NoPermit => {
            return None
        }
    };
    Some(async move {
        let _guard = guard;
        coalesce::await_shared(shared, deadline).await
    })
}

/// cancel-safe: yes — acquisition and exchange are owned child futures, with no
/// detached work. This composition permits deadline tests without constructing Tor.
async fn acquire_then_resolve<T, F, R, Exchange, E>(
    acquire: T,
    exchange: Exchange,
) -> Result<Option<ResolvedAnswer>, DnsServerError>
where
    T: FnOnce() -> F,
    F: Future<Output = Option<R>>,
    Exchange: FnOnce(R) -> E,
    E: Future<Output = Result<ResolvedAnswer, DnsServerError>>,
{
    let Some(resource) = acquire().await else {
        return Ok(None);
    };
    exchange(resource).await.map(Some)
}

/// cancel-safe: yes — the absolute deadline drops the whole miss future.
async fn finish_miss<F>(
    deadline: Instant,
    warnings: &FailureWarningGate,
    work: F,
) -> Option<ResolvedAnswer>
where
    F: Future<Output = Result<Option<ResolvedAnswer>, DnsServerError>>,
{
    let result = timeout_at(deadline, work).await;
    match result {
        Ok(Ok(answer)) => answer,
        Ok(Err(error)) => {
            debug!(%error, "dns resolution failed; answering SERVFAIL");
            if let Some(suppressed) = warnings.record(Instant::now()) {
                warn!(%error, suppressed, "dns resolution failed; answering SERVFAIL");
            }
            None
        }
        Err(_) => None,
    }
}

fn record_question<T>(ctx: &QueryCtx<T>, question: &Query) {
    if crate::doh_client::is_onion(question) {
        return;
    }
    if let Some(statistics) = ctx.statistics.get() {
        match statistics.record(question) {
            RecordOutcome::Accepted => {}
            RecordOutcome::DroppedFull => {
                let status = statistics.status();
                // Log at exponentially spaced loss counts, never question data.
                if status.dropped_full.is_power_of_two() {
                    warn!(
                        dropped = status.dropped_full,
                        "DNS query accounting degraded: bounded ingress full"
                    );
                }
            }
            // The worker reports the root persistence/closure failure. Do not
            // amplify it into a warning for every foreground query.
            RecordOutcome::Closed => {}
        }
    }
}

/// Refresh uses the same local policy and miss routes as foreground, but never
/// records a client observation. Fresh cached answers (>60 seconds remaining)
/// are returned after local policy; near-expiry or absent entries are refreshed.
/// cancel-safe: yes — local probe, admission retry and exchange are scoped under
/// one deadline; dropping the future releases the owned backend permit.
async fn refresh_question<T, F>(
    ctx: QueryCtx<T>,
    question: Query,
    backend: Arc<Semaphore>,
) -> Option<ResolvedAnswer>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    refresh_question_until(ctx, question, backend, Instant::now() + RESOLUTION_TIMEOUT).await
}

/// cancel-safe: yes — no detached work; all awaits are within the same terminal
/// timeout and permit release is RAII on success, failure and cancellation.
async fn refresh_question_until<T, F>(
    ctx: QueryCtx<T>,
    question: Query,
    backend: Arc<Semaphore>,
    deadline: Instant,
) -> Option<ResolvedAnswer>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    timeout_at(deadline, async move {
        let host = wire::hostname_of(&question);
        let explicit_override = find_override(&ctx.overrides, &host).is_some();
        let probe = ctx.route_probe.clone();
        let endpoints = ctx
            .endpoints
            .read()
            .expect("DNS endpoints lock poisoned")
            .clone();
        if let Some(answer) = local::preflight_with_probe(
            &question,
            &host,
            &endpoints,
            explicit_override,
            move |ip| probe(ip),
        )
        .await
        {
            return Some(answer);
        }
        if ctx
            .cache
            .remaining_ttl(&question)
            .is_some_and(|remaining| remaining > Duration::from_secs(60))
        {
            return ctx.cache.get(&question);
        }
        // Atomically require two available slots, then immediately return one:
        // background owns one and never consumes the last foreground slot.
        let permit = loop {
            if backend.available_permits() > 1 {
                if let Ok(mut reserved) = backend.clone().try_acquire_many_owned(2) {
                    let permit = reserved.split(1)?;
                    drop(reserved);
                    break permit;
                }
            }
            if backend.is_closed() {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        let answer = resolve_miss(ctx, question, deadline).await;
        drop(permit);
        answer
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
pub(crate) fn encode_cached_for_test(request: &Message, answer: Message) -> Option<Vec<u8>> {
    wire::encode_udp_response(wire::build_response(
        request,
        Some(answer),
        ResponseCode::ServFail,
    ))
}

fn response(request: &Message, answer: Option<ResolvedAnswer>) -> Message {
    wire::build_response(request, answer.map(|a| a.message), ResponseCode::ServFail)
}
