//! The shared SOCKS5/HTTP CONNECT listener runtime: egress selection, the accept loop, and
//! the per-connection handler.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use arti_wrapper::PostPools;
#[cfg(test)]
use arti_wrapper::TorTunnel;
use auth::AuthState;
use auth_controls::{LoginSecurity, WarningReason};
use resocks5_net::connect::HostPort;
use resocks5_net::server::Reply;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::SecurityConfig;
use crate::route::resolve_admitted_route;
pub(crate) use crate::route::{RealTorConnector, TorConnector};
use crate::startup::{
    classify_conn_failure, AuthStateVerifier, STAGE_CONNECT_TOR, STAGE_CONNECT_UPSTREAM,
    STAGE_HANDSHAKE, STAGE_RELAY,
};
use crate::upstream;
use crate::upstream::relay;
use crate::upstream::RelayParty;
use crate::upstream::RelayRemote::{Tor, Upstream};
#[cfg(test)]
use tor_socks5_runtime::arti_observability::ObservationSink;
use tor_socks5_runtime::conn_health::ConnHealthCounters;
use tor_socks5_runtime::tor_watchdog::TorHandle;

/// Maximum concurrent SOCKS5 connections. Each may run an Argon2id verify
/// (~5 MiB working memory, 2 passes), so unbounded spawns risk resource
/// exhaustion under connection floods.
#[cfg(test)]
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Absolute deadline for the entire SOCKS5/HTTP CONNECT handshake, including
/// method negotiation, password authentication (including Argon2 verification),
/// and the CONNECT request. Armed once when the handshake starts and never renewed — a
/// client trickling valid bytes one at a time still hits it. On expiry the
/// client socket is dropped and the connection task exits, releasing its
/// `MAX_CONCURRENT_CONNECTIONS` permit.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(30);

/// Connection-level reset, aborted, and interrupted errors are retried immediately.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(500);

/// Предельное время ожидания фоновых производителей после отмены.
/// Застрявшая задача прерывается, а её дескриптор сохраняется до завершения.
const PRODUCER_JOIN_TIMEOUT: Duration = Duration::from_secs(120);

/// Предельное время ожидания фоновых производителей после отмены.
/// Застрявшая задача прерывается, а её дескриптор сохраняется до завершения.
/// Tor egress: the live tunnel handle plus the global proxy pools and the
/// bookkeeping needed to route and shut down Tor-based connections.
#[derive(Clone)]
struct TorEgress {
    handle: TorHandle,
    global_pre: Option<Arc<proxy_config::ProxyPool>>,
    global_post: Option<Arc<proxy_config::ProxyPool>>,
    dns_enabled: bool,
    registry: Option<Arc<owners::OwnerRegistry>>,
    pools: Arc<PostPools>,
}

/// Where accepted connections egress. An enabled upstream SOCKS5 proxy
/// replaces Tor entirely.
#[derive(Clone)]
enum Egress {
    Tor(TorEgress),
    Upstream(Arc<upstream::Upstream>),
}

struct RegistryRunGuard(Arc<owners::OwnerRegistry>);
impl Drop for RegistryRunGuard {
    fn drop(&mut self) {
        self.0.begin_close();
    }
}

struct HandlerRunGuard(Arc<handlers::HandlerTasks>);
impl Drop for HandlerRunGuard {
    fn drop(&mut self) {
        self.0.begin_shutdown();
    }
}

async fn run_server_inner(
    set_stage: &mut (impl FnMut(crate::api::ServerStage) + Send),
    on_ready: &mut (impl FnMut(crate::api::Ready) + Send),
    args: ServerArgs,
    shutdown: impl std::future::Future<Output = ()> + Send,
    writer_started: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    tor_socks5_runtime::workers::begin_run_group()?;
    let result = run_server_body(set_stage, on_ready, args, shutdown, writer_started).await;
    lifecycle::finish_run_group(result).await
}
async fn run_server_body(
    set_stage: &mut (impl FnMut(crate::api::ServerStage) + Send),
    on_ready: &mut (impl FnMut(crate::api::Ready) + Send),
    args: ServerArgs,
    shutdown: impl std::future::Future<Output = ()> + Send,
    writer_started: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    set_stage(crate::api::ServerStage::Recovery);
    let startup_cancellation = CancellationToken::new();
    let shutdown = {
        let startup_cancellation = startup_cancellation.clone();
        async move {
            shutdown.await;
            startup_cancellation.cancel();
        }
    };
    tokio::pin!(shutdown);
    let ServerArgs {
        config,
        config_path,
        obs_sink,
        upstream_addr,
        upstream_user,
        upstream_pass,
        no_upstream,
        pt_binary,
        dns_startup_policy,
        require_auth_for_non_loopback,
        test_hooks,
    } = args;
    let (dns_tx, dns_rx) = tokio::sync::watch::channel(Vec::new());
    let mut ctx = phases::RunContext {
        dns_tx: Some(dns_tx),
        dns_rx,
        metrics: None,
        handler_guard: None,
        registry_guard: None,
        producer_guard: None,
        egress: None,
        binding: None,
        actual_addresses: Vec::new(),
        auth_state: None,
        owner_template: None,
        pre_socks: None,
        post_socks: None,
        pre_scopes_live: Arc::new(route_pool::ScopeMap::new()),
        post_pools_live: Arc::new(PostPools::new()),
        obs_sink,
        upstream_addr,
        upstream_user,
        upstream_pass,
        no_upstream,
        pt_binary,
        dns_startup_policy,
        require_auth_for_non_loopback,
        hooks: test_hooks,
        cfg: config,
        config_path,
        set_stage,
        on_ready,
        writer_started,
        startup_cancellation,
        cancelled: false,
        accept_loop_exited: false,
        shutdown: shutdown.as_mut(),
    };
    phases::phase_recovery(&mut ctx).await?;
    if ctx.cancelled {
        return Ok(());
    }
    phases::phase_validate(&mut ctx).await?;

    (ctx.set_stage)(crate::api::ServerStage::Bind);
    let listen = ctx.cfg.listen.clone();
    let mut shutdown = ctx.shutdown.as_mut();
    let binding = tokio::select! {
        biased;
        () = &mut shutdown => return Ok(()),
        result = binding::bind_listeners(&listen) => result?,
    };
    let actual_addresses = binding
        .listeners
        .iter()
        .map(TcpListener::local_addr)
        .collect::<std::io::Result<Vec<_>>>()
        .context("getting bound SOCKS5 listener addresses")?;
    ctx.binding = Some(binding);
    ctx.actual_addresses = actual_addresses;

    (ctx.set_stage)(crate::api::ServerStage::Config);
    // Cancellation + join plumbing for the Tor-side background producers.
    // Only the Tor egress spawns producers; the token and the collected
    // join handles stay unused (and empty) on the upstream path. Created
    // here so they outlive the egress match and are reachable from the
    // shutdown path below.
    let producer_owner = producers::ProducerTasks::retain()?;
    ctx.producer_guard = Some(producers::RunGuard(producer_owner.clone()));
    let producer_token = producer_owner.token();

    let metrics = crate::ServerMetrics::new(
        ctx.egress.is_none(),
        ctx.cfg.dns_server.enabled.then(|| ctx.dns_rx.clone()),
        ctx.pre_scopes_live.clone(),
        ctx.post_pools_live.clone(),
    );
    (ctx.on_ready)(crate::api::Ready::Metrics(metrics.clone()));
    ctx.metrics = Some(metrics);
    phases::phase_bootstrap(&mut ctx, &producer_owner, &producer_token).await?;
    if ctx.cancelled {
        return Ok(());
    }
    phases::phase_launch_producers(&mut ctx, &producer_owner, &producer_token).await;

    (ctx.set_stage)(crate::api::ServerStage::Config);
    if ctx.cfg.dns_server.enabled {
        phases::phase_dns(&mut ctx, &producer_owner, &producer_token).await?;
    }
    let handlers = phases::phase_serve(&mut ctx, &producer_owner, &producer_token).await?;
    phases::phase_shutdown(&mut ctx, &producer_owner, &handlers).await
}

#[cfg(test)]
pub(crate) use tor_socks5_runtime::conn_health::{ConnErrorKind, ConnStage};

// listen/tests/server_listen_tests.rs reaches this via `use super::*`.
#[cfg(test)]
use tokio::io::AsyncWriteExt;

#[allow(clippy::too_many_arguments)]
fn accept_loop_future(
    handlers: Arc<handlers::HandlerTasks>,
    listener: TcpListener,
    egress: Egress,
    auth: Option<Arc<AuthState>>,
    permits: Arc<tokio::sync::Semaphore>,
    tracking: handlers::ConnectionTracking,
    security: SecurityConfig,
    force_exit: bool,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    if force_exit {
        return Box::pin(async {});
    }
    Box::pin(handlers.accept_loop_tracked(
        listener,
        Arc::new(egress),
        auth,
        permits,
        tracking,
        security,
    ))
}

/// cancel-safe: NO — partial protocol replies/prefix writes/relay are terminal;
/// dropping this handler closes its owned client and egress, with no replay.
async fn handle_client_with_security(
    client: TcpStream,
    egress: Arc<Egress>,
    auth: Option<Arc<AuthState>>,
    conn_health: ConnHealthCounters,
    block_onion: bool,
    conn_id: u64,
    login_security: Arc<LoginSecurity>,
) -> Result<()> {
    let pools = match egress.as_ref() {
        Egress::Tor(tor) => Some(Arc::clone(&tor.pools)),
        // Upstream egress has no Tor post pools; `RealTorConnector::new`
        // treats `None` as "no Tor pools".
        Egress::Upstream(_) => None,
    };
    handle_client_with_connector_and_security(
        client,
        egress,
        auth,
        conn_health,
        block_onion,
        conn_id,
        login_security,
        RealTorConnector::new(pools),
    )
    .await
}

/// Test-only seam: the pre-F2 signatures, delegating with a fresh
/// [`LoginSecurity`] so direct-handler tests keep compiling unchanged.
#[cfg(test)]
async fn handle_client(
    client: TcpStream,
    egress: Egress,
    auth: Option<Arc<AuthState>>,
    conn_health: ConnHealthCounters,
    block_onion: bool,
    conn_id: u64,
) -> Result<()> {
    handle_client_with_security(
        client,
        Arc::new(egress),
        auth,
        conn_health,
        block_onion,
        conn_id,
        Arc::new(LoginSecurity::default()),
    )
    .await
}

/// Test-only seam: fake-connector entry with the pre-F2 signature,
/// delegating with a fresh [`LoginSecurity`].
#[cfg(test)]
async fn handle_client_with_connector<C: TorConnector + Send>(
    client: TcpStream,
    egress: Egress,
    auth: Option<Arc<AuthState>>,
    conn_health: ConnHealthCounters,
    block_onion: bool,
    conn_id: u64,
    connector: C,
) -> Result<()> {
    handle_client_with_connector_and_security(
        client,
        Arc::new(egress),
        auth,
        conn_health,
        block_onion,
        conn_id,
        Arc::new(LoginSecurity::default()),
        connector,
    )
    .await
}

/// cancel-safe: NO — abandoning a pending dial is terminal; never retry it.
async fn connect_while_open<T>(
    client: &TcpStream,
    pipeline: &[u8],
    connect: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = client_abandoned(client, !pipeline.is_empty()) => None,
        result = connect => Some(result),
    }
}

/// cancel-safe: yes — no payload consumed; a pending socket error always wins
/// the biased race in the same poll that clears it.
async fn client_abandoned(client: &TcpStream, has_pipeline: bool) {
    if !has_pipeline && !matches!(client.peek(&mut [0]).await, Ok(1..)) {
        return;
    }
    // After early data FIN is valid, and queued bytes stay readable forever.
    // Probe the nonblocking socket directly: Windows need not signal ERROR,
    // and waiting for readability could suppress the next SO_ERROR check.
    let mut byte = [std::mem::MaybeUninit::uninit(); 1];
    loop {
        if !matches!(client.take_error(), Ok(None)) {
            return;
        }
        if let Err(error) = socket2::SockRef::from(client).peek(&mut byte) {
            use std::io::ErrorKind::{Interrupted, WouldBlock};
            if !matches!(error.kind(), WouldBlock | Interrupted) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// cancel-safe: NO — частичный ответ или relay терминальны; отмена закрывает поток.
#[allow(clippy::too_many_arguments)]
async fn handle_client_with_connector_and_security<C: TorConnector + Send>(
    mut client: TcpStream,
    egress: Arc<Egress>,
    auth: Option<Arc<AuthState>>,
    conn_health: ConnHealthCounters,
    block_onion: bool,
    conn_id: u64,
    login_security: Arc<LoginSecurity>,
    mut connector: C,
) -> Result<()> {
    let started_at = std::time::Instant::now();
    // All durations below are measured from this handler-entry instant, not
    // from relay start and not from accept (accept time never reaches here).
    // Absolute deadline for the whole handshake chain — armed once here and
    // never renewed per read.
    let deadline = tokio::time::Instant::now() + HANDSHAKE_DEADLINE;
    let peer: std::net::IpAddr = client.peer_addr()?.ip();
    let proto_auth = auth.clone().map(|state| {
        Arc::new(AuthStateVerifier {
            state,
            peer,
            security: login_security.clone(),
        })
    });
    let (mut req, proof) = socks5_proto::accept_verified(&mut client, deadline, proto_auth)
        .await
        .map_err(|error| match error {
            socks5_proto::VerifiedError::Handshake(error) => anyhow::Error::new(error),
            other => anyhow::Error::new(other),
        })
        .context(STAGE_HANDSHAKE)?
        .into_parts();
    let lease = match (auth.as_ref(), proof.as_ref()) {
        (Some(state), Some(proof)) => match tokio::time::timeout_at(deadline, state.admit(proof))
            .await
            .map_err(|_| anyhow::Error::new(resocks5_net::server::ServerError::Deadline))
            .context(STAGE_HANDSHAKE)?
        {
            Some(lease) => Some(lease),
            None => {
                login_security.warn(peer, WarningReason::StaleProof);
                req.reply(&mut client, Reply::Forbidden).await.ok();
                return Ok(());
            }
        },
        (None, None) => None,
        _ => {
            req.reply(&mut client, Reply::Forbidden).await.ok();
            return Ok(());
        }
    };
    // Consume the SDK-owned prefix once. A partial write is terminal: never replay.
    let pipeline = req.take_pipeline();
    let HostPort { host, port } = HostPort::parse(req.target())
        .ok_or_else(|| anyhow!("SDK returned an invalid target authority"))
        .context(STAGE_HANDSHAKE)?;

    // Global onion gate comes first. The per-account gate below remains
    // useful for CLI deployments that grant onion access selectively.
    if block_onion && socks5_proto::is_onion(host) {
        // Destination-only, DEBUG: the structured warning below names the
        // fixed reason and the peer IP, never the raw .onion target.
        debug!(host = ?host, "refused .onion connection: blocked by security.block_onion");
        login_security.warn(peer, WarningReason::GlobalOnion);
        drop(lease);
        req.reply(&mut client, Reply::Forbidden).await.ok();
        return Ok(());
    }

    // Политика и маршрут берутся только из допущенного снимка.
    if socks5_proto::is_onion(host) && lease.as_ref().is_some_and(|lease| !lease.allowed_onion()) {
        login_security.warn(peer, WarningReason::AccountOnion);
        drop(lease);
        req.reply(&mut client, Reply::Forbidden).await.ok();
        return Ok(());
    }
    let peer_ip = client.peer_addr().ok().map(|addr| addr.ip());
    let user_allowed = match lease.as_ref().and_then(|lease| lease.allowed_clients()) {
        Some(acl) => peer_ip.is_some_and(|ip| acl.allows(ip)),
        None => true,
    };
    if !user_allowed {
        login_security.warn(peer, WarningReason::AccountClientAcl);
        drop(lease);
        req.reply(&mut client, Reply::Forbidden).await.ok();
        return Ok(());
    }
    let (global_pre, global_post, dns, upstream) = match egress.as_ref() {
        Egress::Tor(tor) => (
            tor.global_pre.as_deref(),
            tor.global_post.as_deref(),
            tor.dns_enabled,
            false,
        ),
        Egress::Upstream(_) => (None, None, false, true),
    };
    let route = match resolve_admitted_route(global_pre, global_post, lease.as_ref(), dns, upstream)
    {
        Ok(post) => post,
        Err(error) => {
            drop(lease);
            warn!(%error, "account route rejected");
            req.reply(&mut client, Reply::Forbidden).await.ok();
            return Ok(());
        }
    };

    match egress.as_ref() {
        Egress::Tor(tor) => {
            // Per-account Tor isolation: one circuit group per account,
            // anonymous clients share the unisolated circuit pool. The
            // isolation does not extend past the post relay.
            connector.set_account_isolation(
                lease
                    .as_ref()
                    .map(|lease| arti_wrapper::AccountIsolation::for_account(lease.username())),
            );
            let leg = tor_branch::TorLeg {
                handle: &tor.handle,
                registry: tor.registry.as_ref(),
                global_pre,
                pre: route.pre.as_ref(),
                post: route.post.as_ref(),
                admitted: lease.is_some(),
            };
            // Boxed: the dial future is too large to hold on the stack twice.
            let attempt = Box::pin(tor_branch::connect(&leg, &mut connector, host, port));
            let Some(connected) = connect_while_open(&client, &pipeline, attempt).await else {
                return Ok(());
            };
            drop(lease);
            let tor_stream = match connected {
                Ok(stream) => stream,
                Err(tor_branch::Failure::Forbidden) => {
                    warn!("account route rejected");
                    req.reply(&mut client, Reply::Forbidden).await.ok();
                    return Ok(());
                }
                Err(failure) => {
                    req.reply(&mut client, failure.reply()).await.ok();
                    return Err(failure.into_error().context(STAGE_CONNECT_TOR));
                }
            };
            debug!(host = ?host, port = port, "tor connection established");
            reply_established(
                &conn_health,
                started_at,
                req.reply(&mut client, Reply::Established),
            )
            .await?;
            // `DataStream` implements `futures::AsyncRead/Write`; wrap it for tokio.
            let mut tor_compat = tor_stream.compat();
            // `relay` consumes the already-buffered pipeline and returns one
            // sanitized final outcome, including errors and close attribution.
            let outcome = relay(&mut client, &mut tor_compat, conn_id, Tor, &pipeline).await;
            let relay_meta = log_relay_outcome(conn_id, started_at.elapsed(), &outcome);
            if let Some(error) = outcome.error {
                let meta = relay_meta.expect("metadata accompanies every relay error record");
                return Err(anyhow::Error::new(error).context(meta).context(STAGE_RELAY));
            }
            conn_health.record_relay_closed();
        }
        Egress::Upstream(up) => {
            debug!(host = ?host, port = port, "forwarding through upstream SOCKS5");
            let attempt = Box::pin(up.connect(host, port));
            let Some(upstream_result) = connect_while_open(&client, &pipeline, attempt).await
            else {
                return Ok(());
            };
            drop(lease);
            let mut upstream_stream = match upstream_result {
                Ok(stream) => stream,
                Err(e) => {
                    req.reply(&mut client, Reply::GeneralFailure).await.ok();
                    return Err(e.context(STAGE_CONNECT_UPSTREAM));
                }
            };
            reply_established(
                &conn_health,
                started_at,
                req.reply(&mut client, Reply::Established),
            )
            .await?;
            // See the Tor branch for the field/counter semantics.
            let outcome = relay(
                &mut client,
                &mut upstream_stream,
                conn_id,
                Upstream,
                &pipeline,
            )
            .await;
            let relay_meta = log_relay_outcome(conn_id, started_at.elapsed(), &outcome);
            if let Some(error) = outcome.error {
                let meta = relay_meta.expect("metadata accompanies every relay error record");
                return Err(anyhow::Error::new(error).context(meta).context(STAGE_RELAY));
            }
            conn_health.record_relay_closed();
        }
    }
    Ok(())
}

/// Sanitized relay-level metadata for the *final* per-connection error record
/// (the `connection finished with error` warning in `handlers.rs`). Carried
/// alongside a relay failure as a downcastable `anyhow` context layer so the
/// final record contains the same duration/byte-count/close-attribution data
/// as the relay record. Also used for an established-but-not-relaying
/// failure (a failed `Reply::Established`), with zero byte counts and
/// honest attributions. Holds no addresses and no raw error text — the
/// redaction guarantees of `RelayOutcome` are preserved.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayFinalMeta {
    /// Elapsed since HANDLER ENTRY (`handle_client_with_connector`), not
    /// relay-only and not since accept — accept time is not threaded into
    /// the handler, so this is the honest handler-lifetime duration.
    pub(crate) elapsed: Duration,
    pub(crate) bytes_client_to_remote: u64,
    pub(crate) bytes_remote_to_client: u64,
    pub(crate) first_closing_party: &'static str,
    pub(crate) io_error_side: &'static str,
}

impl std::fmt::Display for RelayFinalMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "relay final: elapsed={:?} bytes_client_to_remote={} bytes_remote_to_client={} first_closing_party={} io_error_side={}",
            self.elapsed,
            self.bytes_client_to_remote,
            self.bytes_remote_to_client,
            self.first_closing_party,
            self.io_error_side
        )
    }
}

/// cancel-safe: NO — a partial reply is terminal. Count the dial before
/// polling the write and never attach a Connect stage to its failure.
async fn reply_established<T, E: std::error::Error + Send + Sync + 'static>(
    counters: &ConnHealthCounters,
    started_at: std::time::Instant,
    reply: impl Future<Output = Result<T, E>>,
) -> Result<T> {
    counters.record_connect_ok();
    reply
        .await
        .map_err(|error| established_reply_failure(error, started_at))
}

/// A failed `Reply::Established` after Tor/upstream is set up but before any
/// relay byte: carry sanitized final metadata with zero byte counts, honest
/// `unknown` close attribution and `client` as the I/O-failing side (the
/// reply is written to the client). Deliberately attaches NO stage context:
/// connect_ok was already recorded, and a stage tag (any Connect tag in
/// particular) would make `record_failure` double-count `connect_failed`.
/// The classifier therefore sees the `Other` stage; with a dropish reply
/// I/O error that maps to `ConnErrorKind::Client`. The raw error text stays
/// out of the final record: the `io::Error` remains the outermost chain
/// entry and `handlers.rs` prints only its `kind` for such errors.
fn established_reply_failure<E: std::error::Error + Send + Sync + 'static>(
    error: E,
    started_at: std::time::Instant,
) -> anyhow::Error {
    let meta = RelayFinalMeta {
        elapsed: started_at.elapsed(),
        bytes_client_to_remote: 0,
        bytes_remote_to_client: 0,
        first_closing_party: RelayParty::Unknown.label(),
        io_error_side: RelayParty::Client.label(),
    };
    anyhow::Error::new(error).context(meta)
}

fn log_relay_outcome(
    conn_id: u64,
    elapsed: Duration,
    outcome: &upstream::RelayOutcome,
) -> Option<RelayFinalMeta> {
    let closing_party = outcome.first_closing_party.label();
    let io_error_side = outcome.io_error_side.label();
    let fields = (
        outcome.bytes_client_to_remote,
        outcome.bytes_remote_to_client,
    );
    let meta = RelayFinalMeta {
        elapsed,
        bytes_client_to_remote: fields.0,
        bytes_remote_to_client: fields.1,
        first_closing_party: closing_party,
        io_error_side,
    };
    if let Some(error) = outcome.error.as_ref() {
        warn!(
            conn_id,
            elapsed = ?elapsed,
            bytes_client_to_remote = fields.0,
            bytes_remote_to_client = fields.1,
            first_closing_party = closing_party,
            io_error_side = io_error_side,
            io_kind = ?error.kind(),
            "relay finished with error"
        );
        Some(meta)
    } else {
        info!(
            conn_id,
            elapsed = ?elapsed,
            bytes_client_to_remote = fields.0,
            bytes_remote_to_client = fields.1,
            first_closing_party = closing_party,
            io_error_side = io_error_side,
            "relay finished"
        );
        None
    }
}

#[cfg(test)]
#[path = "pending_connect_tests.rs"]
mod pending_connect_tests;

#[cfg(test)]
mod relay_final_log_tests {
    use super::*;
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

    #[test]
    fn relay_final_records_include_counts_close_duration_and_sanitized_error() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || LogBuffer(Arc::clone(&writer)))
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            log_relay_outcome(
                11,
                Duration::from_millis(12),
                &upstream::RelayOutcome {
                    bytes_client_to_remote: 13,
                    bytes_remote_to_client: 17,
                    first_closing_party: upstream::RelayParty::Client,
                    io_error_side: upstream::RelayParty::Unknown,
                    error: None,
                },
            );
            log_relay_outcome(
                12,
                Duration::from_millis(34),
                &upstream::RelayOutcome {
                    bytes_client_to_remote: 19,
                    bytes_remote_to_client: 23,
                    first_closing_party: upstream::RelayParty::Tor,
                    io_error_side: upstream::RelayParty::Tor,
                    error: Some(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "relay I/O failed",
                    )),
                },
            );
        });

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = logs.lines().collect();
        assert_eq!(lines.len(), 2, "{logs}");
        for (id, elapsed, sent, received, closer) in
            [(11, "12ms", 13, 17, "client"), (12, "34ms", 19, 23, "tor")]
        {
            let line = lines
                .iter()
                .find(|line| line.contains(&format!("conn_id={id}")))
                .expect("a final record for every established relay");
            assert!(line.contains(&format!("elapsed={elapsed}")), "{line}");
            assert!(
                line.contains(&format!("bytes_client_to_remote={sent}")),
                "{line}"
            );
            assert!(
                line.contains(&format!("bytes_remote_to_client={received}")),
                "{line}"
            );
            assert!(
                line.contains(&format!("first_closing_party=\"{closer}\"")),
                "{line}"
            );
        }
        assert!(lines[1].contains("relay finished with error"));
        assert!(!logs.contains("private-error-marker"));
        assert!(!logs.contains("bridge"));
    }

    #[test]
    fn relay_error_carries_downcastable_final_meta_and_classifies_as_before() {
        let outcome = upstream::RelayOutcome {
            bytes_client_to_remote: 19,
            bytes_remote_to_client: 23,
            first_closing_party: upstream::RelayParty::Tor,
            io_error_side: upstream::RelayParty::Tor,
            error: Some(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "relay I/O failed",
            )),
        };
        let meta = log_relay_outcome(13, Duration::from_millis(34), &outcome)
            .expect("metadata accompanies every relay error record");

        // Same construction the relay error-return path performs.
        let error = anyhow::Error::new(outcome.error.unwrap())
            .context(meta)
            .context(STAGE_RELAY);

        // Classification is unchanged: relay stage, dropish-I/O relay kind.
        assert_eq!(
            classify_conn_failure(&error),
            (ConnStage::Relay, ConnErrorKind::Relay)
        );

        // The final per-connection record (handlers.rs) recovers the metadata.
        let meta = error
            .downcast_ref::<RelayFinalMeta>()
            .expect("final metadata is downcastable from the relay error");
        assert_eq!(meta.elapsed, Duration::from_millis(34));
        assert_eq!(meta.bytes_client_to_remote, 19);
        assert_eq!(meta.bytes_remote_to_client, 23);
        assert_eq!(meta.first_closing_party, "tor");
        assert_eq!(meta.io_error_side, "tor");
    }

    /// A failed `Reply::Established` after Tor/upstream is established but
    /// before any relay byte: the final metadata must carry zero byte
    /// counts, honest `unknown` close attribution, `client` as the failing
    /// side and the connection elapsed duration — and no raw error text.
    #[test]
    fn established_reply_failure_carries_zero_counts_and_honest_attribution() {
        let started_at = std::time::Instant::now();
        let error = established_reply_failure(
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "private-error-marker bridge 1.2.3.4",
            ),
            started_at,
        );

        // Same construction handlers.rs applies: classify, then emit. With
        // NO stage context the classifier must land on the Other stage —
        // in particular NOT on Connect, which was already counted as ok.
        let (stage, _) = classify_conn_failure(&error);
        assert_eq!(stage, ConnStage::Other);
        assert_ne!(stage, ConnStage::Connect);

        let meta = error
            .downcast_ref::<RelayFinalMeta>()
            .expect("established failure carries downcastable final metadata");
        assert_eq!(meta.bytes_client_to_remote, 0);
        assert_eq!(meta.bytes_remote_to_client, 0);
        assert_eq!(meta.first_closing_party, "unknown");
        assert_eq!(meta.io_error_side, "client");
        assert!(meta.elapsed <= started_at.elapsed());

        // The sanitized fields are recoverable, the raw text is not part of
        // the metadata — handlers.rs only prints the io error kind.
        let rendered = format!("{meta}");
        assert!(!rendered.contains("private-error-marker"));
        assert!(!rendered.contains("bridge"));
    }

    #[tokio::test]
    async fn established_reply_failure_does_not_double_count_connect_failures() {
        // Fail the real reply write after parsing, outside the dial race.
        // Duplex gives BrokenPipe on every platform once the peer is gone.
        let (mut peer, mut client) = tokio::io::duplex(128);
        peer.write_all(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let (mut req, _) = socks5_proto::accept_verified(
            &mut client,
            tokio::time::Instant::now() + HANDSHAKE_DEADLINE,
            None::<Arc<AuthStateVerifier>>,
        )
        .await
        .unwrap()
        .into_parts();
        assert!(req.take_pipeline().is_empty());
        drop(peer);
        let counters = ConnHealthCounters::default();
        let error = reply_established(
            &counters,
            std::time::Instant::now(),
            req.reply(&mut client, Reply::Established),
        )
        .await
        .expect_err("reply peer is gone");

        // Exactly the accept-loop sequence: classify, then record.
        let (stage, kind) = classify_conn_failure(&error);
        assert_ne!(
            stage,
            ConnStage::Connect,
            "an established reply failure must never carry a Connect tag"
        );
        assert_eq!(
            kind,
            ConnErrorKind::Client,
            "the reply is written to the client"
        );

        // The failure carries the established-but-not-relaying metadata.
        let meta = error
            .downcast_ref::<RelayFinalMeta>()
            .expect("established failure carries downcastable final metadata");
        assert_eq!(meta.bytes_client_to_remote, 0);
        assert_eq!(meta.bytes_remote_to_client, 0);
        assert_eq!(meta.first_closing_party, "unknown");
        assert_eq!(meta.io_error_side, "client");

        // The outermost chain entry is the real dropish client I/O error.
        let io_error = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .expect("a real io::Error from the failed reply write");
        assert!(
            matches!(
                io_error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ),
            "unexpected reply-write error kind: {io_error}"
        );

        counters.record_failure(stage, kind);
        let snapshot = counters.snapshot_and_reset();
        assert_eq!(snapshot.connect_ok, 1);
        assert_eq!(
            snapshot.connect_failed, 0,
            "a failed Established reply must not count as a connect failure"
        );
        assert_eq!(snapshot.client_errors, 1);
        assert_eq!(snapshot.other_errors, 0);
    }
}

#[path = "auth_controls/mod.rs"]
pub(crate) mod auth_controls;

#[path = "phases.rs"]
pub(crate) mod phases;

#[path = "../tor/tor_watchdog/owners/producers.rs"]
mod producers;

#[path = "../tor/tor_watchdog/owners/handlers.rs"]
mod handlers;
#[cfg(test)]
use handlers::accept_loop;

#[path = "../tor/tor_watchdog/owners/global_init.rs"]
mod global_init;

#[path = "../tor/tor_watchdog/owners/mod.rs"]
mod owners;

#[path = "egress/pre_pool.rs"]
mod pre_pool;

#[path = "egress/tor_branch.rs"]
mod tor_branch;

#[path = "listen/server_binding.rs"]
mod binding;

#[cfg(test)]
#[path = "listen/tests/server_listen_tests.rs"]
mod listen_tests;

#[cfg(test)]
#[path = "listen/tests/server_acl_tests.rs"]
mod acl_tests;
#[cfg(test)]
#[path = "listen/server_tests.rs"]
mod tests;

#[path = "lifecycle.rs"]
mod lifecycle;
pub(crate) use global_init::TestRunHooks;
#[cfg(test)]
pub(crate) use lifecycle::run_server;
pub(crate) use lifecycle::{cleanup_failed_run, run_server_with_callbacks, ServerArgs};
