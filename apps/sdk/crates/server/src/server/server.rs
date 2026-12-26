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
use resocks5_net::connect::HostPort;
use resocks5_net::server::Reply;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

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
    on_ready: &mut (impl FnMut(Vec<std::net::SocketAddr>) + Send),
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
    on_ready: &mut (impl FnMut(Vec<std::net::SocketAddr>) + Send),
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
        test_hooks,
    } = args;
    let mut ctx = phases::RunContext {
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
        obs_sink,
        upstream_addr,
        upstream_user,
        upstream_pass,
        no_upstream,
        pt_binary,
        dns_startup_policy,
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
    Box::pin(handlers.accept_loop_tracked(listener, egress, auth, permits, tracking, security))
}

/// cancel-safe: NO — partial protocol replies/prefix writes/relay are terminal;
/// dropping this handler closes its owned client and egress, with no replay.
async fn handle_client(
    client: TcpStream,
    egress: Egress,
    auth: Option<Arc<AuthState>>,
    conn_health: ConnHealthCounters,
    block_onion: bool,
    conn_id: u64,
) -> Result<()> {
    let pools = match &egress {
        Egress::Tor(tor) => Arc::clone(&tor.pools),
        Egress::Upstream(_) => Arc::new(PostPools::new()),
    };
    handle_client_with_connector(
        client,
        egress,
        auth,
        conn_health,
        block_onion,
        conn_id,
        RealTorConnector::new(pools),
    )
    .await
}

/// cancel-safe: NO — abandoning a pending dial is terminal; never retry it.
async fn connect_while_open<T>(
    client: &TcpStream,
    pipeline: &[u8],
    connect: impl Future<Output = T>,
) -> Option<T> {
    // A FIN after buffered data is a valid half-close, not abandonment.
    if !pipeline.is_empty() {
        return Some(connect.await);
    }
    tokio::pin!(connect);
    let mut byte = [0];
    tokio::select! {
        biased;
        peek = client.peek(&mut byte) => match peek {
            Ok(0) | Err(_) => None,
            // Leave data for relay. Peeking again would spin on the same byte.
            Ok(_) => Some(connect.await),
        },
        result = &mut connect => Some(result),
    }
}

/// cancel-safe: NO — частичный ответ или relay терминальны; отмена закрывает поток.
async fn handle_client_with_connector<C: TorConnector + Send>(
    mut client: TcpStream,
    egress: Egress,
    auth: Option<Arc<AuthState>>,
    conn_health: ConnHealthCounters,
    block_onion: bool,
    conn_id: u64,
    mut connector: C,
) -> Result<()> {
    let started_at = std::time::Instant::now();
    // All durations below are measured from this handler-entry instant, not
    // from relay start and not from accept (accept time never reaches here).
    // Absolute deadline for the whole handshake chain — armed once here and
    // never renewed per read.
    let deadline = tokio::time::Instant::now() + HANDSHAKE_DEADLINE;
    let proto_auth = auth.clone().map(|state| Arc::new(AuthStateVerifier(state)));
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
        warn!(host = %host, "refused .onion connection: blocked by security.block_onion");
        drop(lease);
        req.reply(&mut client, Reply::Forbidden).await.ok();
        return Ok(());
    }

    // Политика и маршрут берутся только из допущенного снимка.
    if socks5_proto::is_onion(host) && lease.as_ref().is_some_and(|lease| !lease.allowed_onion()) {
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
        drop(lease);
        req.reply(&mut client, Reply::Forbidden).await.ok();
        return Ok(());
    }
    let (global_pre, global_post, dns, upstream) = match &egress {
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

    match &egress {
        Egress::Tor(tor) => {
            let leg = tor_branch::TorLeg {
                handle: &tor.handle,
                registry: tor.registry.as_ref(),
                global_pre,
                pre: route.pre.as_ref(),
                post: route.post.as_ref(),
                admitted: lease.is_some(),
            };
            let attempt = tor_branch::connect(&leg, &mut connector, host, port);
            let Some(connected) = connect_while_open(&client, &pipeline, attempt).await else {
                return Ok(());
            };
            drop(lease);
            let tor_stream = match connected {
                Ok(stream) => {
                    conn_health.record_connect_ok();
                    info!(host = ?host, port = port, "tor connection established");
                    stream
                }
                Err(tor_branch::Failure::Forbidden) => {
                    warn!("account route rejected");
                    req.reply(&mut client, Reply::Forbidden).await.ok();
                    return Ok(());
                }
                Err(failure) => {
                    req.reply(&mut client, failure.reply()).await.ok();
                    conn_health.record_connect_failed();
                    return Err(failure.into_error().context(STAGE_CONNECT_TOR));
                }
            };
            req.reply(&mut client, Reply::Established)
                .await
                // connect_ok was already recorded: the failure must carry NO
                // Connect-stage context, or the Connect failure counter would
                // be incremented a second time via record_failure.
                .map_err(|error| established_reply_failure(error, started_at))?;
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
            info!(host = ?host, port = port, "forwarding through upstream SOCKS5");
            let attempt = up.connect(host, port);
            let Some(upstream_result) = connect_while_open(&client, &pipeline, attempt).await
            else {
                return Ok(());
            };
            drop(lease);
            let mut upstream_stream = match upstream_result {
                Ok(s) => {
                    // Успешный upstream-connect: счётчик до Established — как в Tor-ветке.
                    conn_health.record_connect_ok();
                    s
                }
                Err(e) => {
                    req.reply(&mut client, Reply::GeneralFailure).await.ok();
                    conn_health.record_connect_failed();
                    return Err(e.context(STAGE_CONNECT_UPSTREAM));
                }
            };
            req.reply(&mut client, Reply::Established)
                .await
                // See the Tor branch: no stage context after connect_ok.
                .map_err(|error| established_reply_failure(error, started_at))?;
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
mod pending_connect_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (client, listener.accept().await.unwrap().0)
    }

    #[tokio::test]
    async fn early_bytes_survive_pending_connect_and_fin() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, mut server) = pair().await;
            let (release, gate) = tokio::sync::oneshot::channel();
            {
                let attempt = connect_while_open(&server, &[], gate);
                tokio::pin!(attempt);
                // Poll the dial before sending any data, then again with a ready peek.
                tokio::select! {
                    biased;
                    _ = &mut attempt => panic!("dial finished before release"),
                    () = std::future::ready(()) => {}
                }
                client.write_all(b"early").await.unwrap();
                client.shutdown().await.unwrap();
                assert_eq!(server.peek(&mut [0]).await.unwrap(), 1);
                tokio::select! {
                    biased;
                    _ = &mut attempt => panic!("early data cancelled the dial"),
                    () = std::future::ready(()) => {}
                }
                release.send(42).unwrap();
                assert_eq!(attempt.await.unwrap().unwrap(), 42);
            }
            let mut bytes = Vec::new();
            server.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"early");
        })
        .await
        .expect("early data must not stall the dial");
    }

    #[tokio::test]
    async fn fin_cancels_pending_dial_only_without_pipeline() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, server) = pair().await;
            let (release, gate) = tokio::sync::oneshot::channel::<()>();
            let (result, ()) = tokio::join!(
                biased;
                connect_while_open(&server, &[], gate),
                async { client.shutdown().await.unwrap() },
            );
            assert!(result.is_none());
            assert!(release.is_closed());
            let dial = tokio::task::yield_now();
            assert_eq!(connect_while_open(&server, b"prefix", dial).await, Some(()));
        })
        .await
        .expect("FIN must release a pending dial");
    }
}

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

    /// End-to-end guard against double-counting: the handler must fail a REAL
    /// `Reply::Established` write to a REAL client socket and the accept-loop
    /// counter sequence must then leave `connect_failed` untouched.
    ///
    /// Setup is loopback-only: a fake no-auth SOCKS5 upstream serves the real
    /// `upstream::Upstream::connect` handshake; a local client socket drives
    /// the actual `handle_client` with `Egress::Upstream` and live
    /// `ConnHealthCounters`. After the fake upstream has read the CONNECT
    /// request (the handler has parsed CONNECT, dialed upstream and recorded
    /// `connect_ok` is pending on the success reply), the client socket is
    /// abortively closed with a zero linger so its close sends an immediate
    /// RST. Only then is the upstream success reply released, so the RST is
    /// already pending on the handler's client socket when it writes
    /// `Reply::Established` — the write fails for real. With the prior code
    /// the error carried a Connect stage tag, so the same
    /// `classify_conn_failure` + `record_failure` sequence the accept loop
    /// applies incremented `connect_failed` and this test failed.
    #[tokio::test]
    async fn established_reply_failure_does_not_double_count_connect_failures() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(15), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let egress = Egress::Upstream(Arc::new(upstream::Upstream::new(
                upstream_listener.local_addr().unwrap().to_string(),
                None,
            )));
            let counters = ConnHealthCounters::default();

            // Fake no-auth SOCKS5 upstream. The success reply is gated behind
            // `reply_rx` so the client RST can be made pending first.
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
            let upstream = tokio::spawn(async move {
                let (mut socket, _) = upstream_listener.accept().await.unwrap();
                let mut head = [0; 2];
                socket.read_exact(&mut head).await.unwrap();
                assert_eq!(head[0], 5);
                let mut methods = vec![0; usize::from(head[1])];
                socket.read_exact(&mut methods).await.unwrap();
                assert!(methods.contains(&0));
                socket.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                socket.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[5, 1, 0, 1]);
                // CONNECT is parsed; the handler is now blocked on our reply.
                ready_tx.send(()).unwrap();
                reply_rx.await.unwrap();
                socket
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                // The handler drops both legs after the failed reply write; an
                // RST may surface here as an error, which is fine.
                let mut sink = Vec::new();
                let _ = socket.read_to_end(&mut sink).await;
            });

            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            // Queue early data before starting the handler. Whether buffered by
            // the parser or peeked, it disables cancellation before the RST.
            client
                .write_all(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\nearly")
                .await
                .unwrap();
            let handler = tokio::spawn(handle_client(
                server,
                egress,
                None,
                counters.clone(),
                false,
                1,
            ));

            // Handler has dialed upstream and is awaiting the success reply.
            ready_rx.await.unwrap();
            // Abortive close: zero linger makes close() send an RST now, long
            // before the handler attempts the Established reply write.
            client.set_zero_linger().unwrap();
            drop(client);
            // Let the RST settle on the loopback connection while the handler
            // is still blocked reading the upstream reply.
            tokio::time::sleep(Duration::from_millis(200)).await;
            reply_tx.send(()).unwrap();

            let error = handler
                .await
                .unwrap()
                .expect_err("the aborted client must make the Established reply fail");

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

            upstream.await.unwrap();
        })
        .await
        .expect("the whole scenario must finish well within the outer bound");
    }
}

#[path = "phases.rs"]
mod phases;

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
