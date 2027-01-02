//! Stateless legacy mcp-jack endpoint. Only the HTTP routing checks run outside Jack.

#[cfg(test)]
mod auth_tests;
pub(crate) mod credentials;
mod logs;
mod manage;
mod snapshot;
mod tools;

pub(crate) use manage::LaunchOverrides;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use mcp_jack::server::http::JackLayer;
use mcp_jack::server::identity::VerifiedIdentity;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tor_socks5_server::{ServerMetrics, ServerStatus};
use tower::util::BoxCloneService;
use tower::{service_fn, Layer, ServiceExt};

use crate::config::{Config, LogConfig};
use crate::process::Apply;

// Jack operations guide: at most 32 concurrent calls with durable nonces.
const MAX_CONNECTIONS: usize = 32;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);
const DEADLINE: Duration = Duration::from_secs(15);
const HEADER_DEADLINE: Duration = Duration::from_secs(5);
const BODY_DEADLINE: Duration = Duration::from_secs(5);
const PROTOCOL: &str = "2025-11-25";
type Body = Full<Bytes>;
type Service<B> = BoxCloneService<Request<B>, Response<Body>, Infallible>;

struct ConnSlot {
    abort: tokio::task::AbortHandle,
    verified: Arc<AtomicBool>,
}

/// Tracks active connections so unauthenticated peers cannot hold every slot.
struct ConnectionSlots {
    inner: Mutex<(u64, BTreeMap<u64, ConnSlot>)>,
}

impl ConnectionSlots {
    fn new() -> Self {
        Self {
            inner: Mutex::new((0, BTreeMap::new())),
        }
    }

    /// Prunes finished tasks and returns whether another connection can be
    /// admitted (either below `max` or by evicting the oldest unverified slot).
    fn can_accept(&self, max: usize) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.1.retain(|_, slot| !slot.abort.is_finished());
        guard.1.len() < max
            || guard
                .1
                .values()
                .any(|slot| !slot.verified.load(Ordering::Acquire))
    }

    fn admit(&self, abort: tokio::task::AbortHandle, max: usize) -> (u64, Arc<AtomicBool>) {
        let verified = Arc::new(AtomicBool::new(false));
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.1.retain(|_, slot| !slot.abort.is_finished());
        if guard.1.len() >= max {
            if let Some(oldest_id) = guard
                .1
                .iter()
                .find(|(_, slot)| !slot.verified.load(Ordering::Acquire))
                .map(|(&id, _)| id)
            {
                if let Some(evicted) = guard.1.remove(&oldest_id) {
                    evicted.abort.abort();
                }
            }
        }
        let id = guard.0;
        guard.0 = guard.0.wrapping_add(1);
        guard.1.insert(
            id,
            ConnSlot {
                abort,
                verified: Arc::clone(&verified),
            },
        );
        (id, verified)
    }

    fn remove(&self, id: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.1.remove(&id);
    }
}

pub(crate) struct Endpoint {
    listener: TcpListener,
    service: Service<hyper::body::Incoming>,
    /// After a crash: no call is answered until those before it have expired.
    quiet: Duration,
    /// Persisted crash pause marker; removed once the quiet pause has been served.
    crashed_marker: Option<std::path::PathBuf>,
    connections: JoinSet<()>,
    slots: Arc<ConnectionSlots>,
}

impl Endpoint {
    pub(crate) fn new(listener: TcpListener, service: Service<hyper::body::Incoming>) -> Self {
        Self {
            listener,
            service,
            quiet: Duration::ZERO,
            crashed_marker: None,
            connections: JoinSet::new(),
            slots: Arc::new(ConnectionSlots::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_service(
        listener: TcpListener,
        service: Service<hyper::body::Incoming>,
    ) -> Self {
        Self::new(listener, service)
    }

    /// Aborts all active connection tasks and waits for every one to exit,
    /// releasing any deployment lock or nonce store they hold.
    pub(crate) async fn shutdown(mut self) {
        self.connections.abort_all();
        while self.connections.join_next().await.is_some() {}
    }
}

pub(crate) async fn bind(
    cfg: Config,
    active_log: LogConfig,
    config_path: std::path::PathBuf,
    status: watch::Receiver<ServerStatus>,
    metrics: watch::Receiver<Option<ServerMetrics>>,
    launch: LaunchOverrides,
    apply: Apply,
) -> anyhow::Result<Endpoint> {
    anyhow::ensure!(cfg.mcp_jack.enabled, "mcp-jack listener is disabled");
    cfg.mcp_jack.validate()?;
    let (quiet, crashed_marker) = credentials::recover(&cfg)?;
    let (layer, audit) = credentials::layer(&cfg).await?;
    let listener = TcpListener::bind(cfg.mcp_jack.listen).await?;
    let config_path = std::path::absolute(config_path)?;
    let service = signed_service(
        layer,
        tools::Tools::new(cfg, active_log, status, metrics, config_path, audit)
            .with_launch_overrides(launch)
            .with_apply(apply),
    );
    let mut endpoint = Endpoint::new(listener, service);
    endpoint.quiet = quiet;
    endpoint.crashed_marker = if quiet.is_zero() {
        None
    } else {
        crashed_marker
    };
    Ok(endpoint)
}

impl Endpoint {
    /// Runs the accept loop until cancelled. Call [`Endpoint::shutdown`] after
    /// cancelling so every connection task finishes before the attempt ends.
    pub(crate) async fn serve(&mut self) -> anyhow::Result<()> {
        if !self.quiet.is_zero() {
            tracing::warn!(
                seconds = self.quiet.as_secs(),
                "the previous run did not stop cleanly; remote management starts after a pause"
            );
            tokio::time::sleep(self.quiet).await;
        }
        if let Some(marker) = self.crashed_marker.take() {
            let _ = std::fs::remove_file(&marker);
        }
        loop {
            tokio::select! {
                biased;
                done = self.connections.join_next(), if !self.connections.is_empty() => {
                    if let Some(Err(_)) = done {
                        tracing::warn!("mcp-jack connection task failed");
                    }
                }
                accepted = self.listener.accept(), if self.slots.can_accept(MAX_CONNECTIONS) => {
                    let (stream, _) = match accepted {
                        Ok(pair) => pair,
                        Err(error) => {
                            tracing::warn!(%error, "mcp-jack accept failed; retrying");
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                            continue;
                        }
                    };
                    // A wildcard listener has no single usable Host. Trust only
                    // the concrete destination reported by the accepted socket.
                    let Ok(local) = stream.local_addr() else {
                        continue;
                    };
                    let (slot_tx, slot_rx) = tokio::sync::oneshot::channel();
                    let service = self.service.clone();
                    let task_slots = Arc::clone(&self.slots);
                    let abort = self.connections.spawn(async move {
                        let Ok((slot_id, verified)) = slot_rx.await else {
                            return;
                        };
                        serve_connection(stream, service, local, verified).await;
                        task_slots.remove(slot_id);
                    });
                    let admitted = self.slots.admit(abort, MAX_CONNECTIONS);
                    let _ = slot_tx.send(admitted);
                }
            }
        }
    }
}

async fn serve_connection(
    stream: tokio::net::TcpStream,
    service: Service<hyper::body::Incoming>,
    local: SocketAddr,
    verified: Arc<AtomicBool>,
) {
    let service = TowerToHyperService::new(routed(service, local, verified));
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .keep_alive(false)
        .max_headers(64)
        .max_buf_size(32 * 1024)
        .header_read_timeout(HEADER_DEADLINE);
    let connection = http.serve_connection(TokioIo::new(stream), service);
    // A malformed, stalled or disconnected peer affects only this socket.
    let _ = tokio::time::timeout(DEADLINE, connection).await;
}

// Construct once: all connections share the verifier, nonce store and sessions.
fn signed_service<B>(layer: JackLayer, tools: tools::Tools) -> Service<B>
where
    B: BodyExt + Send + 'static,
    B::Data: Send,
    B::Error: Into<tower::BoxError>,
{
    let tools = Arc::new(tools);
    let signed = layer.layer(service_fn(move |req| {
        rpc(req, Arc::clone(&tools), Arc::new(AtomicBool::new(false)))
    }));
    BoxCloneService::new(signed)
}

fn routed<B: Send + 'static>(
    signed: Service<B>,
    local: SocketAddr,
    verified: Arc<AtomicBool>,
) -> Service<B> {
    let host = SocketAddr::new(local.ip().to_canonical(), local.port()).to_string();
    BoxCloneService::new(service_fn(move |req: Request<B>| {
        let refusal = guard(&req, &host, local.ip().to_canonical());
        let signed = signed.clone();
        let verified = Arc::clone(&verified);
        async move {
            if let Some(status) = refusal {
                let mut response = empty(status);
                if status == StatusCode::METHOD_NOT_ALLOWED {
                    response
                        .headers_mut()
                        .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
                }
                return Ok(response);
            }
            let mut req = req;
            req.extensions_mut().insert(verified);
            signed.oneshot(req).await
        }
    }))
}

/// An onion service of this machine forwards here under its own name. Unlike a
/// DNS name, a web page cannot point an onion address at a local port.
#[cfg(feature = "onion-service")]
fn is_onion(authority: &[u8]) -> bool {
    let Ok(authority) = std::str::from_utf8(authority) else {
        return false;
    };
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        Some(_) => return false,
        None => authority,
    };
    tor_socks5::onion::address::parse_onion_address(host).is_ok()
}

#[cfg(not(feature = "onion-service"))]
fn is_onion(_: &[u8]) -> bool {
    false
}

fn guard<B>(req: &Request<B>, host: &str, local: std::net::IpAddr) -> Option<StatusCode> {
    if req.uri() != "/mcp-jack" || req.uri().authority().is_some() {
        return Some(StatusCode::NOT_FOUND);
    }
    if req.method() != Method::POST {
        return Some(StatusCode::METHOD_NOT_ALLOWED);
    }
    // Native clients only: no browser origins or forwarded authorities. On a
    // loopback address no aliases either, against DNS rebinding. Elsewhere any
    // name leads here (DNS, a router), and only encrypted calls are accepted.
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let authority = hosts.next().map(|v| v.as_bytes());
    let matches = authority == Some(host.as_bytes())
        || host
            .strip_suffix(":80")
            .is_some_and(|ip| authority == Some(ip.as_bytes()))
        || (!local.is_loopback() && authority.is_some())
        || authority.is_some_and(is_onion);
    if !matches || hosts.next().is_some() || req.headers().contains_key(header::ORIGIN) {
        return Some(StatusCode::FORBIDDEN);
    }
    None
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

fn reply(value: Value) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from(value.to_string())));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}

fn error(id: &Value, code: i32, message: &str) -> Response<Body> {
    reply(json!({"jsonrpc":"2.0", "id":id, "error":{"code":code, "message":message}}))
}

async fn rpc<B>(
    mut req: Request<B>,
    tools: Arc<tools::Tools>,
    fallback_verified: Arc<AtomicBool>,
) -> Result<Response<Body>, Infallible>
where
    B: BodyExt + Send + 'static,
    B::Data: Send,
    B::Error: Into<tower::BoxError>,
{
    // Mark verified as soon as Jack's signature check succeeds, before reading
    // the body or running tools, so an in-flight authenticated call cannot be evicted.
    let verified = req
        .extensions_mut()
        .remove::<Arc<AtomicBool>>()
        .unwrap_or(fallback_verified);
    let (parts, body) = req.into_parts();
    let Some(identity) = parts.extensions.get::<VerifiedIdentity>() else {
        return Ok(empty(StatusCode::UNAUTHORIZED));
    };
    verified.store(true, Ordering::Release);
    let Ok(Ok(collected)) = tokio::time::timeout(BODY_DEADLINE, body.collect()).await else {
        return Ok(empty(StatusCode::REQUEST_TIMEOUT));
    };
    let bytes = collected.to_bytes();
    let Ok(message) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok(error(&Value::Null, -32700, "Parse error"));
    };
    let Some(method) = message["method"].as_str() else {
        return Ok(error(&Value::Null, -32600, "Invalid request"));
    };
    if message["jsonrpc"] != "2.0" || method.is_empty() {
        return Ok(error(&Value::Null, -32600, "Invalid request"));
    }
    let Some(id) = message.get("id") else {
        // Stateless notifications (including initialized) never execute tools.
        return Ok(empty(StatusCode::ACCEPTED));
    };
    if !id.is_string() && !id.is_i64() && !id.is_u64() {
        return Ok(error(&Value::Null, -32600, "Invalid request"));
    }
    if message.get("params").is_some_and(|p| !p.is_object()) {
        return Ok(error(id, -32602, "Invalid params"));
    }
    let result = match method {
        "initialize" => json!({
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": env!("CARGO_PKG_NAME"), "version": env!("CARGO_PKG_VERSION")}
        }),
        "ping" => json!({}),
        "tools/list" => tools::list(identity),
        "tools/call" => match tools.call(identity, &message["params"]).await {
            Ok(result) => result,
            Err((code, reason)) => return Ok(error(id, code, reason)),
        },
        _ => return Ok(error(id, -32601, "Method not found")),
    };
    Ok(reply(json!({"jsonrpc":"2.0", "id":id, "result":result})))
}
