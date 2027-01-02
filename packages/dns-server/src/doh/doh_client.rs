//! DNS-over-HTTPS over Tor. Dial by IP; use the hostname only for SNI and Host.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arti_wrapper::{DataStream, StreamRoute, TorTunnel};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tracing::debug;

use crate::error::DnsServerError;
use crate::{DohProvider, ResolvedAnswer};

/// Per-provider budget, including any stale-stream reconnect.
pub const DOH_PROVIDER_TIMEOUT: Duration = Duration::from_secs(20);
/// Per-provider budget for non-last attempts in an ordered pool traversal.
pub(crate) const DOH_PROVIDER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Absolute budget for the ordered provider traversal.
pub const DOH_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_DNS_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 32;
const READ_BUF_SIZE: usize = 8192;
const DOH_PORT: u16 = 443;
const IDLE_LIMIT: Duration = Duration::from_secs(5);
const CONNECTION_LIFETIME: Duration = Duration::from_secs(60);
const PROVIDER_COOLDOWN: Duration = Duration::from_secs(60);

type BoxedIo = Pin<Box<dyn AsyncStream>>;
trait AsyncStream: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> AsyncStream for T {}

#[derive(Default)]
pub(crate) struct ConnectionPool {
    idle: Idle<tokio_rustls::client::TlsStream<BoxedIo>, TorTunnel>,
    health: ProviderHealth,
}

impl ConnectionPool {
    pub(crate) async fn expire_idle(&self) {
        self.idle.expire().await;
    }
}

struct ProviderFailure {
    provider: DohProvider,
    retry_at: Instant,
}

#[derive(Default)]
struct ProviderHealth {
    failures: Mutex<Vec<ProviderFailure>>,
}

impl ProviderHealth {
    async fn order(&self, providers: &[DohProvider]) -> Vec<usize> {
        let now = Instant::now();
        let mut failures = self.failures.lock().await;
        failures.retain(|f| f.retry_at > now);
        let mut indices: Vec<usize> = (0..providers.len()).collect();
        indices.sort_by_key(|&i| {
            let provider = &providers[i];
            failures.iter().any(|f| f.provider == *provider)
        });
        indices
    }

    async fn record_failure(&self, provider: &DohProvider, now: Instant) {
        let retry_at = now + PROVIDER_COOLDOWN;
        let mut failures = self.failures.lock().await;
        if let Some(entry) = failures.iter_mut().find(|f| f.provider == *provider) {
            entry.retry_at = retry_at;
        } else {
            failures.push(ProviderFailure {
                provider: provider.clone(),
                retry_at,
            });
        }
    }

    async fn record_success(&self, provider: &DohProvider) {
        let mut failures = self.failures.lock().await;
        failures.retain(|f| f.provider != *provider);
    }
}

struct Idle<S, T> {
    slots: Mutex<Vec<PooledConnection<S, T>>>,
    inserted: tokio::sync::Notify,
}

impl<S, T> Default for Idle<S, T> {
    fn default() -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
            inserted: tokio::sync::Notify::new(),
        }
    }
}

impl<S, T> Idle<S, T> {
    // Single waiter: notify_one retains a permit across the gap between
    // inspecting the slots and polling notified(). Recheck after every wake.
    async fn expire(&self) {
        loop {
            let deadline = {
                let mut slots = self.slots.lock().await;
                let now = Instant::now();
                let mut expired = Vec::new();
                let mut index = 0;
                while index < slots.len() {
                    if slots[index].deadline() <= now {
                        expired.push(slots.swap_remove(index));
                    } else {
                        index += 1;
                    }
                }
                let earliest = slots.iter().map(PooledConnection::deadline).min();
                drop(slots);
                drop(expired);
                earliest
            };
            if let Some(end) = deadline {
                tokio::select! {
                    () = tokio::time::sleep_until(end) => {},
                    () = self.inserted.notified() => {},
                }
            } else {
                self.inserted.notified().await;
            }
        }
    }

    async fn take(
        &self,
        provider: &DohProvider,
        tunnel: &T,
        same_tunnel: impl FnOnce(&T, &T) -> bool,
    ) -> Option<PooledConnection<S, T>> {
        let mut slots = self.slots.lock().await;
        let pos = slots.iter().position(|c| c.provider == *provider)?;
        let conn = slots.swap_remove(pos);
        drop(slots);
        if same_tunnel(tunnel, &conn.tunnel) && Instant::now() < conn.deadline() {
            Some(conn)
        } else {
            None
        }
    }

    async fn put(&self, conn: PooledConnection<S, T>) {
        {
            let mut slots = self.slots.lock().await;
            if let Some(pos) = slots.iter().position(|c| c.provider == conn.provider) {
                slots[pos] = conn;
            } else {
                slots.push(conn);
            }
        }
        self.inserted.notify_one();
    }
}

impl<S, T> PooledConnection<S, T> {
    fn deadline(&self) -> Instant {
        (self.idle_since + IDLE_LIMIT).min(self.created_at + CONNECTION_LIFETIME)
    }
}

struct PooledConnection<S, T> {
    io: S,
    provider: DohProvider,
    tunnel: T,
    idle_since: Instant,
    created_at: Instant,
}

pub(crate) struct DnsQuery {
    pub(crate) id: u16,
    pub(crate) bytes: Vec<u8>,
    pub(crate) question: Query,
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    })
    .clone()
}

/// Resolve one question without retaining an idle connection.
pub async fn resolve(
    question: &Query,
    tor: &TorTunnel,
    provider: &DohProvider,
) -> Result<ResolvedAnswer, DnsServerError> {
    let pool = ConnectionPool::default();
    tokio::time::timeout(
        DOH_PROVIDER_TIMEOUT,
        resolve_with_provider_pooled(question, tor, provider, &pool),
    )
    .await
    .map_err(|_| DnsServerError::Timeout(DOH_PROVIDER_TIMEOUT))?
}

/// Try providers in order until a valid non-SERVFAIL response arrives.
pub async fn resolve_with_pool(
    question: &Query,
    tor: &TorTunnel,
    providers: &[DohProvider],
) -> Result<ResolvedAnswer, DnsServerError> {
    resolve_pooled(question, tor, providers, &ConnectionPool::default()).await
}

pub(crate) async fn resolve_pooled(
    question: &Query,
    tor: &TorTunnel,
    providers: &[DohProvider],
    pool: &ConnectionPool,
) -> Result<ResolvedAnswer, DnsServerError> {
    build_query(question).map_err(DnsServerError::Wire)?;
    ordered_pool(providers, &pool.health, |index| {
        resolve_with_provider_pooled(question, tor, &providers[index], pool)
    })
    .await
}

async fn ordered_pool<F, Fut>(
    providers: &[DohProvider],
    health: &ProviderHealth,
    mut attempt: F,
) -> Result<ResolvedAnswer, DnsServerError>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<ResolvedAnswer, DnsServerError>>,
{
    let deadline = Instant::now() + DOH_TOTAL_TIMEOUT;
    let order = health.order(providers).await;
    for (position, &index) in order.iter().enumerate() {
        let budget = if position == order.len().saturating_sub(1) {
            DOH_PROVIDER_TIMEOUT
        } else {
            DOH_PROVIDER_ATTEMPT_TIMEOUT
        };
        let end = (Instant::now() + budget).min(deadline);
        match tokio::time::timeout_at(end, attempt(index)).await {
            Ok(Ok(answer)) if !temporary_response(&answer.message) => {
                health.record_success(&providers[index]).await;
                return Ok(answer);
            }
            Ok(Ok(_)) => {
                debug!(index, "temporary DNS failure; trying next provider");
                health
                    .record_failure(&providers[index], Instant::now())
                    .await;
            }
            Ok(Err(error)) => {
                debug!(index, %error, "provider failed; trying next");
                health
                    .record_failure(&providers[index], Instant::now())
                    .await;
            }
            Err(_) => {
                debug!(index, "provider deadline expired");
                health
                    .record_failure(&providers[index], Instant::now())
                    .await;
            }
        }
        if Instant::now() >= deadline {
            return Err(DnsServerError::Timeout(DOH_TOTAL_TIMEOUT));
        }
    }
    Err(DnsServerError::AllProvidersFailed)
}

pub(crate) fn temporary_response(message: &Message) -> bool {
    message.metadata.response_code == ResponseCode::ServFail
}

pub(crate) fn is_onion(question: &Query) -> bool {
    matches!(question.name().iter().next_back(), Some(label) if label.eq_ignore_ascii_case(b"onion"))
}

async fn resolve_with_provider_pooled(
    question: &Query,
    tor: &TorTunnel,
    provider: &DohProvider,
    pool: &ConnectionPool,
) -> Result<ResolvedAnswer, DnsServerError> {
    let query = build_query(question).map_err(DnsServerError::Wire)?;
    // The retained clone pins the inner Arc, preventing address reuse.
    pooled_exchange(
        &pool.idle,
        tor,
        provider,
        &query,
        |a, b| std::ptr::eq(a.raw(), b.raw()),
        || connect_through_tor(tor, provider),
    )
    .await
}

/// Checkout transfers ownership: cancellation or any validation failure drops
/// the stream. Only a stale idle transport gets one fresh attempt, within the
/// same provider deadline. No lock is held during network I/O.
async fn pooled_exchange<S, T, F, Fut>(
    idle: &Idle<S, T>,
    tunnel: &T,
    provider: &DohProvider,
    query: &DnsQuery,
    same_tunnel: impl FnOnce(&T, &T) -> bool,
    connect: F,
) -> Result<ResolvedAnswer, DnsServerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: Clone,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S, DnsServerError>>,
{
    let cached = idle.take(provider, tunnel, same_tunnel).await;
    let mut result = None;
    if let Some(mut conn) = cached {
        match exchange_on(&mut conn.io, provider, query).await {
            Ok(reply) => result = Some((conn, reply)),
            Err(ExchangeError::Transport(_)) => debug!("stale DoH stream; reconnecting"),
            Err(ExchangeError::Protocol(error)) => return Err(error),
        }
    }
    let (mut conn, reply) = match result {
        Some(pair) => pair,
        None => {
            let created_at = Instant::now();
            let mut io = connect().await?;
            let reply = exchange_on(&mut io, provider, query)
                .await
                .map_err(|e| match e {
                    ExchangeError::Transport(error) | ExchangeError::Protocol(error) => error,
                })?;
            let conn = PooledConnection {
                io,
                provider: provider.clone(),
                tunnel: tunnel.clone(),
                created_at,
                idle_since: created_at,
            };
            (conn, reply)
        }
    };
    let answer = parse_response(query, &reply.body)?;
    if reply.reusable && conn.created_at.elapsed() < CONNECTION_LIFETIME {
        conn.idle_since = Instant::now();
        idle.put(conn).await;
    }
    Ok(answer)
}

pub(crate) fn build_query(question: &Query) -> Result<DnsQuery, String> {
    if is_onion(question) {
        return Err(".onion names must not be resolved through DoH".into());
    }
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(question.clone());
    let bytes = message
        .to_vec()
        .map_err(|e| format!("encode DNS query: {e}"))?;
    Ok(DnsQuery {
        id: message.metadata.id,
        bytes,
        question: question.clone(),
    })
}

/// Dialing seam for DoH streams; production uses `StreamRoute::Client` so
/// `tor.exit_country` applies strictly to DNS queries as well.
trait DohDialer {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        route: StreamRoute,
    ) -> Pin<Box<dyn Future<Output = Result<DataStream, DnsServerError>> + Send + 'a>>;
}

impl DohDialer for TorTunnel {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        route: StreamRoute,
    ) -> Pin<Box<dyn Future<Output = Result<DataStream, DnsServerError>> + Send + 'a>> {
        let host = host.to_owned();
        Box::pin(async move {
            self.connect_with_route(&host, port, route)
                .await
                .map_err(|error| DnsServerError::TorConnect(error.to_string()))
        })
    }
}

async fn connect_through_tor<D: DohDialer>(
    tor: &D,
    provider: &DohProvider,
) -> Result<tokio_rustls::client::TlsStream<BoxedIo>, DnsServerError> {
    let stream = tor
        .dial(&provider.ip.to_string(), DOH_PORT, StreamRoute::Client)
        .await?;
    let raw: BoxedIo = Box::pin(stream.compat());
    let name = rustls::pki_types::ServerName::try_from(provider.hostname.clone()).map_err(|e| {
        DnsServerError::Tls(format!("invalid SNI hostname {:?}: {e}", provider.hostname))
    })?;
    tokio_rustls::TlsConnector::from(tls_config())
        .connect(name, raw)
        .await
        .map_err(|e| DnsServerError::Tls(e.to_string()))
}

#[derive(Debug)]
enum ExchangeError {
    Transport(DnsServerError),
    Protocol(DnsServerError),
}

impl From<std::io::Error> for ExchangeError {
    fn from(error: std::io::Error) -> Self {
        Self::Transport(DnsServerError::DohExchange(error.to_string()))
    }
}

fn protocol(reason: &str) -> ExchangeError {
    ExchangeError::Protocol(DnsServerError::DohExchange(reason.into()))
}

async fn exchange_on<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    provider: &DohProvider,
    query: &DnsQuery,
) -> Result<HttpReply, ExchangeError> {
    let request = build_post_request(&provider.hostname, &provider.path, &query.bytes);
    io.write_all(&request).await?;
    io.flush().await?;
    read_dns_body(io).await
}

/// The User-Agent says nothing about this program: providers must not be able
/// to tell its users from others.
fn build_post_request(hostname: &str, path: &str, dns_body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {hostname}\r\n\
         Accept: application/dns-message\r\n\
         Content-Type: application/dns-message\r\n\
         Content-Length: {}\r\n\
         User-Agent: Mozilla/5.0\r\n\
         Connection: keep-alive\r\n\r\n",
        dns_body.len()
    )
    .into_bytes();
    request.extend_from_slice(dns_body);
    request
}

#[derive(Debug)]
struct HttpReply {
    body: Vec<u8>,
    reusable: bool,
}

struct HttpHead {
    content_length: Option<usize>,
    close: bool,
    header_len: usize,
}

async fn read_dns_body<S: AsyncRead + Unpin>(stream: &mut S) -> Result<HttpReply, ExchangeError> {
    let mut buf = vec![0u8; READ_BUF_SIZE];
    let mut filled = 0;
    let head = loop {
        if let Some(head) = parse_head(&buf[..filled])? {
            break head;
        }
        if filled == buf.len() {
            if filled >= MAX_HEADER_BYTES {
                return Err(protocol("HTTP headers too large"));
            }
            buf.resize((filled * 2).min(MAX_HEADER_BYTES), 0);
        }
        let n = stream.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(ExchangeError::Transport(DnsServerError::DohExchange(
                "connection closed before HTTP headers completed".into(),
            )));
        }
        filled += n;
    };
    let mut body = buf[head.header_len..filled].to_vec();
    let limit = head.content_length.unwrap_or(MAX_DNS_RESPONSE_BYTES);
    if limit > MAX_DNS_RESPONSE_BYTES || body.len() > limit {
        return Err(protocol("oversized or surplus HTTP body"));
    }
    // No pipelining: reject surplus in any read, including the final split
    // body read. An absent length is EOF-delimited and never reusable.
    while head.content_length != Some(body.len()) {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            if head.content_length.is_some() {
                return Err(ExchangeError::Transport(DnsServerError::DohExchange(
                    "connection closed before HTTP body completed".into(),
                )));
            }
            break;
        }
        if n > limit - body.len() {
            return Err(protocol("oversized or surplus HTTP body"));
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(HttpReply {
        body,
        reusable: !head.close && head.content_length.is_some(),
    })
}

fn parse_head(buf: &[u8]) -> Result<Option<HttpHead>, ExchangeError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    let header_len = match response.parse(buf) {
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(e) => return Err(protocol(&format!("malformed HTTP response: {e}"))),
        Ok(httparse::Status::Complete(len)) => len,
    };
    let status = response
        .code
        .ok_or_else(|| protocol("missing HTTP status"))?;
    if status != 200 {
        return Err(protocol(&format!("HTTP {status}")));
    }
    let mut content_length = None;
    let mut close = response.version != Some(1);
    for h in response.headers {
        if h.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() || !h.value.iter().all(u8::is_ascii_digit) {
                return Err(protocol("duplicate or invalid Content-Length"));
            }
            content_length = Some(
                std::str::from_utf8(h.value)
                    .ok()
                    .and_then(|value| value.parse::<usize>().ok())
                    .ok_or_else(|| protocol("invalid Content-Length"))?,
            );
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(protocol("unsupported HTTP Transfer-Encoding"));
        } else if h.name.eq_ignore_ascii_case("connection") {
            close |= h
                .value
                .split(|&byte| byte == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"close"));
        }
    }
    Ok(Some(HttpHead {
        content_length,
        close,
        header_len,
    }))
}

pub(crate) fn validate_response(query: &DnsQuery, body: &[u8]) -> Result<Message, DnsServerError> {
    let message = Message::from_vec(body)
        .map_err(|e| DnsServerError::Wire(format!("decode DNS response: {e}")))?;
    if message.metadata.id != query.id
        || message.metadata.message_type != MessageType::Response
        || message.metadata.op_code != OpCode::Query
        || message.queries.len() != 1
    {
        return Err(DnsServerError::DohExchange(
            "response transaction/header/question count mismatch".into(),
        ));
    }
    let echoed = &message.queries[0];
    if !echoed.name().eq_ignore_root(query.question.name())
        || echoed.query_type() != query.question.query_type()
        || echoed.query_class() != query.question.query_class()
    {
        return Err(DnsServerError::DohExchange(
            "response question mismatch".into(),
        ));
    }
    Ok(message)
}

pub(crate) fn parse_response(
    query: &DnsQuery,
    body: &[u8],
) -> Result<ResolvedAnswer, DnsServerError> {
    finish_response(query, validate_response(query, body)?)
}

/// Post-validation construction of a `ResolvedAnswer` from an already
/// validated `Message`, avoiding a second wire decode on callers that
/// validated the packet themselves.
pub(crate) fn finish_response(
    query: &DnsQuery,
    mut message: Message,
) -> Result<ResolvedAnswer, DnsServerError> {
    if message.metadata.truncation {
        return Err(DnsServerError::DohExchange(
            "incomplete DNS response (TC)".into(),
        ));
    }
    crate::types::normalize_negative_soa_ttl(&query.question, &mut message);
    let ttl = crate::types::cache_ttl(&query.question, &message).unwrap_or(Duration::ZERO);
    Ok(ResolvedAnswer {
        message,
        ttl,
        resolved_at: OffsetDateTime::now_utc(),
    })
}

#[cfg(test)]
#[path = "doh_http_tests.rs"]
mod http_tests;
#[cfg(test)]
#[path = "dns_wire_tests.rs"]
mod wire_tests;
