//! Upstream SOCKS5 setup and shared relay I/O diagnostics.
//!
//! When an upstream proxy is configured (and enabled), the angel
//! forwards each accepted CONNECT through it instead of dialing out via
//! Tor — chaining `client -> us -> upstream -> target`. The RFC 1928
//! CONNECT / RFC 1929 USERNAME-PASSWORD handshake itself is
//! `resocks5-net`'s; this module only owns the endpoint and credentials,
//! the whole-setup budget and the error mapping into `anyhow`.

use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::OnceLock;
use std::task::Poll;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

use anyhow::{bail, Result};
use resocks5_net::connect::{dial_plain, AnyUpstream, DialOptions, HostPort};
use resocks5_net::types::ProxyConfig;
use resocks5_net::{socks5_rep_description, ConnectError, Stage};

use crate::config::UpstreamConfig;

/// Whole-budget deadline for one upstream setup attempt: TCP connect
/// (including DNS), method negotiation, RFC 1929 auth and the CONNECT
/// reply. Armed once per `connect` call and never renewed. On expiry the
/// partially set-up stream is dropped (closing the socket) and an error
/// is returned; an established relay is NOT bound by this budget — once
/// `connect` returns `Ok`, the deadline no longer applies to the
/// returned stream.
///
/// cancel-safe: yes — cancelling/dropping the future mid-setup simply
/// closes the in-progress socket via RAII; no shared state is mutated.
pub(crate) const UPSTREAM_SETUP_DEADLINE: Duration = Duration::from_secs(30);

/// Slack of the per-stage budgets over [`UPSTREAM_SETUP_DEADLINE`].
/// `resocks5-net`'s defaults are 10 s per stage, which would quietly
/// squeeze the whole-setup budget (and report `Stage::Handshake`
/// instead of `Stage::Total`); both are set well above the total so the
/// total deadline is always the one that fires.
const STAGE_SLACK: Duration = Duration::from_secs(5);

/// `server.rs` relays the returned stream with
/// `tokio::io::copy_bidirectional`, which needs these bounds; asserted
/// here so a library regression breaks the build, not a live relay.
const _: fn() = || {
    fn assert_stream_bounds<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin>() {}
    assert_stream_bounds::<AnyUpstream>();
};

/// A configured upstream SOCKS5 proxy used as the egress.
#[derive(Clone)]
pub(crate) struct Upstream {
    address: String,
    /// `Some((user, pass))` to authenticate via RFC 1929, `None` for an
    /// unauthenticated upstream.
    credentials: Option<(String, String)>,
    /// `resocks5-net`'s dial configuration, built once from `address` and
    /// the credentials. `None` when `address` is not a valid `host:port`
    /// pair — `connect` refuses instead of dialing a mangled endpoint,
    /// and `pick_upstream` fails the startup on it.
    proxy: Option<ProxyConfig>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("address", &self.address)
            .field("has_auth", &self.has_auth())
            .finish()
    }
}

impl Upstream {
    pub(crate) fn new(address: String, credentials: Option<(String, String)>) -> Self {
        let proxy = HostPort::parse(&address).map(|hp| match &credentials {
            Some((user, pass)) => ProxyConfig::socks5(hp.host, hp.port).with_auth(user, pass),
            None => ProxyConfig::socks5(hp.host, hp.port),
        });
        Self {
            address,
            credentials,
            proxy,
        }
    }

    pub(crate) fn address(&self) -> &str {
        &self.address
    }

    pub(crate) fn has_auth(&self) -> bool {
        self.credentials.is_some()
    }

    /// Startup check for `pick_upstream`: an address that is not a valid
    /// `host:port` pair is a startup error rather than a per-connection
    /// failure (the parse result is the one cached in `proxy`).
    pub(crate) fn is_valid_address(&self) -> bool {
        self.proxy.is_some()
    }

    /// Open a TCP connection to the upstream, run the SOCKS5 client
    /// handshake (with optional auth) and a CONNECT to `(host, port)`.
    /// On success the returned stream is positioned at the start of the
    /// tunnelled data and can be relayed directly to the client.
    pub(crate) async fn connect(&self, host: &str, port: u16) -> Result<AnyUpstream> {
        let Some(proxy) = &self.proxy else {
            bail!(
                "upstream address {:?} is not a valid host:port pair",
                self.address
            );
        };
        let opts = DialOptions::new()
            .with_connect_timeout(UPSTREAM_SETUP_DEADLINE + STAGE_SLACK)
            .with_handshake_timeout(UPSTREAM_SETUP_DEADLINE + STAGE_SLACK)
            .with_total_timeout(UPSTREAM_SETUP_DEADLINE);
        dial_plain(proxy, host, port, &opts)
            .await
            .map_err(|e| describe_connect_error(&self.address, e))
    }
}

/// Translate a typed `ConnectError` into an `anyhow::Error`: the message
/// keeps the wording this crate used before the migration, and the typed
/// error stays in the chain as the source so `downcast_ref` callers still
/// see it (with the underlying `io::Error` below it for the `Io` variant).
fn describe_connect_error(address: &str, err: ConnectError) -> anyhow::Error {
    let context = match &err {
        ConnectError::AuthFailed { status } => {
            format!("upstream rejected our credentials (status 0x{status:02x})")
        }
        ConnectError::MethodUnsupported { got: 0xFF, .. } => {
            "upstream rejected all offered auth methods".to_string()
        }
        ConnectError::MethodUnsupported { got, .. } => {
            format!("upstream selected method 0x{got:02x} which was not offered")
        }
        ConnectError::ProxyRejected {
            code: Some(code), ..
        } => format!(
            "upstream CONNECT failed (REP 0x{code:x}: {})",
            socks5_rep_description(*code)
        ),
        ConnectError::ProxyRejected { .. } => {
            "upstream CONNECT failed without a REP code".to_string()
        }
        ConnectError::Timeout {
            stage: Stage::Total,
            ..
        } => format!("upstream setup deadline of {UPSTREAM_SETUP_DEADLINE:?} exceeded"),
        // Per-stage budgets sit above the total one, so a plain
        // connect/handshake timeout should be unreachable; keep a
        // readable message if the library ever reports one.
        ConnectError::Timeout { .. } => "upstream setup timed out".to_string(),
        ConnectError::Protocol(v) => format!("upstream protocol violation: {v}"),
        // `Io` (and anything a future library version adds): keep the
        // socket error in the chain below this context — which
        // `classify_conn_failure` in `server.rs` relies on.
        _ => format!("connecting to upstream SOCKS5 {address}"),
    };
    anyhow::Error::new(err).context(context)
}

/// Decide whether to use an upstream SOCKS5 egress, applying the rule
/// "CLI overrides config". Returns `Ok(None)` to fall back to Tor.
pub(crate) fn pick_upstream(
    cfg: &UpstreamConfig,
    cli_address: Option<&str>,
    cli_user: Option<&str>,
    cli_pass: Option<&str>,
    no_upstream: bool,
) -> Result<Option<Upstream>> {
    if no_upstream {
        return Ok(None);
    }
    // Presence of `--upstream` enables it regardless of the config flag.
    let enabled = cli_address.is_some() || cfg.enabled;
    if !enabled {
        return Ok(None);
    }

    let address = cli_address
        .map(str::to_string)
        .unwrap_or_else(|| cfg.address.clone());
    if address.trim().is_empty() {
        bail!(
            "upstream proxy is enabled but no address is set (config `upstream.address` or --upstream HOST:PORT)"
        );
    }

    // A username from either source switches on auth; the password
    // follows from the same precedence (CLI over config).
    let username = cli_user
        .map(str::to_string)
        .or_else(|| (!cfg.username.is_empty()).then(|| cfg.username.clone()));
    let password = cli_pass
        .map(str::to_string)
        .or_else(|| (!cfg.password.is_empty()).then(|| cfg.password.clone()));
    let credentials = username.map(|u| (u, password.unwrap_or_default()));

    let up = Upstream::new(address, credentials);
    // Fail fast at startup: the address is parsed once (into the
    // library's `ProxyConfig`), so an unparsable one would otherwise
    // only surface on the first client's CONNECT.
    if !up.is_valid_address() {
        bail!(
            "upstream proxy address {:?} is not a valid HOST:PORT pair",
            up.address()
        );
    }
    Ok(Some(up))
}

#[derive(Clone, Copy)]
pub(crate) enum RelayRemote {
    Tor,
    Upstream,
}

/// Relay direction/close labels contain no endpoint data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayParty {
    /// No close/error observation was made — never defaulted to a guess.
    Unknown,
    Client,
    Tor,
    Upstream,
}

impl RelayParty {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Client => "client",
            Self::Tor => "tor",
            Self::Upstream => "upstream",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Client => 1,
            Self::Tor => 2,
            Self::Upstream => 3,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Unknown),
            1 => Some(Self::Client),
            2 => Some(Self::Tor),
            3 => Some(Self::Upstream),
            _ => None,
        }
    }
}

/// Complete, safe-to-log outcome of one established relay.
#[derive(Debug)]
pub(crate) struct RelayOutcome {
    pub(crate) bytes_client_to_remote: u64,
    pub(crate) bytes_remote_to_client: u64,
    /// Party whose EOF/clean close was observed first; `Unknown` when no
    /// closure was observed — never defaulted to the remote party.
    pub(crate) first_closing_party: RelayParty,
    /// Side whose I/O operation failed, `Unknown` when none did. Kept
    /// separate from `first_closing_party`: a clean close by one side can
    /// coexist with a write failure on the other (e.g. WriteZero).
    pub(crate) io_error_side: RelayParty,
    /// Sanitized error: its kind is retained for classification, its source
    /// text is deliberately discarded before the connection task logs it.
    pub(crate) error: Option<std::io::Error>,
}

#[derive(Default)]
struct RelayTracking {
    bytes_client_to_remote: AtomicU64,
    bytes_remote_to_client: AtomicU64,
    first_closer: OnceLock<(RelayParty, tokio::time::Instant)>,
    io_error_side: AtomicU8,
}

impl RelayTracking {
    fn mark_first_close(&self, party: RelayParty) {
        self.first_closer
            .get_or_init(|| (party, tokio::time::Instant::now()));
    }

    fn first_closing_party(&self) -> RelayParty {
        self.first_closer
            .get()
            .map_or(RelayParty::Unknown, |&(party, _)| party)
    }

    /// Records which side suffered the first I/O failure; first writer wins.
    fn mark_io_error(&self, party: RelayParty) {
        let _ = self.io_error_side.compare_exchange(
            RelayParty::Unknown.code(),
            party.code(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    fn io_error_side(&self) -> RelayParty {
        RelayParty::from_code(self.io_error_side.load(Ordering::Relaxed))
            .unwrap_or(RelayParty::Unknown)
    }
}

/// Bound inactivity after the first read EOF, including flush and shutdown.
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(5 * 60);

/// Relay bytes, adapting Arti's local full-close to Tokio's EOF contract.
/// The pipeline is included in byte counts. cancel-safe: NO — cancellation
/// must end the connection.
pub(crate) async fn relay<A, B>(
    client: &mut A,
    remote: &mut B,
    conn_id: u64,
    remote_kind: RelayRemote,
    pipeline: &[u8],
) -> RelayOutcome
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let tracking = RelayTracking::default();
    let mut client = RelayIo::with_tracking(client, conn_id, RelayParty::Client, &tracking);
    let remote_party = match remote_kind {
        RelayRemote::Tor => RelayParty::Tor,
        RelayRemote::Upstream => RelayParty::Upstream,
    };
    let mut remote = RelayIo::with_tracking(remote, conn_id, remote_party, &tracking);
    remote.tor_stream = matches!(remote_kind, RelayRemote::Tor);

    let result = async {
        if !pipeline.is_empty() {
            remote.write_all(pipeline).await?;
            // Tokio's copy starts with need_flush=false, unaware of these bytes.
            remote.flush().await?;
        }
        let copy = tokio::io::copy_bidirectional(&mut client, &mut remote);
        tokio::pin!(copy);
        // Check *after* polling: the same poll can observe EOF and block in
        // shutdown without another wake. Never arm a timer before that EOF.
        let mut idle = None;
        let mut delivered = 0;
        std::future::poll_fn(|cx| {
            if let Poll::Ready(result) = copy.as_mut().poll(cx) {
                return Poll::Ready(result.map(|_| ()));
            }
            let Some(&(party, at)) = tracking.first_closer.get() else {
                return Poll::Pending;
            };
            // After EOF the remaining direction writes *to* the first closer.
            let bytes = if party == RelayParty::Client {
                &tracking.bytes_remote_to_client
            } else {
                &tracking.bytes_client_to_remote
            }
            .load(Ordering::Relaxed);
            let timer = idle.get_or_insert_with(|| {
                delivered = bytes;
                Box::pin(tokio::time::sleep_until(at + HALF_CLOSE_IDLE))
            });
            if bytes != delivered {
                delivered = bytes;
                timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + HALF_CLOSE_IDLE);
            }
            timer
                .as_mut()
                .poll(cx)
                .map(|()| Err(std::io::Error::from(std::io::ErrorKind::TimedOut)))
        })
        .await
    }
    .await;
    RelayOutcome {
        bytes_client_to_remote: tracking.bytes_client_to_remote.load(Ordering::Relaxed),
        bytes_remote_to_client: tracking.bytes_remote_to_client.load(Ordering::Relaxed),
        first_closing_party: tracking.first_closing_party(),
        io_error_side: tracking.io_error_side(),
        error: result
            .err()
            .map(|error| std::io::Error::new(error.kind(), "relay I/O failed")),
    }
}

// A later client EOF or local shutdown cannot retroactively excuse a reset.
struct ReadFailure {
    error: std::io::Error,
    client_closed: bool,
    write_shutdown: bool,
}

// Borrows only; only a locally closed Tor read maps NotConnected to EOF.
struct RelayIo<'a, S: ?Sized> {
    inner: &'a mut S,
    tor_stream: bool,
    conn_id: u64,
    party: RelayParty,
    tracking: &'a RelayTracking,
    read_eof: bool,
    deferred_error: Option<ReadFailure>,
    write_shutdown: bool,
}

impl<'a, S: ?Sized> RelayIo<'a, S> {
    fn with_tracking(
        inner: &'a mut S,
        conn_id: u64,
        party: RelayParty,
        tracking: &'a RelayTracking,
    ) -> Self {
        Self {
            inner,
            tor_stream: false,
            conn_id,
            party,
            tracking,
            read_eof: false,
            deferred_error: None,
            write_shutdown: false,
        }
    }

    fn observe<T>(
        &self,
        operation: &'static str,
        result: std::task::Poll<std::io::Result<T>>,
    ) -> std::task::Poll<std::io::Result<T>> {
        if let std::task::Poll::Ready(Err(error)) = &result {
            // Tolerated Tor reads are normalized before reaching observe.
            self.tracking.mark_io_error(self.party);
            tracing::warn!(
                conn_id = self.conn_id,
                relay_side = self.party.label(),
                relay_operation = operation,
                io_kind = ?error.kind(),
                os_error = error.raw_os_error(),
                read_eof = self.read_eof,
                write_shutdown = self.write_shutdown,
                "relay I/O failed"
            );
        }
        result
    }
}

impl<S: tokio::io::AsyncRead + Unpin + ?Sized> tokio::io::AsyncRead for RelayIo<'_, S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.read_eof || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start = buffer.filled().len();
        // Tokio may top up a partially written copy buffer on write Pending.
        // The writer registered a wake; drain its bytes before surfacing an
        // error that would otherwise abort the copy and discard those bytes.
        if start != 0 && this.deferred_error.is_some() {
            return Poll::Pending;
        }
        loop {
            let before = buffer.filled().len();
            let result = match this.deferred_error.take() {
                Some(error) => Poll::Ready(Err(error)),
                None => std::pin::Pin::new(&mut *this.inner)
                    .poll_read(cx, buffer)
                    .map_err(|error| ReadFailure {
                        error,
                        client_closed: this.tracking.first_closing_party() == RelayParty::Client,
                        write_shutdown: this.write_shutdown,
                    }),
            };
            match result {
                Poll::Ready(Ok(())) if buffer.filled().len() != before => {
                    // Batch only immediately available Tor cells into Tokio's
                    // existing bounded copy buffer. Never wait for another cell.
                    if this.tor_stream && buffer.remaining() != 0 {
                        continue;
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending if before == start => return Poll::Pending,
                Poll::Pending => return Poll::Ready(Ok(())),
                Poll::Ready(Err(failure)) => {
                    if before != start {
                        this.deferred_error = Some(failure);
                        return Poll::Ready(Ok(()));
                    }
                    let local = failure.write_shutdown
                        && failure.error.kind() == std::io::ErrorKind::NotConnected;
                    // Close order is fixed, but delivery can change while draining.
                    let circuit = failure.client_closed
                        && is_tolerated_circuit_close(&failure.error, this.tracking);
                    if !this.tor_stream || !(local || circuit) {
                        return this.observe("read", Poll::Ready(Err(failure.error)));
                    }
                }
                Poll::Ready(Ok(())) => {}
            }
            this.read_eof = true;
            this.tracking.mark_first_close(this.party);
            return Poll::Ready(Ok(()));
        }
    }
}

/// Arti exposes a circuit close as an I/O reset carrying its typed error.
/// It is a normal chain shutdown only when the client has already closed AND
/// observable response data has actually been written to the client — checked
/// with the relay's successful remote→client write counter, not the close
/// predicate alone — otherwise the reset must remain an error.
fn is_tolerated_circuit_close(error: &std::io::Error, tracking: &RelayTracking) -> bool {
    error.kind() == std::io::ErrorKind::ConnectionReset
        && matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<tor_proto::Error>()),
            Some(tor_proto::Error::CircuitClosed)
        )
        && tracking.first_closing_party() == RelayParty::Client
        && tracking.bytes_remote_to_client.load(Ordering::Relaxed) > 0
}

impl<S: tokio::io::AsyncWrite + Unpin + ?Sized> tokio::io::AsyncWrite for RelayIo<'_, S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut *this.inner).poll_write(cx, buffer);
        match result {
            std::task::Poll::Ready(Ok(written)) => {
                if written == 0 && !buffer.is_empty() {
                    // A non-empty `Ok(0)` is a party write error:
                    // `copy_bidirectional` converts it to `WriteZero`
                    // outside this wrapper, so record the failing side
                    // here or the attribution would stay unset.
                    this.tracking.mark_io_error(this.party);
                } else if written > 0 {
                    if this.party == RelayParty::Client {
                        this.tracking
                            .bytes_remote_to_client
                            .fetch_add(written as u64, Ordering::Relaxed);
                    } else {
                        this.tracking
                            .bytes_client_to_remote
                            .fetch_add(written as u64, Ordering::Relaxed);
                    }
                }
                this.observe("write", std::task::Poll::Ready(Ok(written)))
            }
            result => this.observe("write", result),
        }
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut *this.inner).poll_write_vectored(cx, buffers);
        match result {
            std::task::Poll::Ready(Ok(written)) => {
                if written == 0 && !buffers.is_empty() {
                    this.tracking.mark_io_error(this.party);
                } else if written > 0 {
                    if this.party == RelayParty::Client {
                        this.tracking
                            .bytes_remote_to_client
                            .fetch_add(written as u64, Ordering::Relaxed);
                    } else {
                        this.tracking
                            .bytes_client_to_remote
                            .fetch_add(written as u64, Ordering::Relaxed);
                    }
                }
                this.observe("write_vectored", std::task::Poll::Ready(Ok(written)))
            }
            result => this.observe("write_vectored", result),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut *this.inner).poll_flush(cx);
        this.observe("flush", result)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut *this.inner).poll_shutdown(cx);
        if matches!(&result, std::task::Poll::Ready(Ok(()))) {
            this.write_shutdown = true;
        }
        this.observe("shutdown", result)
    }
}

#[cfg(test)]
mod relay_diagnostics {
    use std::io::{self, IoSlice, Write};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::*;

    struct FailingIo;

    fn failure() -> io::Error {
        io::Error::new(io::ErrorKind::NotConnected, "private-error-marker")
    }

    impl AsyncRead for FailingIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(failure()))
        }
    }

    impl AsyncWrite for FailingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(failure()))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(failure()))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(failure()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(failure()))
        }
    }

    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn relay_diagnostics_attribute_each_operation_without_changing_errors() {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let output = Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || LogBuffer(Arc::clone(&output)))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let mut cx = Context::from_waker(futures::task::noop_waker_ref());
            for side in ["client", "tor", "upstream"] {
                let mut inner = FailingIo;
                let party = match side {
                    "client" => RelayParty::Client,
                    "tor" => RelayParty::Tor,
                    _ => RelayParty::Upstream,
                };
                let tracking = RelayTracking::default();
                let mut stream = RelayIo::with_tracking(&mut inner, 42, party, &tracking);
                assert!(stream.is_write_vectored());
                for operation in ["read", "write", "write_vectored", "flush", "shutdown"] {
                    let mut byte = [0];
                    let mut stream = Pin::new(&mut stream);
                    let result = match operation {
                        "read" => stream
                            .as_mut()
                            .poll_read(&mut cx, &mut ReadBuf::new(&mut byte)),
                        "write" => stream.as_mut().poll_write(&mut cx, b"x").map_ok(|_| ()),
                        "write_vectored" => stream
                            .as_mut()
                            .poll_write_vectored(&mut cx, &[IoSlice::new(b"x")])
                            .map_ok(|_| ()),
                        "flush" => stream.as_mut().poll_flush(&mut cx),
                        "shutdown" => stream.as_mut().poll_shutdown(&mut cx),
                        _ => unreachable!("closed test operation set"),
                    };
                    let Poll::Ready(Err(error)) = result else {
                        panic!("the original I/O error must be returned");
                    };
                    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
                    assert_eq!(error.to_string(), "private-error-marker");
                }
            }
        });
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = logs.lines().collect();
        assert_eq!(lines.len(), 15);
        for side in ["client", "tor", "upstream"] {
            for operation in ["read", "write", "write_vectored", "flush", "shutdown"] {
                assert!(
                    lines.iter().any(|line| {
                        line.contains(&format!("relay_side=\"{side}\""))
                            && line.contains(&format!("relay_operation=\"{operation}\""))
                            && line.contains("conn_id=42")
                            && line.contains("NotConnected")
                    }),
                    "missing diagnostic for {side}/{operation}: {logs}"
                );
            }
        }
        assert!(!logs.contains("private-error-marker"));
    }
    struct FullCloseIo {
        response: &'static [u8],
        request: Vec<u8>,
        closed: bool,
        error: Option<io::Error>,
        reader: Option<std::task::Waker>,
    }

    impl AsyncRead for FullCloseIo {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let count = buffer.remaining().min(this.response.len()).min(3);
            if count != 0 {
                buffer.put_slice(&this.response[..count]);
                this.response = &this.response[count..];
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Err(this.error.take().expect("terminal error read once")));
            }
            this.reader = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for FullCloseIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let count = bytes.len().min(2);
            this.request.extend_from_slice(&bytes[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.closed = true;
            if let Some(reader) = this.reader.take() {
                reader.wake();
            }
            Poll::Ready(Ok(()))
        }
    }
    #[tokio::test]
    async fn relay_diagnostics_tor_local_close_is_eof_without_hiding_other_failures() {
        let mut failing = FailingIo;
        let tracking = RelayTracking::default();
        let mut unclosed_tor = RelayIo::with_tracking(&mut failing, 8, RelayParty::Tor, &tracking);
        unclosed_tor.tor_stream = true;
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        let mut byte = [0];
        let result = Pin::new(&mut unclosed_tor).poll_read(&mut cx, &mut ReadBuf::new(&mut byte));
        assert!(
            matches!(result, Poll::Ready(Err(error))
            if error.kind() == io::ErrorKind::NotConnected),
            "Tor read failure before local shutdown must not become EOF"
        );
        use io::ErrorKind::{ConnectionReset, NotConnected};
        for (side, error, expect_eof) in [
            (RelayRemote::Tor, io::Error::from(NotConnected), true),
            (RelayRemote::Upstream, io::Error::from(NotConnected), false),
            (
                RelayRemote::Tor,
                io::Error::new(ConnectionReset, "Circuit closed"),
                false,
            ),
            (
                RelayRemote::Tor,
                tor_proto::Error::CircuitClosed.into(),
                true,
            ),
        ] {
            let kind = error.kind();
            let (mut client_peer, mut client) = tokio::io::duplex(64);
            client_peer.write_all(b"request").await.unwrap();
            client_peer.shutdown().await.unwrap();
            let mut remote = FullCloseIo {
                response: b"response",
                request: Vec::new(),
                closed: false,
                error: Some(error),
                reader: None,
            };
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                relay(&mut client, &mut remote, 8, side, b"p"),
            )
            .await
            .expect("full-close relay must terminate");
            assert!(remote.closed);
            assert_eq!(remote.request, b"prequest");
            assert_eq!(result.bytes_client_to_remote, 8);
            assert_eq!(result.bytes_remote_to_client, 8);
            if expect_eof {
                assert!(result.error.is_none(), "expected normal EOF: {result:?}");
                assert_eq!(result.first_closing_party, RelayParty::Client);
                assert_eq!(result.io_error_side, RelayParty::Unknown);
                let mut response = Vec::new();
                client_peer.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"response");
            } else {
                let relay_error = result
                    .error
                    .expect("unrelated failure must remain an error");
                assert_eq!(relay_error.kind(), kind);
                assert_eq!(relay_error.to_string(), "relay I/O failed");
            }
        }
    }

    /// A client whose `poll_write` always answers `Ok(0)` for a non-empty
    /// buffer: `copy_bidirectional` converts that into `WriteZero` outside
    /// the wrapper, so the failing side must be recorded inside it.
    struct ZeroWriteIo;

    impl AsyncRead for ZeroWriteIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for ZeroWriteIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert!(!bytes.is_empty());
            Poll::Ready(Ok(0))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The client closes cleanly, but the Tor side reset ("Circuit closed")
    /// before ANY observable response data was relayed back to the client:
    /// the relay must stay an error and attribute the I/O failure to Tor,
    /// not silently normalize it into an EOF.
    #[tokio::test]
    async fn tor_circuit_close_without_delivered_response_is_an_error() {
        let (mut client_peer, mut client) = tokio::io::duplex(16);
        let mut remote = FullCloseIo {
            response: b"",
            request: Vec::new(),
            closed: false,
            error: Some(tor_proto::Error::CircuitClosed.into()),
            reader: None,
        };
        let exchange = async {
            client_peer.write_all(b"request").await.unwrap();
            client_peer.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(5),
                relay(&mut client, &mut remote, 9, RelayRemote::Tor, b""),
            ),
            exchange
        );
        let result = result.expect("full-close relay must terminate");
        let relay_error = result
            .error
            .expect("circuit close with no delivered response must remain an error");
        assert_eq!(relay_error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(result.bytes_remote_to_client, 0);
        // The client's clean EOF was still observed as the first close —
        // separate from the Tor-side I/O failure.
        assert_eq!(result.first_closing_party, RelayParty::Client);
        assert_eq!(result.io_error_side, RelayParty::Tor);
    }

    /// A non-empty `Ok(0)` on the client write path surfaces as `WriteZero`
    /// from `copy_bidirectional`: it must be attributed to the client side,
    /// and with no observed closure the close attribution must stay
    /// `unknown` — never defaulted to the remote party.
    #[tokio::test]
    async fn client_ok0_write_is_client_write_error_without_remote_attribution() {
        let mut client = ZeroWriteIo;
        let (mut remote, mut remote_peer) = tokio::io::duplex(16);
        let feed = async {
            remote_peer.write_all(b"payload").await.unwrap();
            // Deliberately NO shutdown/EOF wait here: the relay borrows
            // `remote` only and returns on the client `WriteZero`, so the
            // remote peer stays open and a drain would never finish.
        };
        // ONE timeout around the entire join: the timeout must cover the
        // feed too, otherwise a stuck future would hang past the outer
        // `relay` timeout instead of failing deterministically.
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                relay(&mut client, &mut remote, 10, RelayRemote::Tor, b""),
                feed
            )
        })
        .await
        .expect("relay and feed must terminate deterministically");
        let relay_error = result
            .error
            .expect("a non-empty Ok(0) write must fail the relay");
        assert_eq!(relay_error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(result.bytes_client_to_remote, 0);
        assert_eq!(result.bytes_remote_to_client, 0);
        // No false remote-close attribution; the write failure is the client's.
        assert_eq!(result.first_closing_party, RelayParty::Unknown);
        assert_eq!(result.io_error_side, RelayParty::Client);
    }
}

#[cfg(test)]
#[path = "upstream_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "relay_tests.rs"]
mod relay_tests;
