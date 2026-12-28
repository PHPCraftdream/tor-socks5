//! One HTTP/1.1 round trip per connection, direct or through Tor's proxy.

use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::header::HOST;
use hyper_util::rt::TokioIo;
use mcp_jack::client::transport::{
    HttpRequest, HttpResponse, Transport, TransportError, MAX_BODY_BYTES,
};

use resocks5_net::connect::AnyUpstream;
use socks5_proto::client::Credentials;
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::request::Route;

/// An encrypted answer is a little larger than its content.
const MAX_WIRE_BYTES: usize = MAX_BODY_BYTES + 64 * 1024;

pub(super) struct HttpOverTcp {
    route: Route,
    timeout: Duration,
    failed: Mutex<Option<&'static str>>,
}

impl HttpOverTcp {
    pub(super) fn new(route: Route, timeout: Duration) -> Self {
        Self {
            route,
            timeout,
            failed: Mutex::new(None),
        }
    }

    pub(super) fn forget_failure(&self) {
        self.take_failure();
    }

    /// Why the last connection failed, if it did.
    pub(super) fn take_failure(&self) -> Option<&'static str> {
        self.failed.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    async fn exchange(&self, req: HttpRequest) -> Result<HttpResponse, &'static str> {
        let deadline = Instant::now() + self.timeout;
        match tokio::time::timeout_at(deadline, self.send(req, deadline)).await {
            Ok(done) => done,
            Err(_) => Err("the server did not answer in time"),
        }
    }

    async fn send(
        &self,
        req: HttpRequest,
        deadline: Instant,
    ) -> Result<HttpResponse, &'static str> {
        let url = url::Url::parse(&req.url).map_err(|_| "the server address is not valid")?;
        if url.scheme() != "http" {
            return Err("only http addresses are supported; the content is encrypted anyway");
        }
        let authority = url.authority().to_owned();
        let port = url.port_or_known_default().unwrap_or(80);
        let target = &url[url::Position::BeforePath..];

        let mut request = hyper::Request::builder()
            .method(req.method.as_str())
            .uri(target)
            .header(HOST, authority);
        for (name, value) in &req.headers {
            if !name.eq_ignore_ascii_case("host") {
                request = request.header(name, value);
            }
        }
        let request = request
            .body(Full::new(Bytes::from(req.body)))
            .map_err(|_| "the request could not be made")?;

        // Brackets of an IPv6 address belong to the URL, not to the address.
        let host = url.host_str().unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let stream = self.connect(host, port, deadline).await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| "the connection to the server broke")?;
        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| "the connection to the server broke")?;
            let (head, body) = response.into_parts();
            let body = Limited::new(body, MAX_WIRE_BYTES)
                .collect()
                .await
                .map_err(|_| "the answer of the server is incomplete or too large")?
                .to_bytes();
            let headers = head
                .headers
                .iter()
                .filter_map(|(name, value)| {
                    Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned()))
                })
                .collect();
            Ok(HttpResponse::new(
                head.status.as_u16(),
                headers,
                body.to_vec(),
            ))
        };
        tokio::pin!(connection, exchange);
        // The connection only has to be driven while the exchange waits for it.
        tokio::select! {
            biased;
            done = &mut exchange => done,
            _ = &mut connection => exchange.await,
        }
    }

    async fn connect(
        &self,
        host: &str,
        port: u16,
        deadline: Instant,
    ) -> Result<AnyUpstream, &'static str> {
        match &self.route {
            Route::Direct => TcpStream::connect((host, port))
                .await
                .map(AnyUpstream::Direct)
                .map_err(|_| "the server cannot be reached"),
            Route::Socks5 {
                port: proxy,
                username,
                password,
            } => {
                let credentials = match username.is_empty() {
                    true => None,
                    false => Some(
                        Credentials::new(username.clone(), password.clone())
                            .map_err(|_| "the login of the local proxy is not valid")?,
                    ),
                };
                // Never falls back to a direct connection.
                let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, *proxy))
                    .await
                    .map_err(|_| "Tor is not running")?;
                socks5_proto::client::connect(stream, host, port, credentials.as_ref(), deadline)
                    .await
                    .map_err(|_| "the server cannot be reached through Tor")
            }
        }
    }
}

impl Transport for HttpOverTcp {
    fn round_trip(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        let done = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "the connection could not be started")
            .and_then(|runtime| runtime.block_on(self.exchange(req)));
        done.map_err(|why| {
            *self.failed.lock().unwrap_or_else(|p| p.into_inner()) = Some(why);
            TransportError::Transport(why.to_owned())
        })
    }
}
