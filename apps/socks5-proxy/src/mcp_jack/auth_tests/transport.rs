//! Encrypted test transport: a synchronous in-process loopback that drives the
//! mcp-jack `Service` (a `tower::util::BoxCloneService`) through one HTTP round trip,
//! satisfying `mcp_jack::client::transport::Transport` without a real socket.

use super::*;
use mcp_jack::client::transport::{HttpRequest, HttpResponse, Transport, TransportError};
use std::sync::Mutex;

/// In-process loopback transport: forwards each `HttpRequest` to a shared
/// service on the captured runtime handle.
pub(super) struct Loopback {
    handle: tokio::runtime::Handle,
    service: Mutex<Service<Body>>,
}

impl Loopback {
    pub(super) fn new(service: Service<Body>) -> Self {
        Self {
            handle: tokio::runtime::Handle::current(),
            service: Mutex::new(service),
        }
    }
}

impl Transport for Loopback {
    fn round_trip(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        // Clone the service out of the lock, then release before awaiting.
        let service = self.service.lock().unwrap().clone();
        self.handle.block_on(async move {
            let mut builder = Request::builder()
                .method(req.method.as_str())
                .uri("/mcp-jack");
            if req.header("Host").is_none() {
                builder = builder.header(header::HOST, HOST);
            }
            for (name, value) in req.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            let request = builder.body(Full::new(Bytes::from(req.body))).unwrap();
            let (parts, body) = service.oneshot(request).await.unwrap().into_parts();
            let headers = parts
                .headers
                .iter()
                .map(|(n, v)| (n.as_str().to_owned(), v.to_str().unwrap().to_owned()))
                .collect();
            let bytes = body.collect().await.unwrap().to_bytes();
            Ok(HttpResponse::new(
                parts.status.as_u16(),
                headers,
                bytes.to_vec(),
            ))
        })
    }
}
