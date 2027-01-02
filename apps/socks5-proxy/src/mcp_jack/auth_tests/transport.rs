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

// Audit 817 F9: when all connection slots are held by unverified peers, a new
// connection evicts the oldest unverified one while verified slots stay intact.
#[tokio::test(start_paused = true)]
async fn full_connection_table_evicts_oldest_unverified_connection() {
    let slots = ConnectionSlots::new();
    let mut tasks = Vec::new();
    let mut first_verified = None;
    for idx in 0..3 {
        let handle = tokio::spawn(std::future::pending::<()>());
        let (id, verified) = slots.admit(handle.abort_handle(), 3);
        if idx == 0 {
            verified.store(true, Ordering::Release);
            first_verified = Some((id, handle));
        } else {
            tasks.push((id, handle));
        }
    }
    assert!(slots.can_accept(3));

    // Admitting a 4th connection must evict slot 1 (oldest unverified), not slot 0 (verified).
    let newcomer = tokio::spawn(std::future::pending::<()>());
    let (newcomer_id, _newcomer_verified) = slots.admit(newcomer.abort_handle(), 3);
    tokio::task::yield_now().await;

    let (verified_id, verified_handle) = first_verified.unwrap();
    assert_ne!(newcomer_id, verified_id);
    assert!(
        !verified_handle.is_finished(),
        "verified connection must not be evicted"
    );
    assert!(
        tasks[0].1.is_finished(),
        "oldest unverified connection must be evicted"
    );
    assert!(
        !tasks[1].1.is_finished(),
        "newer unverified connection must remain until needed"
    );

    verified_handle.abort();
    tasks[1].1.abort();
    newcomer.abort();
}

const PING: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

fn signed_ping(signer: &InMemorySigner) -> Request<Body> {
    let signed = sign_request(
        signer,
        AUD,
        "POST",
        "/mcp-jack",
        PING,
        b"in-flight-nonce!",
        NOW,
    )
    .unwrap();
    Request::post("/mcp-jack")
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("Jack-Auth", signed.header_value)
        .body(Full::new(Bytes::from_static(PING)))
        .unwrap()
}

// The production chain marks the connection of a signed call, and only of it.
#[tokio::test]
async fn a_signed_call_marks_its_connection_as_verified() {
    let (signed, signer) = signed_fixture(true);
    let mark = |verified: &Arc<AtomicBool>| {
        routed(signed.clone(), HOST.parse().unwrap(), Arc::clone(verified))
    };

    let unsigned_mark = Arc::new(AtomicBool::new(false));
    let unsigned = Request::post("/mcp-jack")
        .header(header::HOST, HOST)
        .body(Full::new(Bytes::from_static(PING)))
        .unwrap();
    let response = mark(&unsigned_mark).oneshot(unsigned).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(!unsigned_mark.load(Ordering::Acquire));

    let signed_mark = Arc::new(AtomicBool::new(false));
    let response = mark(&signed_mark)
        .oneshot(signed_ping(&signer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(signed_mark.load(Ordering::Acquire));
}

/// A request body that never arrives: keeps a call in progress.
struct Unfinished;

impl hyper::body::Body for Unfinished {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        std::task::Poll::Pending
    }
}

/// The identity Jack attaches to a correctly signed request.
async fn verified_identity() -> VerifiedIdentity {
    use mcp_jack::server::http::HandlerBuilder;
    use mcp_jack::server::native::{Native, NativeOptions};
    use mcp_jack::server::state::{MemoryState, RegistryEntry, StateStore};
    use mcp_jack::server::verify::VerifierBuilder;
    use mcp_jack::user_key::ServerSigningKey;
    use tower::Layer;

    let signer = InMemorySigner::from_seed(&[1; 32]).unwrap();
    let registry = MemoryState::new();
    registry
        .update(&mut |edit| {
            edit.put_key(RegistryEntry {
                kid: signer.kid().to_owned(),
                public_key: encode_b64url(&signer.public_key()),
                name: "operator".to_owned(),
                admin: true,
                ..RegistryEntry::default()
            });
            Ok(())
        })
        .unwrap();
    let verifier = VerifierBuilder::new(AUD, Arc::new(registry))
        .now(Arc::new(|| NOW))
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
        .try_build()
        .unwrap();
    let layer = HandlerBuilder::new(
        Arc::new(verifier),
        ServerSigningKey::from_seed(&[2; 32]).unwrap(),
    )
    .build();

    let seen = Arc::new(Mutex::new(None));
    let sink = Arc::clone(&seen);
    layer
        .layer(service_fn(move |req: Request<Body>| {
            *sink.lock().unwrap() = req.extensions().get::<VerifiedIdentity>().cloned();
            async { Ok::<_, Infallible>(empty(StatusCode::OK)) }
        }))
        .oneshot(signed_ping(&signer))
        .await
        .unwrap();
    let identity = seen.lock().unwrap().take();
    identity.expect("the signed request was accepted")
}

// A verified call is marked while it is still in progress, so that a newcomer
// to a full table evicts an unverified peer instead.
#[tokio::test]
async fn a_verified_call_in_progress_is_not_evicted() {
    let mut request = Request::new(Unfinished);
    request.extensions_mut().insert(verified_identity().await);
    let (_, status) = watch::channel(ServerStatus::Starting);
    let tools = Arc::new(tools::Tools::new(
        Config::default(),
        Config::default().log,
        status,
        watch::channel(None).1,
        std::path::PathBuf::new(),
        Arc::new(manage::Audit::new(tempfile::tempfile().unwrap())),
    ));

    let slots = ConnectionSlots::new();
    let (mark_tx, mark_rx) = tokio::sync::oneshot::channel::<Arc<AtomicBool>>();
    let serving = tokio::spawn(async move {
        let mark = mark_rx.await.unwrap();
        rpc(request, tools, mark).await
    });
    let (_, verified) = slots.admit(serving.abort_handle(), 2);
    mark_tx.send(Arc::clone(&verified)).unwrap();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(verified.load(Ordering::Acquire));
    assert!(!serving.is_finished(), "the call is still in progress");

    let other = tokio::spawn(std::future::pending::<()>());
    let _ = slots.admit(other.abort_handle(), 2);
    let newcomer = tokio::spawn(std::future::pending::<()>());
    let _ = slots.admit(newcomer.abort_handle(), 2);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !serving.is_finished(),
        "a verified call must not be evicted"
    );
    assert!(other.is_finished(), "the unverified peer is evicted");
    serving.abort();
    newcomer.abort();
}

// Audit 817 F9: a silent connection that never sends request headers is closed
// after HEADER_DEADLINE under paused time through the production Endpoint::serve path.
#[tokio::test(start_paused = true)]
async fn silent_connection_closes_after_header_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = BoxCloneService::new(service_fn(|_: Request<hyper::body::Incoming>| async {
        Ok::<_, Infallible>(empty(StatusCode::OK))
    }));
    let mut endpoint = Endpoint::from_service(listener, service);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = stop_rx => {}
            res = endpoint.serve() => {
                res.unwrap();
            }
        }
        endpoint.shutdown().await;
    });

    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut read_half, _write_half) = client.into_split();
    let mut buf = Vec::new();
    let read_task = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let _ = read_half.read_to_end(&mut buf).await;
    });

    let start = tokio::time::Instant::now();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(HEADER_DEADLINE + Duration::from_millis(10)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    read_task.await.unwrap();
    let elapsed = start.elapsed();
    let _ = stop_tx.send(());
    server.await.unwrap();

    assert!(
        elapsed >= HEADER_DEADLINE && elapsed < DEADLINE,
        "silent connection should close at HEADER_DEADLINE ({HEADER_DEADLINE:?}), not DEADLINE ({DEADLINE:?}); elapsed={elapsed:?}"
    );
}
