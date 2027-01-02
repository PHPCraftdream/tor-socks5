use super::*;
use std::io::{self, Cursor};
use std::net::IpAddr;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
#[test]
fn post_request_carries_exact_headers_and_body() {
    let provider = DohProvider {
        ip: IpAddr::from([192, 0, 2, 1]),
        hostname: "dns.example".to_string(),
        path: "/dns-query".to_string(),
    };
    let body = b"\x12\x34abcd";
    let request = build_post_request(&provider.hostname, &provider.path, body);
    let mut expected = format!(
        "POST /dns-query HTTP/1.1\r\n\
             Host: dns.example\r\n\
             Accept: application/dns-message\r\n\
             Content-Type: application/dns-message\r\n\
             Content-Length: {}\r\n\
             User-Agent: Mozilla/5.0\r\n\
             Connection: keep-alive\r\n\
             \r\n",
        body.len()
    )
    .into_bytes();
    expected.extend_from_slice(body);
    assert_eq!(request, expected);
}

/// AsyncRead over a fixed sequence of byte chunks: each poll_read hands
/// out up to the remainder of the current chunk, then moves on; running
/// dry is EOF.
struct ChunkReader {
    chunks: Vec<Cursor<Vec<u8>>>,
    current: usize,
}

impl ChunkReader {
    fn new(chunks: &[&[u8]]) -> Self {
        Self {
            chunks: chunks
                .iter()
                .map(|chunk| Cursor::new(chunk.to_vec()))
                .collect(),
            current: 0,
        }
    }
}

impl AsyncRead for ChunkReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.current < this.chunks.len() {
            let cursor = &mut this.chunks[this.current];
            let position = cursor.position() as usize;
            let data = &cursor.get_ref()[position..];
            if data.is_empty() {
                this.current += 1;
                continue;
            }
            let take = data.len().min(buf.remaining());
            buf.put_slice(&data[..take]);
            cursor.set_position((position + take) as u64);
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn reads_whole_response_in_one_chunk() {
    let body = [0xABu8; 48];
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Length: 48\r\n\r\n".to_vec();
    wire.extend_from_slice(&body);
    let mut reader = ChunkReader::new(&[&wire]);
    let parsed = read_dns_body(&mut reader).await.expect("body read");
    assert!(parsed.reusable);
    assert_eq!(parsed.body, body);
}

#[tokio::test]
async fn body_starts_exactly_at_httparse_header_len() {
    // THE off-by-4 regression case: headers and the first body bytes
    // arrive in one read, the rest split over two more. The body must
    // begin exactly at httparse's header_len — no bytes skipped.
    let body: Vec<u8> = (0..64u8).collect();
    let mut first = b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n".to_vec();
    let header_len = first.len();
    first.extend_from_slice(&body[..3]);
    let mut reader = ChunkReader::new(&[&first, &body[3..40], &body[40..]]);

    let parsed = read_dns_body(&mut reader).await.expect("body read");
    assert!(header_len < first.len());
    assert!(parsed.reusable);
    assert_eq!(parsed.body, body);
}

#[tokio::test]
async fn non_200_status_is_an_error() {
    let wire = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    let mut reader = ChunkReader::new(&[wire]);
    let error = read_dns_body(&mut reader).await.expect_err("503 must fail");
    assert!(
        matches!(error, ExchangeError::Protocol(DnsServerError::DohExchange(ref text)) if text.contains("503")),
        "error should carry the status: {error:?}"
    );
}

#[tokio::test]
async fn oversized_content_length_is_rejected() {
    let oversized = MAX_DNS_RESPONSE_BYTES + 1;
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Length: {oversized}\r\n\r\n");
    let mut reader = ChunkReader::new(&[wire.as_bytes()]);
    let error = read_dns_body(&mut reader)
        .await
        .expect_err("over-cap must fail");
    assert!(matches!(error, ExchangeError::Protocol(_)));
}

#[tokio::test]
async fn eof_delimited_reply_is_not_persistent_and_surplus_is_rejected() {
    let no_length = b"HTTP/1.1 200 OK\r\n\r\nbody";
    let mut reader = ChunkReader::new(&[no_length]);
    let reply = read_dns_body(&mut reader).await.unwrap();
    assert_eq!(reply.body, b"body");
    assert!(!reply.reusable);
    let surplus = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxy";
    let mut reader = ChunkReader::new(&[surplus]);
    assert!(matches!(
        read_dns_body(&mut reader).await,
        Err(ExchangeError::Protocol(_))
    ));
}

#[tokio::test]
async fn chunked_transfer_encoding_is_rejected() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut reader = ChunkReader::new(&[wire]);
    let error = read_dns_body(&mut reader)
        .await
        .expect_err("chunked must fail");
    assert!(matches!(error, ExchangeError::Protocol(_)));
}

#[tokio::test]
async fn rejects_ambiguous_invalid_truncated_and_oversized_bodies() {
    for fields in [
        "Content-Length: 1\r\nContent-Length: 2",
        "Content-Length: 1\r\nContent-Length: 1",
        "Content-Length: +1",
        "Content-Length: bogus",
        "Transfer-Encoding: gzip\r\nContent-Length: 1",
    ] {
        let wire = format!("HTTP/1.1 200 OK\r\n{fields}\r\n\r\nx");
        assert!(read_dns_body(&mut wire.as_bytes()).await.is_err());
    }
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx";
    for rest in [&b""[..], &b"yz"[..]] {
        let mut reader = ChunkReader::new(&[head, rest]);
        assert!(read_dns_body(&mut reader).await.is_err());
    }
    let large = vec![0; MAX_DNS_RESPONSE_BYTES + 1];
    let mut reader = ChunkReader::new(&[b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", &large]);
    assert!(read_dns_body(&mut reader).await.is_err());
}

fn endpoint() -> DohProvider {
    DohProvider {
        ip: IpAddr::from([192, 0, 2, 1]),
        hostname: "dns.example".into(),
        path: "/dns-query".into(),
    }
}

fn lookup(name: &str) -> DnsQuery {
    build_query(&Query::query(
        name.parse().unwrap(),
        hickory_proto::rr::RecordType::A,
    ))
    .unwrap()
}

fn reply(query: &DnsQuery, version: &str, fields: &str, framed: bool) -> Vec<u8> {
    let mut message = Message::response(query.id, OpCode::Query);
    message.add_query(query.question.clone());
    let body = message.to_vec().unwrap();
    let mut head = format!("HTTP/{version} 200 OK\r\n{fields}");
    if framed {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut wire = head.into_bytes();
    wire.extend(body);
    wire
}

// Each dial has its own write log. Responses become readable only after flush.
struct Script {
    _stream_guard: Arc<()>,
    reader: ChunkReader,
    writes: Vec<Vec<u8>>,
    pending: Vec<u8>,
}

impl AsyncWrite for Script {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pending.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let request = std::mem::take(&mut self.pending);
        self.writes.push(request);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert!(!self.writes.is_empty() && self.pending.is_empty());
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

#[derive(Default)]
struct Harness {
    idle: Idle<Script, Arc<u8>>,
    dials: std::cell::Cell<usize>,
}

impl Harness {
    async fn run(
        &self,
        key: &Arc<u8>,
        provider: &DohProvider,
        query: &DnsQuery,
        chunks: &[&[u8]],
    ) -> Result<ResolvedAnswer, DnsServerError> {
        pooled_exchange(&self.idle, key, provider, query, Arc::ptr_eq, || {
            self.dials.set(self.dials.get() + 1);
            std::future::ready(Ok(Script {
                _stream_guard: Arc::new(()),
                reader: ChunkReader::new(chunks),
                writes: Vec::new(),
                pending: Vec::new(),
            }))
        })
        .await
    }
}

#[tokio::test(start_paused = true)]
async fn two_distinct_posts_use_one_stream_and_respect_identity() {
    let h = Harness::default();
    let key = Arc::new(1);
    let mut p = endpoint();
    let a = lookup("first.test.");
    let b = lookup("second.test.");
    let first = reply(&a, "1.1", "", true);
    let second = reply(&b, "1.1", "", true);
    h.run(&key, &p, &a, &[&first, &second, &second])
        .await
        .unwrap();
    h.run(&key.clone(), &p, &b, &[]).await.unwrap();
    assert_eq!(h.dials.get(), 1);
    {
        let idle = h.idle.slots.lock().await;
        let writes = &idle[0].io.writes;
        assert_eq!(
            writes,
            &vec![
                build_post_request(&p.hostname, &p.path, &a.bytes),
                build_post_request(&p.hostname, &p.path, &b.bytes),
            ]
        );
    }
    // A valid extra reply on every old stream prevents stale retry from
    // concealing a mistaken identity match.
    let other = Arc::new(1);
    for change in 0..4 {
        match change {
            0 => (),
            1 => p.path.push_str("/other"),
            2 => p.hostname = "other.example".into(),
            _ => p.ip = IpAddr::from([192, 0, 2, 2]),
        }
        h.run(&other, &p, &b, &[&second, &second]).await.unwrap();
        assert_eq!(h.dials.get(), change + 2);
    }
}

async fn check_active_expiry(refresh_count: u64, lifetime: Duration) {
    let h = Harness::default();
    let key = Arc::new(1);
    let p = endpoint();
    let q = lookup("expire.test.");
    let wire = reply(&q, "1.1", "", true);
    let chunks = [wire.as_slice(); 16];
    tokio::select! {
        biased;
        () = h.idle.expire() => panic!("expiry stopped"),
        () = async {
            let start = Instant::now();
            h.run(&key, &p, &q, &chunks).await.unwrap();
            let stream = {
                let slots = h.idle.slots.lock().await;
                Arc::downgrade(&slots[0].io._stream_guard)
            };
            for _ in 0..refresh_count {
                tokio::time::sleep(Duration::from_secs(4)).await;
                h.run(&key, &p, &q, &[]).await.unwrap();
            }
            let end = start + lifetime;
            tokio::time::sleep_until(end - Duration::from_millis(1)).await;
            assert_eq!(stream.strong_count(), 1);
            assert_eq!(Arc::strong_count(&key), 2);
            tokio::time::sleep_until(end).await;
            assert_eq!(stream.strong_count(), 0);
            assert_eq!(Arc::strong_count(&key), 1);
            assert_eq!(h.dials.get(), 1);
        } => {}
    }
}

#[tokio::test(start_paused = true)]
async fn idle_expiry_drops_stream_and_tunnel_without_lookup() {
    check_active_expiry(0, Duration::from_secs(5)).await;
}

#[tokio::test(start_paused = true)]
async fn absolute_expiry_drops_both_four_seconds_after_last_use() {
    check_active_expiry(14, Duration::from_secs(60)).await;
}

#[tokio::test(start_paused = true)]
async fn idle_and_absolute_age_are_independent() {
    let h = Harness::default();
    let key = Arc::new(1);
    let p = endpoint();
    let q = lookup("age.test.");
    let wire = reply(&q, "1.1", "", true);
    let chunks = [wire.as_slice(); 20];
    h.run(&key, &p, &q, &chunks).await.unwrap();
    tokio::time::advance(IDLE_LIMIT).await;
    h.run(&key, &p, &q, &chunks).await.unwrap();
    assert_eq!(h.dials.get(), 2);
    for i in 1..=15 {
        tokio::time::advance(Duration::from_secs(4)).await;
        h.run(&key, &p, &q, &chunks).await.unwrap();
        assert_eq!(h.dials.get(), if i == 15 { 3 } else { 2 });
    }
}

#[tokio::test]
async fn close_and_http_10_return_answers_without_pooling() {
    let key = Arc::new(1);
    let p = endpoint();
    let q = lookup("close.test.");
    for (version, fields, framed) in [
        (
            "1.1",
            "Connection: foo, ClOsE\r\nConnection: keep-alive\r\n",
            true,
        ),
        ("1.0", "Connection: keep-alive\r\n", true),
        ("1.1", "Connection: close\r\n", false),
        ("1.0", "", false),
    ] {
        let h = Harness::default();
        let wire = reply(&q, version, fields, framed);
        h.run(&key, &p, &q, &[&wire]).await.unwrap();
        assert!(h.idle.slots.lock().await.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn stale_retries_once_but_bad_framing_and_wrong_dns_do_not_retry() {
    let key = Arc::new(1);
    let p = endpoint();
    let q = lookup("retry.test.");
    let wire = reply(&q, "1.1", "", true);
    let h = Harness::default();
    h.run(&key, &p, &q, &[&wire]).await.unwrap();
    h.run(&key, &p, &q, &[&wire]).await.unwrap();
    assert_eq!(h.dials.get(), 2);
    assert!(h.run(&key, &p, &q, &[]).await.is_err());
    assert_eq!(h.dials.get(), 3);
    assert!(h.idle.slots.lock().await.is_empty());
    for bad in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxy".to_vec(),
        reply(&lookup("wrong.test."), "1.1", "", true),
    ] {
        let h = Harness::default();
        h.run(&key, &p, &q, &[&wire, &bad]).await.unwrap();
        assert!(h.run(&key, &p, &q, &[&wire]).await.is_err());
        assert_eq!(h.dials.get(), 1);
        assert!(h.idle.slots.lock().await.is_empty());
    }
}

struct RecordingDialer {
    tunnel: TorTunnel,
    dialed: std::sync::Mutex<Vec<(String, u16, StreamRoute)>>,
}

impl DohDialer for RecordingDialer {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        route: StreamRoute,
    ) -> Pin<Box<dyn Future<Output = Result<DataStream, DnsServerError>> + Send + 'a>> {
        self.dialed
            .lock()
            .unwrap()
            .push((host.to_owned(), port, route));
        let host = host.to_owned();
        Box::pin(async move {
            self.tunnel
                .connect_with_route(&host, port, route)
                .await
                .map_err(|error| DnsServerError::TorConnect(error.to_string()))
        })
    }
}

#[tokio::test]
async fn connect_through_tor_uses_client_route_with_exit_country_and_fails_closed() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let state_dir = std::env::temp_dir().join(format!("doh-route-{}", std::process::id()));
    let settings = arti_wrapper::Settings {
        exit_country: Some("DE".to_owned()),
        state_dir: Some(state_dir.clone()),
        ..Default::default()
    };
    let tunnel = TorTunnel::create_manual_with(settings).expect("manual tunnel");
    let dialer = RecordingDialer {
        tunnel: tunnel.clone(),
        dialed: std::sync::Mutex::new(Vec::new()),
    };
    let provider = DohProvider {
        ip: IpAddr::from([192, 0, 2, 7]),
        hostname: "dns.example".into(),
        path: "/dns-query".into(),
    };
    let err = match connect_through_tor(&dialer, &provider).await {
        Err(err) => err,
        Ok(_) => panic!("unbootstrapped tunnel cannot connect"),
    };
    assert!(matches!(err, DnsServerError::TorConnect(_)));
    let calls = dialer.dialed.lock().unwrap().clone();
    assert_eq!(
        *calls,
        vec![("192.0.2.7".to_owned(), 443, StreamRoute::Client)]
    );
    let client_prefs = format!("{:?}", tunnel.stream_prefs_for_route(calls[0].2));
    assert!(
        client_prefs.contains("country_code: Some(")
            && !client_prefs.contains("country_code: None"),
        "DoH client route must carry exit_country: {client_prefs}"
    );
    let internal_prefs = format!("{:?}", tunnel.stream_prefs_for_route(StreamRoute::Internal));
    assert!(
        internal_prefs.contains("country_code: None"),
        "internal route must allow any country: {internal_prefs}"
    );
    drop((dialer, tunnel));
    let _ = std::fs::remove_dir_all(state_dir);
}

#[derive(Default)]
struct PoolHarness {
    idle: Idle<Script, Arc<u8>>,
    dials: [std::cell::Cell<usize>; 2],
}

impl PoolHarness {
    async fn attempt(
        &self,
        index: usize,
        providers: &[DohProvider],
        key: &Arc<u8>,
        query: &DnsQuery,
        chunks: &[&[u8]],
    ) -> Result<ResolvedAnswer, DnsServerError> {
        pooled_exchange(
            &self.idle,
            key,
            &providers[index],
            query,
            Arc::ptr_eq,
            || {
                self.dials[index].set(self.dials[index].get() + 1);
                std::future::ready(if index == 0 {
                    Err(DnsServerError::TorConnect("fast failure".into()))
                } else {
                    Ok(Script {
                        _stream_guard: Arc::new(()),
                        reader: ChunkReader::new(chunks),
                        writes: Vec::new(),
                        pending: Vec::new(),
                    })
                })
            },
        )
        .await
    }
}

#[tokio::test(start_paused = true)]
async fn failed_provider_is_skipped_and_healthy_provider_connection_is_reused() {
    let providers = [
        DohProvider {
            ip: IpAddr::from([192, 0, 2, 10]),
            hostname: "dns0.example".into(),
            path: "/dns-query".into(),
        },
        DohProvider {
            ip: IpAddr::from([192, 0, 2, 11]),
            hostname: "dns1.example".into(),
            path: "/dns-query".into(),
        },
    ];
    let harness = PoolHarness::default();
    let health = ProviderHealth::default();
    let key = Arc::new(1);
    let query = lookup("reuse.test.");
    let wire = reply(&query, "1.1", "", true);
    // One reply for each of the four queries the second provider serves.
    let chunks = [wire.as_slice(); 4];

    let start = Instant::now();
    ordered_pool(&providers, &health, |index| {
        harness.attempt(index, &providers, &key, &query, &chunks)
    })
    .await
    .unwrap();
    assert_eq!(harness.dials[0].get(), 1);
    assert_eq!(harness.dials[1].get(), 1);
    assert_eq!(Instant::now() - start, Duration::ZERO);

    ordered_pool(&providers, &health, |index| {
        harness.attempt(index, &providers, &key, &query, &chunks)
    })
    .await
    .unwrap();
    assert_eq!(harness.dials[0].get(), 1);
    assert_eq!(harness.dials[1].get(), 1);
    assert_eq!(Instant::now() - start, Duration::ZERO);

    health.record_success(&providers[0]).await;
    ordered_pool(&providers, &health, |index| {
        harness.attempt(index, &providers, &key, &query, &chunks)
    })
    .await
    .unwrap();
    assert_eq!(harness.dials[0].get(), 2);
    assert_eq!(harness.dials[1].get(), 1);
    assert_eq!(Instant::now() - start, Duration::ZERO);

    // Provider 0's attempt against the shared pool must leave provider 1's
    // idle connection untouched: forcing provider 1 next reuses it.
    health.record_failure(&providers[0], Instant::now()).await;
    ordered_pool(&providers, &health, |index| {
        harness.attempt(index, &providers, &key, &query, &chunks)
    })
    .await
    .unwrap();
    assert_eq!(harness.dials[0].get(), 2);
    assert_eq!(harness.dials[1].get(), 1);
}
