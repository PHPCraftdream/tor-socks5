//! H9: pre-login handshake failures are rate-limited at WARN.

use super::*;
use crate::server::handlers::{
    ConnectionTracking, HandlerTasks, HandshakeWarningGate, HANDSHAKE_WARN_INTERVAL,
};
use crate::server::{ConnHealthCounters, Egress, TorEgress};
use std::sync::atomic::AtomicU64;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

#[tokio::test(start_paused = true)]
async fn handshake_warning_gate_suppresses_burst_and_reports_count() {
    let gate = HandshakeWarningGate::new();
    let t0 = tokio::time::Instant::now();
    assert_eq!(gate.record(t0), Some(0));
    for _ in 0..999 {
        assert_eq!(gate.record(t0 + Duration::from_millis(1)), None);
    }
    assert_eq!(
        gate.record(t0 + HANDSHAKE_WARN_INTERVAL),
        Some(999),
        "the next warning carries what the burst suppressed"
    );
    assert_eq!(
        gate.record(t0 + HANDSHAKE_WARN_INTERVAL * 2),
        Some(0),
        "the counter is reset by a warning"
    );
}

/// Unique conn_id base: isolates this test's records in the process-global
/// capture from other tests running in parallel.
const FIRST_CONN_ID: u64 = 1_000_000_000;
const CONNECTIONS: u64 = 1000;

#[derive(Clone, Default)]
struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn field_u64(line: &str, key: &str) -> Option<u64> {
    let rest = line.split(key).nth(1)?;
    rest.chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()
}

/// 1000 invalid (TLS-like) handshakes through the real accept loop: bounded
/// WARN records, peer and reason present, no unthrottled per-connection WARN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prelogin_handshake_failures_are_rate_limited_in_accept_loop() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let capture = Capture::default();
    // A thread-local `set_default` does not reach the accept loop or handler
    // tasks running on tokio worker threads, so the capture is installed
    // globally; assertions below are scoped to this test's conn_id range.
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt::Subscriber::builder()
            .with_ansi(false)
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::WARN)
            .finish(),
    )
    .expect("no other global tracing subscriber in this test binary");
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings {
        bridges: vec!["192.0.2.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01"
            .parse()
            .unwrap()],
        state_dir: Some(dir.path().join("global")),
        ..Default::default()
    };
    let handle = TorHandle::new(TorTunnel::create_unbootstrapped_with(settings).unwrap());
    let handlers = Arc::new(HandlerTasks::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let permits = Arc::new(tokio::sync::Semaphore::new(64));
    let counters = ConnHealthCounters::default();
    let accept = tokio::spawn(handlers.clone().accept_loop_tracked(
        listener,
        Arc::new(Egress::Tor(TorEgress {
            handle,
            global_pre: None,
            global_post: None,
            dns_enabled: false,
            registry: None,
            pools: Arc::new(arti_wrapper::PostPools::new()),
        })),
        None,
        permits,
        ConnectionTracking {
            conn_health: counters.clone(),
            next_conn_id: Arc::new(AtomicU64::new(FIRST_CONN_ID)),
        },
        Default::default(),
    ));
    let start = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(120), async {
        for n in 1..=CONNECTIONS {
            let mut client = TcpStream::connect(address).await.unwrap();
            // TLS ClientHello-ish garbage: fails the SOCKS5 greeting with
            // ServerError::Protocol (a pre-login handshake failure).
            client
                .write_all(&[0x16, 0x03, 0x01, 0x00, 0x2a])
                .await
                .unwrap();
            drop(client);
            loop {
                let snap = counters.snapshot();
                if snap.started >= n
                    && snap.pending == 0
                    && snap.client_errors + snap.tor_errors + snap.other_errors >= n
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
    })
    .await
    .expect("1000 rejected handshakes must finish in time");
    let elapsed = start.elapsed();
    accept.abort();
    assert!(accept.await.unwrap_err().is_cancelled());
    handlers.shutdown().await.unwrap();

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let ours: Vec<&str> = log
        .lines()
        .filter(|line| {
            field_u64(line, "conn_id=")
                .is_some_and(|id| (FIRST_CONN_ID..FIRST_CONN_ID + CONNECTIONS).contains(&id))
        })
        .collect();
    let warns: Vec<&str> = ours
        .iter()
        .copied()
        .filter(|line| line.contains("WARN") && line.contains("connection handshake rejected"))
        .collect();
    assert!(!warns.is_empty(), "at least one bounded warning is due");
    // One warning per interval: what was suppressed is reported by the next
    // one, which the gate test covers with controlled time.
    assert!(
        warns.len() as u64 <= elapsed.as_secs() / HANDSHAKE_WARN_INTERVAL.as_secs() + 1,
        "{} warnings in {elapsed:?} exceed the rate limit",
        warns.len()
    );
    for line in &warns {
        assert!(line.contains("peer=127.0.0.1"), "{line}");
        assert!(line.contains("reason=\"prelogin_handshake\""), "{line}");
        assert!(field_u64(line, "suppressed=").is_some(), "{line}");
    }
    assert!(
        !ours
            .iter()
            .any(|line| line.contains("connection finished with error")),
        "pre-login failures must not keep the unthrottled WARN"
    );
}
