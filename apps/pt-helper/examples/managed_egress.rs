//! CI harness: the real Android settings path driving a real managed PT child
//! through a fake loopback RFC 1929 upstream SOCKS5 proxy.
//!
//! Run: `cargo run --locked -p pt-helper --example managed_egress`
//!
//! No external network: the pre endpoint hands the fake proxy to the PT
//! child; CI asserts via exit code that both bridges CONNECT through it.

#[path = "../../../packages/android-ffi/src/jni/settings/main.rs"]
mod android_settings;

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;

/// Pre-generated obfs4 client certificate (same fixture as tests/egress.rs).
const OBFS4_CERT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAADTSFvsGKxNFPBcGdOCBSgpEtJInG9zCYZezBPVBuBWag";

/// RFC 1929 fixture credentials the fake proxy requires. Bare '%' and
/// percent-looking bytes (%41 %25 %2F) exercise URI userinfo escaping.
const TRAP_USER: &str = "egress-user%41";
const TRAP_PASS: &str = "egress-pass%25%2F%";

/// Controlled webtunnel URL hostname; never resolved locally.
const CONTROLLED_HOST: &str = "egress.invalid";

/// Upper bound on the harness; bootstrap must fail once both carriers land.
const OBSERVATION_TIMEOUT: Duration = Duration::from_secs(60);

fn main() -> anyhow::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--dns-control")) {
        use std::net::ToSocketAddrs;
        let _ = (CONTROLLED_HOST, 443).to_socket_addrs();
        return Ok(());
    }
    if std::env::var_os("TOR_PT_MANAGED_TRANSPORT_VER").is_some() {
        // Arti spawned this executable as a managed PT child.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(32)
            .enable_all()
            .build()
            .context("building Tokio runtime for pluggable-transport mode")?;
        return rt.block_on(lyrebird::run()).map_err(anyhow::Error::msg);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .context("building Tokio runtime for the parent role")?;
    rt.block_on(run_harness())
}

/// One authenticated CONNECT plus its 64 carrier bytes.
struct Observation {
    host: String,
    port: u16,
    payload: Vec<u8>,
}

async fn run_harness() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let proxy = spawn_fake_proxy().await;

    // Bridge lines mirroring the shipped Android config.
    let obfs4_port = free_loopback_port();
    let obfs4_bridge = bridge_line::BridgeLine::from_str(&format!(
        "obfs4 127.0.0.1:{obfs4_port} 2852538D49D7D73C1A6694FC492104983A9C4FA2 \
         cert={OBFS4_CERT} iat-mode=0"
    ))
    .context("obfs4 bridge line parses")?;
    let webtunnel_line = format!(
        "webtunnel 127.0.0.1:443 3352538D49D7D73C1A6694FC492104983A9C4FA2 \
         url=https://{CONTROLLED_HOST}/egress-path ver=0.0.3"
    );
    let webtunnel_bridge = bridge_line::BridgeLine::from_str(&webtunnel_line)
        .context("webtunnel bridge line parses")?;
    let state = tempfile::tempdir().context("create PT state dir")?;

    // The exact Android MAIN-engine settings, unchanged.
    let settings = android_settings::main_engine_settings(
        vec![obfs4_bridge.clone(), webtunnel_bridge.clone()],
        Some(std::env::current_exe().context("resolve current_exe as the host PT")?),
        state.path().to_path_buf(),
        None,
        2,
        Some(arti_wrapper::Socks5PreEndpoint::new(
            proxy.addr,
            Some((TRAP_USER.to_owned(), TRAP_PASS.to_owned())),
        )),
    );

    let tunnel = arti_wrapper::TorTunnel::create_unbootstrapped_with(settings)
        .context("create_unbootstrapped_with")?;

    // Drive bootstrap, warm-up and both bridge channels concurrently.
    let wait = tokio::spawn({
        let tunnel = tunnel.clone();
        async move {
            let _ = tokio::join!(
                biased;
                tunnel.wait_bootstrapped(),
                tunnel.warm_bridge(&obfs4_bridge),
                tunnel.warm_bridge(&webtunnel_bridge)
            );
        }
    });

    let deadline = tokio::time::Instant::now() + OBSERVATION_TIMEOUT;
    let (mut saw_obfs4, mut saw_webtunnel) = (false, false);
    while !(saw_obfs4 && saw_webtunnel) {
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for authenticated carrier CONNECTs");
        }
        for obs in proxy.drain() {
            saw_obfs4 |=
                obs.host == "127.0.0.1" && obs.port == obfs4_port && is_obfs4_carrier(&obs.payload);
            saw_webtunnel |=
                obs.host == CONTROLLED_HOST && obs.port == 443 && is_tls_client_hello(&obs.payload);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    wait.abort();
    let _ = wait.await;
    drop(tunnel);
    eprintln!("managed-egress handoff verified: obfs4 carrier + webtunnel ClientHello observed");
    Ok(())
}

fn free_loopback_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .expect("reserve obfs4 bridge port")
        .local_addr()
        .expect("bridge port")
        .port()
}

/// Observe the first carrier bytes, not handshake completion.
fn is_obfs4_carrier(payload: &[u8]) -> bool {
    payload.len() >= 64 && !payload.iter().all(|b| *b == 0)
}

/// Minimal TLS check: record type 22 with a ClientHello inside.
fn is_tls_client_hello(payload: &[u8]) -> bool {
    payload.len() >= 6 && payload[0] == 0x16 && payload[5] == 0x01
}

struct FakeProxy {
    addr: SocketAddr,
    observations: Arc<Mutex<Vec<Observation>>>,
}

impl FakeProxy {
    fn drain(&self) -> Vec<Observation> {
        std::mem::take(&mut self.observations.lock().expect("proxy log"))
    }
}

/// Loopback SOCKS5 proxy requiring RFC 1929 auth, then reading carrier bytes.
async fn spawn_fake_proxy() -> FakeProxy {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind fake proxy");
    let addr = listener.local_addr().expect("proxy addr");
    let observations = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&observations);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let log = Arc::clone(&log);
            tokio::spawn(serve_connection(stream, log));
        }
    });
    FakeProxy { addr, observations }
}

async fn serve_connection(stream: tokio::net::TcpStream, log: Arc<Mutex<Vec<Observation>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut reader, mut writer) = stream.into_split();
    // Greeting: accept only the RFC 1929 username/password method.
    let mut head = [0u8; 2];
    if reader.read_exact(&mut head).await.is_err() || head[0] != 5 || head[1] == 0 {
        return;
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    if reader.read_exact(&mut methods).await.is_err()
        || methods.contains(&0)
        || !methods.contains(&2)
    {
        let _ = writer.write_all(&[5, 0xFF]).await;
        return;
    }
    let _ = writer.write_all(&[5, 2]).await;
    // RFC 1929 frame; fixture credentials only.
    let mut frame = [0u8; 2];
    let mut creds = Vec::new();
    if reader.read_exact(&mut frame).await.is_err() || frame[0] != 1 {
        return;
    }
    creds.resize(usize::from(frame[1]) + 1, 0);
    if reader.read_exact(&mut creds).await.is_err() {
        return;
    }
    let pass_len = creds.pop().unwrap_or(0);
    if creds.as_slice() != TRAP_USER.as_bytes() || pass_len as usize != TRAP_PASS.len() {
        let _ = writer.write_all(&[1, 1]).await;
        return;
    }
    let mut pass = vec![0u8; pass_len as usize];
    if reader.read_exact(&mut pass).await.is_err() || pass != TRAP_PASS.as_bytes() {
        let _ = writer.write_all(&[1, 1]).await;
        return;
    }
    let _ = writer.write_all(&[1, 0]).await;
    // CONNECT: VER CMD RSV ATYP.
    let mut req = [0u8; 4];
    if reader.read_exact(&mut req).await.is_err() || req[..3] != [5, 1, 0] {
        return;
    }
    let (host, port) = match req[3] {
        1 => {
            let mut ip = [0u8; 6];
            if reader.read_exact(&mut ip).await.is_err() {
                return;
            }
            (
                format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                u16::from_be_bytes([ip[4], ip[5]]),
            )
        }
        3 => {
            let mut len = [0u8; 1];
            if reader.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut host = vec![0u8; usize::from(len[0])];
            if reader.read_exact(&mut host).await.is_err() {
                return;
            }
            let mut port = [0u8; 2];
            if reader.read_exact(&mut port).await.is_err() {
                return;
            }
            (
                String::from_utf8_lossy(&host).into_owned(),
                u16::from_be_bytes(port),
            )
        }
        4 => {
            let mut ip = [0u8; 18];
            if reader.read_exact(&mut ip).await.is_err() {
                return;
            }
            ("[ipv6]".to_owned(), u16::from_be_bytes([ip[16], ip[17]]))
        }
        _ => return,
    };
    // Success reply, then a bounded 64-byte carrier read.
    let _ = writer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let mut payload = vec![0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut payload)).await;
    let payload = match read {
        Ok(Ok(_)) => payload,
        _ => Vec::new(),
    };
    log.lock().expect("proxy log").push(Observation {
        host,
        port,
        payload,
    });
}
