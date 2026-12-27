//! Cross-process engine-slot isolation regression.

use std::process::Command;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Child role spec: `state|ready|release|user|pass|pct`. Credentials and
/// paths are never logged; on failure only the child's test output is dumped.
const CHILD_ENV: &str = "ENGINE_ISOLATION_CHILD_SPEC";

const READY_WAIT: Duration = Duration::from_secs(120);
const EXIT_WAIT: Duration = Duration::from_secs(90);
/// Bounded observation window for the auth+CONNECT through the fake proxy.
const OBSERVE_WAIT: Duration = Duration::from_secs(60);

/// Kills the child on drop so a failing assertion cannot leak a process.
struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Kill the child first (if needed), then read captured output. Reading
/// while the process is alive would block on the pipe until EOF.
fn child_output(child: &mut ChildGuard) -> String {
    use std::io::Read;
    if child.0.try_wait().expect("poll child").is_none() {
        let _ = child.0.kill();
        let _ = child.0.wait();
    }
    let mut out = String::new();
    if let Some(mut s) = child.0.stdout.take() {
        let _ = s.read_to_string(&mut out);
    }
    if let Some(mut s) = child.0.stderr.take() {
        let _ = s.read_to_string(&mut out);
    }
    out
}

fn wait_for_file(path: &std::path::Path, deadline: Duration) -> bool {
    let start = Instant::now();
    while !path.exists() {
        if start.elapsed() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

fn wait_for_exit(child: &mut ChildGuard, deadline: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().expect("poll child") {
            return Some(status);
        }
        if start.elapsed() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// TS-ISO regression: two child engine processes must be mutually inert.
#[test]
fn killing_one_child_engine_leaves_the_other_alive() {
    use std::io::Write;

    // `--exact` filters on the full module path; build it from this module's
    // own path so a future module rename cannot silently break the harness.
    let child_test = format!(
        "{}::isolation_child_helper_must_noop_without_env",
        module_path!()
            .split_once("::")
            .map(|(_, rest)| rest)
            .unwrap_or(module_path!())
    );

    let base = std::env::temp_dir().join(format!(
        "engine-isolation-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&base).expect("mkdir base");

    let role = |tag: &str, user: &str, pass: &str, pct: u8| {
        let state = base.join(tag);
        std::fs::create_dir_all(&state).expect("mkdir state dir");
        let (ready, release) = (state.join("ready"), state.join("release"));
        let spec = format!(
            "{}|{}|{}|{}|{}|{}",
            state.display(),
            ready.display(),
            release.display(),
            user,
            pass,
            pct
        );
        (ready, release, spec)
    };
    let (a_ready, _a_release, a_spec) = role("a", "child-a-user", "child-a-pass", 10);
    let (b_ready, b_release, b_spec) = role("b", "child-b-user", "child-b-pass", 20);

    let spawn = |spec: &str| {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &child_test, "--test-threads", "1"])
            .env(CHILD_ENV, spec)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn child engine process")
    };
    let mut child_a = ChildGuard(spawn(&a_spec));
    let mut child_b = ChildGuard(spawn(&b_spec));

    assert!(
        wait_for_file(&a_ready, READY_WAIT),
        "child A never signalled ready; output:\n{}",
        child_output(&mut child_a)
    );
    assert!(
        wait_for_file(&b_ready, READY_WAIT),
        "child B never signalled ready; output:\n{}",
        child_output(&mut child_b)
    );

    child_a.0.kill().expect("kill child A");
    let a_status = wait_for_exit(&mut child_a, EXIT_WAIT).expect("child A did not die after kill");
    assert!(
        !a_status.success(),
        "killed child A must report an abnormal exit, got {a_status:?}"
    );

    // Recheck B after A has fully exited: it must still be parked.
    let still_alive_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < still_alive_deadline {
        assert!(
            child_b.0.try_wait().expect("poll child B").is_none(),
            "child B died when child A was killed; output:\n{}",
            child_output(&mut child_b)
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    std::fs::File::create(&b_release)
        .and_then(|mut f| f.write_all(b""))
        .expect("write child B release marker");
    let b_status =
        wait_for_exit(&mut child_b, EXIT_WAIT).expect("child B never finished after release");
    assert!(
        b_status.success(),
        "surviving child B failed: {b_status:?}; output:\n{}",
        child_output(&mut child_b)
    );

    let _ = std::fs::remove_dir_all(&base);
}

/// Helper role. A no-op unless [`CHILD_ENV`] is set, so the plain (non-child)
/// `--exact` invocation in the parent process skips it instantly.
#[tokio::test]
async fn isolation_child_helper_must_noop_without_env() {
    use arti_wrapper::Settings;
    use arti_wrapper::Socks5PreEndpoint;
    use arti_wrapper::TorTunnel;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    let Some(spec) = std::env::var(CHILD_ENV).ok() else {
        return;
    };
    let parts: Vec<String> = spec.split('|').map(str::to_owned).collect();
    let [state, ready, release, user, pass, pct]: [String; 6] =
        parts.try_into().expect("6-field spec");
    let pct: u8 = pct.parse().expect("status pct");
    let (state, ready, release) = (
        std::path::PathBuf::from(state),
        std::path::PathBuf::from(ready),
        std::path::PathBuf::from(release),
    );
    let _ = std::fs::create_dir_all(&state);
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Ephemeral loopback ports: the authenticated fake SOCKS5 proxy (the
    // tunnel's pre route) and the trap (the bridge target it relays to).
    let socks = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake socks");
    let trap = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
    let socks_addr = socks.local_addr().expect("socks addr");
    let trap_addr = trap.local_addr().expect("trap addr");

    let creds = (user, pass);
    let trap_dials = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    // Fired once: an authenticated exchange whose CONNECT named the exact
    // trap address/port and was relayed there. Readiness is this fact.
    let (observed_tx, mut observed_rx) = mpsc::channel::<()>(1);

    let stop = tokio_util::sync::CancellationToken::new();
    let stop_socks = stop.clone();
    let mut tasks = tokio::task::JoinSet::new();

    let trap_accept = trap;
    let dials = trap_dials.clone();
    tasks.spawn(async move {
        // Trap target: count every dial, then drop the stream so the relay
        // (and any bootstrap attempt riding it) fails promptly.
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                accepted = trap_accept.accept() => {
                    if let Ok((stream, _)) = accepted {
                        dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        drop(stream);
                    }
                }
            }
        }
    });
    let (user_c, pass_c) = (creds.0.clone(), creds.1.clone());
    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = stop_socks.cancelled() => break,
                accepted = socks.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let handler = serve_socks(
                        stream,
                        user_c.clone(),
                        pass_c.clone(),
                        trap_addr,
                        observed_tx.clone(),
                    );
                    tokio::spawn(async move {
                        // A hung client must not pin a handler forever.
                        let _ = tokio::time::timeout(Duration::from_secs(15), handler).await;
                    });
                }
            }
        }
    });

    let bridge: super::BridgeLine = format!("{trap_addr} AAAA0000AAAA0000AAAA0000AAAA0000AAAA0000")
        .parse()
        .expect("trap bridge line parses");
    let settings = Settings {
        state_dir: Some(state.clone()),
        pre_endpoint: Some(Socks5PreEndpoint::new(socks_addr, Some(creds))),
        bridges: vec![bridge],
        ..Default::default()
    };
    let tunnel = TorTunnel::create_unbootstrapped_with(settings)
        .expect("child tunnel construction is synchronous and does no I/O");

    // Real process-local slots: this child's distinct status, the current
    // tunnel slot, and the watchdog link primed with a network-change event.
    super::set_final_status(super::EngineStatus::Starting(pct));
    super::set_current_tunnel(Some(tunnel.clone()));
    let watchdog_link = super::watchdog::register();
    super::watchdog::notify(1);

    // Drive the real bootstrap concurrently with the fake proxy; the trap
    // guarantees it cannot complete, so cancelling the wait afterwards is
    // safe (the tunnel is owned outside the future).
    let bootstrap_tunnel = tunnel.clone();
    let bootstrap = tokio::spawn(async move {
        let _ = bootstrap_tunnel.wait_bootstrapped().await;
    });

    // Readiness: an authenticated CONNECT relayed all the way to the trap.
    let observed = tokio::time::timeout(OBSERVE_WAIT, observed_rx.recv()).await;
    bootstrap.abort();
    let _ = bootstrap.await;
    observed
        .expect("observe window expired")
        .expect("event channel closed");
    assert!(
        trap_dials.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the CONNECT must have reached the trap listener"
    );

    std::fs::File::create(&ready).expect("write ready marker");

    // Park until the parent releases us — which only happens after the
    // sibling was killed. A sibling's death must not wake, fail or disturb
    // this process while parked, and our slots must be intact afterwards.
    let parked = Instant::now();
    while !release.exists() {
        assert!(
            parked.elapsed() < Duration::from_secs(120),
            "child: no release marker arrived"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        *crate::get_status()
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        super::EngineStatus::Starting(pct),
        "status slot must still hold this child's own distinct status"
    );
    assert_eq!(
        super::watchdog::take_pending(&watchdog_link),
        super::watchdog::PENDING_NETWORK_CHANGED,
        "the network-change event must still be pending in this child's link"
    );
    assert!(
        super::watchdog::health().is_some(),
        "the watchdog link must still be registered"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    super::set_current_tunnel(None);
    super::set_final_status(super::EngineStatus::Off);
    drop(tunnel);
    let _ = std::fs::remove_dir_all(&state);
}

/// One authenticated SOCKS5 session. Signals `observed` only after a
/// successful RFC 1929 auth AND a CONNECT naming exactly `trap_addr` (IPv4
/// only) relayed to the trap listener. Wrong credentials or any other
/// destination fail the exchange immediately.
async fn serve_socks(
    mut stream: TcpStream,
    user: String,
    pass: String,
    trap_addr: std::net::SocketAddr,
    observed: tokio::sync::mpsc::Sender<()>,
) -> Option<()> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.ok()?;
    if head[0] != 5 {
        return None;
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await.ok()?;
    if !methods.contains(&2) {
        let _ = stream.write_all(&[5, 255]).await;
        return None;
    }
    let _ = stream.write_all(&[5, 2]).await;
    let mut uhead = [0u8; 2];
    stream.read_exact(&mut uhead).await.ok()?;
    if uhead[0] != 1 {
        return None;
    }
    let mut uname = vec![0u8; usize::from(uhead[1])];
    stream.read_exact(&mut uname).await.ok()?;
    let plen = stream.read_u8().await.ok()?;
    let mut passwd = vec![0u8; usize::from(plen)];
    stream.read_exact(&mut passwd).await.ok()?;
    if uname != user.as_bytes() || passwd != pass.as_bytes() {
        let _ = stream.write_all(&[1, 1]).await;
        return None;
    }
    let _ = stream.write_all(&[1, 0]).await;
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await.ok()?;
    // CONNECT only, IPv4 only, and only to the exact trap endpoint: never
    // dial an arbitrary client-requested address.
    if req[0] != 5 || req[1] != 1 || req[3] != 1 {
        return None;
    }
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).await.ok()?;
    let std::net::IpAddr::V4(trap_ip) = trap_addr.ip() else {
        return None;
    };
    if rest[0..4] != trap_ip.octets() || u16::from_be_bytes([rest[4], rest[5]]) != trap_addr.port()
    {
        return None;
    }
    let mut upstream = TcpStream::connect(trap_addr).await.ok()?;
    let _ = stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
    // Relay both ways; the trap drops its side, which ends the session.
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    let _ = observed.send(()).await;
    Some(())
}
