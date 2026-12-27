//! CI integration tests for `pt-helper` as a real managed pluggable-transport
//! child process over the PT-spec stdio control channel and a loopback
//! upstream SOCKS5 proxy.
//!
//! Each test spawns the built binary (`CARGO_BIN_EXE_pt-helper`) with the
//! environment arti's `tor-ptmgr` sets plus `TOR_PT_PROXY`, and parses the
//! control channel (`VERSION`, `PROXY DONE`, `CMETHOD`, `CMETHODS DONE`).
//!
//! Bridge targets are loopback ports watched by a nonblocking "direct trap";
//! the upstream proxy is an authenticated loopback SOCKS5 trap that records
//! every CONNECT and refuses it, so no handshake can complete and no real
//! egress happens. Invariants:
//!
//! * `obfs4` and `webtunnel` register as CMETHOD `socks5` listeners;
//! * a parent CONNECT carrying transport arguments in RFC 1929 credentials
//!   (PT-spec §3.5) produces an authenticated upstream CONNECT whose target
//!   is the transport's own bridge line (obfs4 bridge is an IP, webtunnel's
//!   is a URL host);
//! * the PT never dials the bridge directly: the direct trap stays silent
//!   with a live, a refusing, and a dead upstream alike;
//! * an unusable `TOR_PT_PROXY` is refused (`PROXY-ERROR`), never bypassed.
//!
//! Std-only on purpose: `pt-helper` has no dev-dependencies, and the harness
//! is the PT parent role — `std::process`, `std::net` and threads suffice.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTROL_CHANNEL_TIMEOUT: Duration = Duration::from_secs(30);

/// Pre-generated obfs4 client certificate (ptrs-gesher-obfs4 dev key): parses
/// into a non-zero client public key, all the builder needs before dialing.
const OBFS4_CERT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAADTSFvsGKxNFPBcGdOCBSgpEtJInG9zCYZezBPVBuBWag";

/// Upstream-trap credentials (fixture-only bytes).
const TRAP_USER: &str = "egress-user";
const TRAP_PASS: &str = "egress-pass";

const AUTH_OK: u8 = 0;
const AUTH_FAIL: u8 = 1;
const GENERAL_FAILURE_REP: u8 = 0x01;

// ---------------------------------------------------------------- traps ----

#[derive(Default)]
struct TrapLog {
    /// CONNECTs that passed RFC 1929 auth: `(host, port)`.
    connects: Vec<(String, u16)>,
    /// RFC 1929 attempts rejected by credentials.
    auth_failures: usize,
}

struct UpstreamTrap {
    port: u16,
    log: Arc<Mutex<TrapLog>>,
    stopping: Arc<AtomicBool>,
    accept_handle: Option<JoinHandle<()>>,
    conn_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl UpstreamTrap {
    fn spawn(refuse_auth: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind upstream trap");
        let port = listener.local_addr().expect("trap local addr").port();
        listener
            .set_nonblocking(true)
            .expect("trap listener nonblocking");
        let log = Arc::new(Mutex::new(TrapLog::default()));
        let conn_handles = Arc::new(Mutex::new(Vec::new()));
        let stopping = Arc::new(AtomicBool::new(false));
        let accept_log = Arc::clone(&log);
        let accept_conns = Arc::clone(&conn_handles);
        let accept_stopping = Arc::clone(&stopping);
        let accept_handle = thread::spawn(move || loop {
            if accept_stopping.load(Ordering::SeqCst) {
                return;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_nonblocking(false)
                        .expect("restore blocking mode on accepted stream");
                    let log = Arc::clone(&accept_log);
                    let handle =
                        thread::spawn(move || serve_upstream(&mut stream, refuse_auth, &log));
                    accept_conns.lock().expect("trap conns").push(handle);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2))
                }
                Err(_) => return,
            }
        });
        Self {
            port,
            log,
            stopping,
            accept_handle: Some(accept_handle),
            conn_handles,
        }
    }

    fn connects(&self) -> Vec<(String, u16)> {
        self.log.lock().expect("trap log").connects.clone()
    }

    fn auth_failures(&self) -> usize {
        self.log.lock().expect("trap log").auth_failures
    }
}

impl Drop for UpstreamTrap {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.join();
        }
        let mut conns = self.conn_handles.lock().expect("trap conns");
        for handle in conns.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Serve one upstream-trap connection: greeting, RFC 1929 auth, one recorded
/// CONNECT — then refused with REP 0x01.
fn serve_upstream(stream: &mut TcpStream, refuse_auth: bool, log: &Arc<Mutex<TrapLog>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut head = [0u8; 2];
    if stream.read_exact(&mut head).is_err() {
        return;
    }
    let (ver, count) = (head[0], usize::from(head[1]));
    if ver != 5 {
        return;
    }
    let mut methods = vec![0u8; count];
    if stream.read_exact(&mut methods).is_err() {
        return;
    }
    if !methods.contains(&2) {
        let _ = stream.write_all(&[5, 0xFF]);
        return;
    }
    let _ = stream.write_all(&[5, 2]);

    // RFC 1929: read the full frame, then decide.
    let mut frame = [0u8; 2];
    if stream.read_exact(&mut frame).is_err() {
        return;
    }
    let mut user = vec![0u8; usize::from(frame[1])];
    if stream.read_exact(&mut user).is_err() {
        return;
    }
    let mut plen = [0u8; 1];
    if stream.read_exact(&mut plen).is_err() {
        return;
    }
    let mut pass = vec![0u8; usize::from(plen[0])];
    if stream.read_exact(&mut pass).is_err() {
        return;
    }
    let ok = !refuse_auth && user == TRAP_USER.as_bytes() && pass == TRAP_PASS.as_bytes();
    log.lock().expect("trap log").auth_failures += usize::from(!ok);
    let _ = stream.write_all(&[1, if ok { AUTH_OK } else { AUTH_FAIL }]);
    if !ok {
        return;
    }

    // CONNECT: VER CMD RSV ATYP ADDR PORT — record the target verbatim.
    let mut req = [0u8; 4];
    if stream.read_exact(&mut req).is_err() {
        return;
    }
    assert_eq!(
        &req[0..3],
        &[5, 1, 0],
        "upstream CONNECT must be VER 5, CMD CONNECT, RSV 0"
    );
    let (host, port) = match req[3] {
        1 => {
            let mut ip = [0u8; 6];
            if stream.read_exact(&mut ip).is_err() {
                return;
            }
            (
                format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                u16::from_be_bytes([ip[4], ip[5]]),
            )
        }
        3 => {
            let mut len = [0u8; 1];
            if stream.read_exact(&mut len).is_err() {
                return;
            }
            let mut host = vec![0u8; usize::from(len[0])];
            if stream.read_exact(&mut host).is_err() {
                return;
            }
            let mut port = [0u8; 2];
            if stream.read_exact(&mut port).is_err() {
                return;
            }
            (
                String::from_utf8_lossy(&host).into_owned(),
                u16::from_be_bytes(port),
            )
        }
        4 => {
            let mut ip = [0u8; 18];
            if stream.read_exact(&mut ip).is_err() {
                return;
            }
            ("[ipv6]".to_owned(), u16::from_be_bytes([ip[16], ip[17]]))
        }
        _ => return,
    };
    log.lock().expect("trap log").connects.push((host, port));
    let _ = stream.write_all(&[5, GENERAL_FAILURE_REP, 0, 0x01, 0, 0, 0, 0, 0, 0]);
}

/// Nonblocking plain TCP listener standing in for the bridge endpoint: any
/// accepted connection means the PT bypassed the configured upstream proxy.
struct DirectTrap {
    listener: TcpListener,
    accepted: usize,
}

impl DirectTrap {
    fn spawn() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind direct trap");
        listener
            .set_nonblocking(true)
            .expect("direct trap nonblocking");
        Self {
            listener,
            accepted: 0,
        }
    }

    /// Drain every pending accept; returns the count of direct dials observed
    /// so far. WouldBlock (nothing pending) is the healthy outcome.
    fn count(&mut self) -> usize {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    drop(stream);
                    self.accepted += 1;
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        self.accepted
    }
}

// --------------------------------------------------------------- helper ----

struct Helper {
    child: Child,
    lines: Receiver<String>,
    state_dir: PathBuf,
}

impl Helper {
    /// Spawn the packaged helper in managed-PT mode; `proxy_uri` is the
    /// `TOR_PT_PROXY` value (`None` = unset).
    fn spawn(name: &str, proxy_uri: Option<String>) -> Helper {
        let state_dir = std::env::temp_dir().join(format!(
            "tor-socks5-pt-egress-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&state_dir).expect("create PT state dir");

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pt-helper"));
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::piped());
        for var in [
            "TOR_PT_MANAGED_TRANSPORT_VER",
            "TOR_PT_CLIENT_TRANSPORTS",
            "TOR_PT_SERVER_TRANSPORTS",
            "TOR_PT_STATE_LOCATION",
            "TOR_PT_PROXY",
            "TOR_PT_EXIT_ON_STDIN_CLOSE",
            "LYREBIRD_PROXY_AUTH",
        ] {
            cmd.env_remove(var);
        }
        cmd.env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
            .env("TOR_PT_CLIENT_TRANSPORTS", "obfs4,webtunnel")
            .env("TOR_PT_STATE_LOCATION", &state_dir)
            .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1");
        if let Some(uri) = proxy_uri {
            cmd.env("TOR_PT_PROXY", uri);
        }

        let mut child = cmd.spawn().expect("spawn pt-helper");
        let stdout = child.stdout.take().expect("helper stdout");
        let (tx, rx) = channel();
        thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match std::io::BufRead::read_line(&mut reader, &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if tx.send(line.trim_end().to_owned()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        // Drain stderr so the helper can never block on a full pipe.
        let stderr = child.stderr.take().expect("helper stderr");
        thread::spawn(move || {
            let mut sink = [0u8; 4096];
            let mut stderr = stderr;
            while let Ok(n) = stderr.read(&mut sink) {
                if n == 0 {
                    break;
                }
            }
        });
        Self {
            child,
            lines: rx,
            state_dir,
        }
    }

    /// Read the control channel up to `CMETHODS DONE`.
    fn control_channel(&self) -> Vec<String> {
        let started = SystemTime::now();
        let mut lines = Vec::new();
        loop {
            let elapsed = started
                .elapsed()
                .expect("clock")
                .min(CONTROL_CHANNEL_TIMEOUT);
            let left = CONTROL_CHANNEL_TIMEOUT - elapsed;
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let done = line == "CMETHODS DONE";
                    lines.push(line);
                    if done {
                        return lines;
                    }
                }
                Err(RecvTimeoutError::Timeout) => panic!("control channel timed out"),
                Err(RecvTimeoutError::Disconnected) => {
                    panic!(
                        "helper exited before CMETHODS DONE ({} lines seen)",
                        lines.len()
                    )
                }
            }
        }
    }

    /// Map transport name -> CMETHOD SOCKS listen port from the control lines.
    fn cmethod_ports(lines: &[String]) -> HashMap<String, u16> {
        let mut ports = HashMap::new();
        for line in lines {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("CMETHOD") {
                let transport = parts.next().expect("CMETHOD transport");
                let proto = parts.next().expect("CMETHOD proto");
                assert_eq!(proto, "socks5");
                let addr = parts.next().expect("CMETHOD addr");
                let port = addr
                    .rsplit_once(':')
                    .expect("CMETHOD addr has a port")
                    .1
                    .parse()
                    .expect("CMETHOD port");
                ports.insert(transport.to_owned(), port);
            }
        }
        ports
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state_dir);
    }
}

// ---------------------------------------------------------------- drive ----

/// Play the PT parent toward one CMETHOD port: password auth carrying the
/// transport arguments, then CONNECT to 127.0.0.1 as IPv4 (ATYP 1) —
/// obfs4's cached lyrebird only accepts an IP target, and webtunnel dials
/// its URL host regardless of what the parent targets. Returns the reply's
/// REP code; the upstream trap refuses, so it is non-zero.
fn drive_cmethod(port: u16, arguments: &str, target_port: u16) -> u8 {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect to CMETHOD port");
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    s.write_all(&[5, 1, 2]).expect("greeting write");
    let mut greeting = [0u8; 2];
    s.read_exact(&mut greeting).expect("greeting read");
    assert_eq!(&greeting, &[5, 2], "parent auth method selection");

    // RFC 1929: username carries the arguments; the password is the lone-NUL
    // "uname only" marker: plen=1, passwd=[0x00] — the [1, 0] frame bytes.
    let args = arguments.as_bytes();
    let mut auth = vec![1u8, args.len() as u8];
    auth.extend_from_slice(args);
    auth.extend_from_slice(&[1, 0]);
    s.write_all(&auth).expect("parent auth write");
    let mut auth_reply = [0u8; 2];
    s.read_exact(&mut auth_reply).expect("parent auth read");
    assert_eq!(auth_reply[0], 1, "RFC 1929 version from CMETHOD port");
    assert_eq!(auth_reply[1], 0, "CMETHOD port accepted PT arguments");

    let mut request = vec![5u8, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&request).expect("parent CONNECT write");

    let mut reply = [0u8; 4];
    s.read_exact(&mut reply).expect("parent CONNECT reply");
    assert_eq!(reply[0], 5, "SOCKS5 reply version from CMETHOD port");
    let bound = match reply[3] {
        1 => 6,
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).expect("reply domain length");
            usize::from(len[0]) + 2
        }
        4 => 18,
        other => panic!("unexpected reply ATYP {other}"),
    };
    let mut rest = vec![0u8; bound];
    s.read_exact(&mut rest).expect("reply bound address");
    reply[1]
}

/// Control channel is well-formed: version, proxy accepted, both transports
/// registered, no per-transport error.
fn assert_control_channel(lines: &[String]) {
    assert_eq!(lines.first().map(String::as_str), Some("VERSION 1"));
    assert!(
        lines.iter().any(|l| l == "PROXY DONE"),
        "missing PROXY DONE"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("CMETHOD-ERROR")),
        "unexpected CMETHOD-ERROR"
    );
    let ports = Helper::cmethod_ports(lines);
    assert!(ports.contains_key("obfs4"), "no obfs4 CMETHOD");
    assert!(ports.contains_key("webtunnel"), "no webtunnel CMETHOD");
}

fn obfs4_arguments() -> String {
    format!("cert={OBFS4_CERT};iat-mode=0")
}

fn webtunnel_arguments(direct_port: u16) -> String {
    format!("url=https://localhost:{direct_port}/egress-path;ver=0.0.3")
}

/// Drive one transport through its CMETHOD port and assert, for that
/// transport individually: failure reply from the parent, exactly one
/// authenticated upstream CONNECT to that transport's own bridge target
/// (obfs4: bridge IP; webtunnel: its URL host), and no direct dial.
fn assert_transport_egress(
    cmethod_port: u16,
    arguments: &str,
    transport: &str,
    direct: &mut DirectTrap,
    trap: &UpstreamTrap,
) {
    let rep = drive_cmethod(
        cmethod_port,
        arguments,
        direct.listener.local_addr().expect("direct port").port(),
    );
    assert_ne!(rep, 0, "{transport}: CONNECT must not report success");

    let connects = trap.connects();
    // obfs4's bridge line is an IP; webtunnel dials its URL host.
    let expected_host = if transport == "obfs4" {
        "127.0.0.1"
    } else {
        "localhost"
    };
    let expected = (
        String::from(expected_host),
        direct.listener.local_addr().expect("direct port").port(),
    );
    let mine: Vec<_> = connects.iter().filter(|c| *c == &expected).collect();
    assert_eq!(
        mine.len(),
        1,
        "{transport}: no authenticated upstream CONNECT"
    );
    assert_eq!(
        trap.auth_failures(),
        0,
        "{transport}: upstream auth must pass"
    );
    assert_eq!(
        direct.count(),
        0,
        "{transport}: PT dialed the bridge directly, bypassing the proxy"
    );
}

// ---------------------------------------------------------------- tests ----

/// Both transports route through the authenticated upstream trap; each is
/// asserted individually: transport-specific target, failure reply, no
/// direct dial.
#[test]
fn obfs4_and_webtunnel_egress_through_authenticated_upstream_proxy() {
    let mut obfs4_direct = DirectTrap::spawn();
    let mut webtunnel_direct = DirectTrap::spawn();
    let trap = UpstreamTrap::spawn(false);
    let proxy_uri = format!("socks5://{TRAP_USER}:{TRAP_PASS}@127.0.0.1:{}", trap.port);
    let helper = Helper::spawn("authenticated", Some(proxy_uri));

    let lines = helper.control_channel();
    assert_control_channel(&lines);
    let ports = Helper::cmethod_ports(&lines);

    assert_transport_egress(
        ports["obfs4"],
        &obfs4_arguments(),
        "obfs4",
        &mut obfs4_direct,
        &trap,
    );
    assert_transport_egress(
        ports["webtunnel"],
        &webtunnel_arguments(
            webtunnel_direct
                .listener
                .local_addr()
                .expect("direct port")
                .port(),
        ),
        "webtunnel",
        &mut webtunnel_direct,
        &trap,
    );

    let connects = trap.connects();
    assert_eq!(connects.len(), 2, "exactly two upstream CONNECTs expected");
}

/// A reachable upstream that refuses authentication yields no upstream
/// CONNECT and no direct dial: fail-closed, never bypass.
#[test]
fn refusing_upstream_proxy_never_yields_connect_or_direct_dial() {
    let mut direct = DirectTrap::spawn();
    let trap = UpstreamTrap::spawn(true);
    let proxy_uri = format!("socks5://{TRAP_USER}:{TRAP_PASS}@127.0.0.1:{}", trap.port);
    let helper = Helper::spawn("refusing", Some(proxy_uri));

    let lines = helper.control_channel();
    assert_control_channel(&lines);
    let ports = Helper::cmethod_ports(&lines);

    let rep = drive_cmethod(
        ports["obfs4"],
        &obfs4_arguments(),
        direct.listener.local_addr().expect("direct port").port(),
    );
    assert_ne!(rep, 0, "refusing upstream must fail the CONNECT");

    assert_eq!(
        trap.connects().len(),
        0,
        "refused auth must never reach CONNECT"
    );
    assert_eq!(trap.auth_failures(), 1, "trap must reject the auth attempt");
    assert_eq!(
        direct.count(),
        0,
        "PT dialed the bridge directly, bypassing the proxy"
    );
}

/// A dead upstream (port bound then released) fails the dial without any
/// direct fallback to the bridge address.
#[test]
fn dead_upstream_proxy_never_yields_direct_dial() {
    let mut direct = DirectTrap::spawn();
    let dead = TcpListener::bind(("127.0.0.1", 0)).expect("reserve dead port");
    let dead_port = dead.local_addr().expect("dead port").port();
    drop(dead);

    let proxy_uri = format!("socks5://{TRAP_USER}:{TRAP_PASS}@127.0.0.1:{dead_port}");
    let helper = Helper::spawn("dead", Some(proxy_uri));

    let lines = helper.control_channel();
    assert_control_channel(&lines);
    let ports = Helper::cmethod_ports(&lines);

    let rep = drive_cmethod(
        ports["webtunnel"],
        &webtunnel_arguments(direct.listener.local_addr().expect("direct port").port()),
        direct.listener.local_addr().expect("direct port").port(),
    );
    assert_ne!(rep, 0, "dead upstream must fail the CONNECT");

    assert_eq!(
        direct.count(),
        0,
        "PT dialed the bridge directly on a dead proxy"
    );
}

/// An unusable `TOR_PT_PROXY` (invalid port) is refused on the control
/// channel (`PROXY-ERROR`) before any transport registers, and the helper
/// exits non-zero (PT-spec §3.3.2 fail-closed).
#[test]
fn unusable_upstream_proxy_is_refused_not_bypassed() {
    let mut direct = DirectTrap::spawn();
    let mut helper = Helper::spawn("unusable", Some("socks5://127.0.0.1:99999".to_owned()));

    let mut saw_proxy_error = false;
    let started = SystemTime::now();
    loop {
        let elapsed = started
            .elapsed()
            .expect("clock")
            .min(CONTROL_CHANNEL_TIMEOUT);
        let left = CONTROL_CHANNEL_TIMEOUT - elapsed;
        match helper.lines.recv_timeout(left) {
            Ok(line) => {
                saw_proxy_error |= line.starts_with("PROXY-ERROR");
                if line.starts_with("CMETHOD") {
                    panic!("transport registered despite PROXY-ERROR");
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => panic!("helper did not terminate after PROXY-ERROR"),
        }
    }
    assert!(
        saw_proxy_error,
        "missing PROXY-ERROR for an unusable TOR_PT_PROXY"
    );
    assert!(
        !helper.child.wait().expect("reap helper").success(),
        "helper must exit non-zero after refusing the upstream proxy"
    );
    assert_eq!(direct.count(), 0, "nothing may dial with a refused proxy");
}
