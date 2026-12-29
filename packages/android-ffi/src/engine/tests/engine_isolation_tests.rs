//! Cross-process engine-slot isolation regression, driven through the real
//! watchdog (`watchdog::run`) in every child process.

use std::process::Command;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Child role spec: `state|ready|notify|stop|reset|user|pass|pct`. Credentials
/// and paths are never logged; on failure only the child's output is dumped.
const CHILD_ENV: &str = "ENGINE_ISOLATION_CHILD_SPEC";

const READY_WAIT: Duration = Duration::from_secs(90);
const EXIT_WAIT: Duration = Duration::from_secs(60);
/// Bounded window for the first auth+CONNECT through the fake proxy.
const OBSERVE_WAIT: Duration = Duration::from_secs(60);
/// Bounded windows for the reset and the post-stop fresh exchange.
const RESET_WAIT: Duration = Duration::from_secs(30);
const WARM_WAIT: Duration = Duration::from_secs(30);
/// Marker-poll cadence in the child.
const POLL: Duration = Duration::from_millis(10);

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
        std::thread::sleep(POLL);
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
        std::thread::sleep(POLL);
    }
}

fn touch(path: &std::path::Path) {
    use std::io::Write;
    std::fs::File::create(path)
        .and_then(|mut f| f.write_all(b""))
        .expect("write marker");
}

#[test]
fn readiness_publishes_tunnel_health_and_ready_then_teardown_clears_it() {
    use arti_wrapper::{Settings, TorTunnel};
    use std::sync::atomic::{AtomicBool, Ordering};

    let _serial = super::lifecycle_tests::GENERATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let _callback_serial = crate::callback::lock_callback_test_serial();
    let _store_serial = super::bridges::lock_store_test_serial();
    let dir = tempfile::tempdir().expect("temp dir");
    let config_path = dir.path().join("readiness.ktav");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("offline tunnel runtime");
    let tunnel = runtime.block_on(async {
        TorTunnel::create_unbootstrapped_with(Settings {
            state_dir: Some(dir.path().join("state")),
            ..Default::default()
        })
        .expect("offline tunnel fixture construction")
    });
    let generation = crate::current_engine_generation();
    super::set_current_tunnel(None);
    super::set_final_status(super::EngineStatus::Starting(0));
    let notification_gate = std::sync::Mutex::new(());
    let reached_ready = AtomicBool::new(false);
    let ready_count = AtomicBool::new(false);
    let installation_observed = AtomicBool::new(false);
    let address = "127.0.0.1:9050".parse().unwrap();
    let local_slot = std::sync::Mutex::new(crate::callback::running_handle(true));

    let watchdog_link = super::publish_readiness(
        &notification_gate,
        super::ReadinessContext {
            generation,
            tunnel: &tunnel,
            listen_addr: address,
            config_path: Some(&config_path),
            bridges: &[],
            reached_ready: &reached_ready,
            install_observer: Some(&|| {
                assert!(
                    matches!(
                        crate::get_status().try_lock(),
                        Err(std::sync::TryLockError::WouldBlock)
                    ),
                    "global status must stay locked during tunnel installation"
                );
                assert!(
                    super::get_current_tunnel().is_some(),
                    "the installed real tunnel must be present during installation"
                );
                installation_observed.store(true, Ordering::SeqCst);
            }),
        },
        |event| {
            assert!(matches!(event, arti_wrapper::BootstrapEvent::Ready));
            assert_eq!(
                *crate::get_status()
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()),
                super::EngineStatus::On(address),
                "On must be committed before Ready is emitted"
            );
            assert!(
                super::get_current_tunnel().is_some(),
                "tunnel must be available at first On/Ready"
            );
            assert_eq!(super::watchdog::health(), Some("ok"));
            assert_eq!(
                crate::health_for_status(
                    &super::EngineStatus::On(address),
                    super::watchdog::health,
                ),
                Some("ok"),
                "JNI health mapping must use the registered watchdog health"
            );
            assert!(
                crate::callback::dispatch_detached_ready_event_for_test(
                    crate::get_status(),
                    &local_slot,
                    arti_wrapper::BootstrapEvent::Ready,
                    generation,
                    crate::current_engine_generation,
                    |dispatched_event| {
                        assert!(matches!(
                            dispatched_event,
                            arti_wrapper::BootstrapEvent::Ready
                        ));
                        assert!(
                            super::get_current_tunnel().is_some(),
                            "dispatched Ready must observe the published tunnel"
                        );
                        assert_eq!(super::watchdog::health(), Some("ok"));
                        assert_eq!(
                            crate::health_for_status(
                                &super::EngineStatus::On(address),
                                super::watchdog::health,
                            ),
                            Some("ok"),
                            "dispatched Ready must observe registered watchdog health"
                        );
                    },
                ),
                "real Ready dispatch must deliver while status is On and slot is Running"
            );
            ready_count.store(true, Ordering::SeqCst);
        },
    );
    assert!(watchdog_link.is_some());
    assert!(
        installation_observed.load(Ordering::SeqCst),
        "tunnel installation observation must run"
    );
    assert!(reached_ready.load(Ordering::SeqCst));
    assert!(
        ready_count.load(Ordering::SeqCst),
        "Ready must be scheduled immediately"
    );

    super::set_final_status(super::EngineStatus::Stopping);
    drop(watchdog_link);
    let stopped_handle = {
        let mut slot = local_slot.lock().unwrap_or_else(|p| p.into_inner());
        match crate::jni_engine::begin_engine_stop(&mut slot) {
            crate::jni_engine::StopHandoff::Checkout(handle) => handle,
            other => panic!("local running handle checkout expected, got {other:?}"),
        }
    };
    stopped_handle
        .stop_tx
        .send(true)
        .expect("local engine stop signal");
    stopped_handle
        .thread
        .join()
        .expect("join local engine handle");
    *local_slot.lock().unwrap_or_else(|p| p.into_inner()) = crate::EngineSlot::Idle;
    super::clear_shared_state(generation, Some(&config_path));
    assert!(super::get_current_tunnel().is_none());

    let rejected = super::publish_readiness(
        &notification_gate,
        super::ReadinessContext {
            generation,
            tunnel: &tunnel,
            listen_addr: address,
            config_path: Some(&config_path),
            bridges: &[],
            reached_ready: &reached_ready,
            install_observer: None,
        },
        |_| panic!("stopped engine must not emit Ready"),
    );
    assert!(
        rejected.is_none(),
        "stop must reject the readiness transition"
    );
    assert!(super::get_current_tunnel().is_none());
    assert_eq!(
        *crate::get_status()
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        super::EngineStatus::Stopping
    );
    super::clear_shared_state(generation, Some(&config_path));
    super::set_final_status(super::EngineStatus::Off);
    drop(runtime);
}

/// Single poll of the accept: `true` only while no connection is
/// queued — i.e. nothing reached this trap directly.
async fn nothing_connected(listener: &tokio::net::TcpListener) -> bool {
    std::future::poll_fn(|cx| std::task::Poll::Ready(listener.poll_accept(cx).is_pending())).await
}

/// TS-ISO regression: two child engine processes, each running the real
/// watchdog, must be mutually inert; killing A must not leave B with stale
/// proxy state — B must still be able to drive a fresh authenticated
/// exchange over its original route.
#[test]
fn killing_one_child_engine_leaves_the_other_alive() {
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
        let markers: Vec<_> = ["ready", "notify", "stop", "reset"]
            .iter()
            .map(|m| state.join(m))
            .collect();
        let [ready, notify, stop, reset] = markers.try_into().expect("4 markers");
        let spec = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            state.display(),
            ready.display(),
            notify.display(),
            stop.display(),
            reset.display(),
            user,
            pass,
            pct
        );
        (ready, notify, stop, reset, spec)
    };
    let (a_ready, a_notify, _a_stop, a_reset, a_spec) =
        role("a", "child-a-user", "child-a-pass", 10);
    let (b_ready, _b_notify, b_stop, b_reset, b_spec) =
        role("b", "child-b-user", "child-b-pass", 20);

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

    // Network change only for A: B must stay untouched.
    touch(&a_notify);
    assert!(
        wait_for_file(&a_reset, RESET_WAIT),
        "child A never observed its watchdog reset; output:\n{}",
        child_output(&mut child_a)
    );
    assert!(
        !b_reset.exists(),
        "child B reset in response to child A's network change"
    );

    // Kill A and confirm it died abnormally; B must still be parked.
    child_a.0.kill().expect("kill child A");
    let a_status = wait_for_exit(&mut child_a, EXIT_WAIT).expect("child A did not die after kill");
    assert!(
        !a_status.success(),
        "killed child A must report an abnormal exit, got {a_status:?}"
    );
    assert!(
        child_b.0.try_wait().expect("poll child B").is_none(),
        "child B died when child A was killed; output:\n{}",
        child_output(&mut child_b)
    );

    // Stop (release) B: it must drive a FRESH authenticated exchange over
    // its original route+credentials, not replay anything queued pre-stop.
    touch(&b_stop);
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
    use tokio::sync::watch;

    let Some(spec) = std::env::var(CHILD_ENV).ok() else {
        return;
    };
    let parts: Vec<String> = spec.split('|').map(str::to_owned).collect();
    let [state, ready, notify, stop, reset, user, pass, pct]: [String; 8] =
        parts.try_into().expect("8-field spec");
    let pct: u8 = pct.parse().expect("status pct");
    let (state, ready, notify, stop, reset) = (
        std::path::PathBuf::from(state),
        std::path::PathBuf::from(ready),
        std::path::PathBuf::from(notify),
        std::path::PathBuf::from(stop),
        std::path::PathBuf::from(reset),
    );
    let _ = std::fs::create_dir_all(&state);
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Ephemeral loopback ports: the fake authenticated SOCKS5 proxy (the
    // tunnel's pre route) and two trap listeners it never dials, so a
    // pending accept proves nothing reached them directly.
    let socks = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake socks");
    let trap = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
    let fresh_trap = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fresh trap");
    let socks_addr = socks.local_addr().expect("socks addr");
    let trap_addr = trap.local_addr().expect("trap addr");
    let fresh_addr = fresh_trap.local_addr().expect("fresh trap addr");
    let (exchanges_tx, mut exchanges_rx) = watch::channel(0u64);
    let (fresh_tx, mut fresh_rx) = watch::channel(0u64);

    let (stop_tx, stop_rx) = watch::channel(false);
    let (reset_tx, mut reset_rx) = watch::channel(0u64);
    let mut tasks = tokio::task::JoinSet::new();

    // Clone before the task moves them; the socks loop gets its own watch
    // receiver so the others keep theirs independent.
    let (user_c, pass_c) = (user.clone(), pass.clone());
    let mut stop_socks = stop_tx.subscribe();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = stop_socks.changed() => break,
                accepted = socks.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let handler = serve_socks(
                        stream,
                        user_c.clone(),
                        pass_c.clone(),
                        (trap_addr, exchanges_tx.clone()),
                        (fresh_addr, fresh_tx.clone()),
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
        pre_endpoint: Some(Socks5PreEndpoint::new(
            socks_addr,
            Some((user.clone(), pass.clone())),
        )),
        bridges: vec![bridge.clone()],
        ..Default::default()
    };
    let tunnel = TorTunnel::create_unbootstrapped_with(settings)
        .expect("child tunnel construction is synchronous and does no I/O");

    // Real process-local slots, plus the real watchdog on the real link —
    // exactly the wiring `engine_main` uses.
    super::set_final_status(super::EngineStatus::Starting(pct));
    super::set_current_tunnel(Some(tunnel.clone()));
    let watchdog_link = super::watchdog::register();
    tokio::spawn(super::watchdog::run(
        tunnel.clone(),
        stop_rx.clone(),
        watchdog_link,
        reset_tx,
    ));

    // Drive the real bootstrap concurrently with the fake proxy; the trap
    // guarantees it cannot complete but keeps retrying, so the tunnel stays
    // owned outside this future and cancellation is unnecessary.
    let bootstrap_tunnel = tunnel.clone();
    let bootstrap = tokio::spawn(async move {
        let _ = bootstrap_tunnel.wait_bootstrapped().await;
    });

    // Readiness: one authenticated CONNECT observed by the fake proxy.
    let observed = tokio::time::timeout(OBSERVE_WAIT, async {
        loop {
            if *exchanges_rx.borrow() >= 1 {
                return;
            }
            if exchanges_rx.changed().await.is_err() {
                panic!("exchange counter dropped");
            }
        }
    })
    .await;
    assert!(observed.is_ok(), "observe window expired");
    // Nothing may have reached either trap directly by readiness.
    assert!(
        nothing_connected(&trap).await && nothing_connected(&fresh_trap).await,
        "something connected to a trap directly before readiness"
    );

    touch(&ready);

    // Park until the parent signals us. Two signals, whichever comes first:
    // `notify` (child A only) drives a network change through the running
    // watchdog and requires the reset to be observed; `stop` (child B only)
    // demands a fresh post-stop exchange. A signal the sibling received must
    // never arrive here — the parent only ever writes our own marker.
    let parked = Instant::now();
    loop {
        assert!(
            parked.elapsed() < Duration::from_secs(120),
            "child: no notify/stop marker arrived"
        );
        if notify.exists() {
            // Real in-process watchdog path: notify, then require the reset
            // (`terminate_all_channels` + `reset_tx` bump) to be observed.
            super::watchdog::notify(1);
            let saw_reset = tokio::time::timeout(RESET_WAIT, async {
                loop {
                    if *reset_rx.borrow() >= 1 {
                        return;
                    }
                    if reset_rx.changed().await.is_err() {
                        panic!("reset counter dropped");
                    }
                }
            })
            .await;
            assert!(saw_reset.is_ok(), "reset was not observed after notify");
            touch(&reset);
            // Child A: park until the parent kills us. A sibling's death must
            // not wake, fail or disturb this process while parked, and the
            // slots must stay intact up to that point.
            while !stop.exists() {
                assert!(
                    parked.elapsed() < Duration::from_secs(120),
                    "child A: no stop marker and no kill arrived"
                );
                tokio::time::sleep(POLL).await;
            }
            break;
        }
        if stop.exists() {
            break;
        }
        tokio::time::sleep(POLL).await;
    }

    if stop.exists() {
        // Post-stop phase: a FRESH exchange with a NEW bridge identity and
        // endpoint, so the fresh counter cannot be satisfied stale.
        assert_eq!(*reset_rx.borrow(), 0, "no reset may have run in this child");
        let fresh_bridge: super::BridgeLine =
            format!("{fresh_addr} BBBB0000BBBB0000BBBB0000BBBB0000BBBB0000")
                .parse()
                .expect("fresh trap bridge line parses");
        let warm = tokio::time::timeout(WARM_WAIT, tunnel.warm_bridge(&fresh_bridge)).await;
        // The proxy refuses after verifying the CONNECT, so the warm result
        // itself may be an error.
        let _ = warm;
        let fresh = tokio::time::timeout(WARM_WAIT, fresh_rx.wait_for(|count| *count >= 1)).await;
        assert!(
            matches!(fresh, Ok(Ok(_))),
            "no fresh authenticated exchange after stop"
        );
        assert!(
            nothing_connected(&trap).await && nothing_connected(&fresh_trap).await,
            "something connected to a trap directly after stop"
        );
        assert_eq!(
            *reset_rx.borrow(),
            0,
            "the sibling's lifecycle must not have caused a reset here"
        );
    }

    assert_eq!(
        *crate::get_status()
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        super::EngineStatus::Starting(pct),
        "status slot must still hold this child's own distinct status"
    );
    assert!(
        super::watchdog::health().is_some(),
        "the watchdog link must still be registered"
    );

    bootstrap.abort();
    let _ = bootstrap.await;
    stop_tx.send_modify(|value| *value = true);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    super::set_current_tunnel(None);
    super::set_final_status(super::EngineStatus::Off);
    drop(tunnel);
    let _ = std::fs::remove_dir_all(&state);
}

/// One authenticated SOCKS5 session. After a successful RFC 1929 auth AND a
/// CONNECT naming exactly one of the two trap endpoints (IPv4 only), that
/// endpoint's counter is incremented and the session is refused — the traps
/// are never dialed by the proxy, so any connection they see came from
/// somewhere else. Wrong credentials or any other destination fail
/// immediately, uncounted.
async fn serve_socks(
    mut stream: TcpStream,
    user: String,
    pass: String,
    (trap_addr, exchanges): (std::net::SocketAddr, tokio::sync::watch::Sender<u64>),
    (fresh_addr, fresh): (std::net::SocketAddr, tokio::sync::watch::Sender<u64>),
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
    let ip = std::net::Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
    let requested = std::net::SocketAddr::new(
        std::net::IpAddr::V4(ip),
        u16::from_be_bytes([rest[4], rest[5]]),
    );
    // Count only the matching trap; never dial either one.
    if requested == trap_addr {
        exchanges.send_modify(|count| *count += 1);
    } else if requested == fresh_addr {
        fresh.send_modify(|count| *count += 1);
    } else {
        return None;
    }
    // Refuse (reply code 5): the session is verified but never relayed.
    let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    Some(())
}
