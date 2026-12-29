//! Exercise real admission and dialing without waiting for quarantine backoff.

use super::*;
use resocks5_net::rating::{Health, UpstreamState};
use resocks5_net::rotator::UpstreamHealth;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{advance, timeout};

fn route(login: &str, proxies: Vec<String>) -> Arc<Route> {
    Arc::new(
        Route::new(ChainSpec {
            login: login.to_owned(),
            password: "password".to_owned(),
            steps: vec![proxies],
        })
        .unwrap(),
    )
}

async fn listener() -> (TcpListener, String) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("socks5://{}", socket.local_addr().unwrap());
    (socket, uri)
}

const WAIT: Duration = Duration::from_secs(5);

fn two_hops(prefix: &str, id: u16, count: u16) -> Arc<Route> {
    let exits = (0..count)
        .map(|i| format!("socks5://127.0.0.1:{}", 10000 + 10 * id + i))
        .collect();
    Arc::new(
        Route::new(ChainSpec {
            login: id.to_string(),
            password: "password".into(),
            steps: vec![vec![prefix.to_owned()], exits],
        })
        .unwrap(),
    )
}

fn restore_due(route: &Route, count: usize) {
    restore_due_range(route, 0, count);
}

fn restore_due_range(route: &Route, start: usize, count: usize) {
    let due: Vec<_> = route
        .exit
        .all_proxies()
        .iter()
        .skip(start)
        .take(count)
        .map(|proxy| {
            let health = Health::new(UpstreamState::Probation, Duration::ZERO, 1, 3);
            UpstreamHealth::new(Arc::clone(proxy), health)
        })
        .collect();
    assert_eq!(route.exit.restore_health(&due), count);
}

async fn greeting(stream: &mut TcpStream) {
    assert_eq!(stream.read_u8().await.unwrap(), 5);
    let mut methods = vec![0; stream.read_u8().await.unwrap() as usize];
    stream.read_exact(&mut methods).await.unwrap();
    assert!(methods.contains(&0));
}

async fn request(stream: &mut TcpStream, ip: [u8; 4]) -> u16 {
    greeting(stream).await;
    stream.write_all(&[5, 0]).await.unwrap();
    let mut header = [0; 8];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..4], &[5, 1, 0, 1]);
    assert_eq!(header[4..], ip);
    stream.read_u16().await.unwrap()
}

async fn reply(stream: &mut TcpStream, rep: u8) {
    stream
        .write_all(&[5, rep, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
}

// Withhold the CONNECT reply: the worker must keep its slot until released.
async fn started(socket: &TcpListener) -> (u16, TcpStream) {
    let (mut stream, _) = socket.accept().await.unwrap();
    let port = request(&mut stream, [127, 0, 0, 1]).await;
    (port, stream)
}

async fn drained(admission: &ProbeAdmission) {
    while admission.state.lock().unwrap().active != 0 {
        tokio::task::yield_now().await;
    }
    assert!(admission.state.lock().unwrap().waiting.is_empty());
}

const RETRY_ELAPSED: Duration = Duration::from_secs(26);

async fn advance_past_retry() {
    tokio::time::pause();
    advance(RETRY_ELAPSED).await;
    tokio::time::resume();
}

#[tokio::test]
async fn foreground_prefix_failure_does_not_discard_a_successful_exit_probe() {
    let (socket, prefix) = listener().await;
    let route = two_hops(&prefix, 0, 1);
    let admission = Arc::new(ProbeAdmission::default());
    restore_due(&route, 1);
    timeout(WAIT, async {
        route.probe_rested(&admission);
        let (port, mut stream) = started(&socket).await;
        assert_eq!(port, 10000);
        drop(socket);
        assert!(route.connect("192.0.2.1", 80).await.is_err());
        assert_eq!(route.health()["steps"][1]["alive"], 0);
        reply(&mut stream, 0).await;
        drained(&admission).await;
        assert_eq!(route.health()["steps"][1]["alive"], 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inconclusive_prefix_rejection_delays_only_the_selected_exit() {
    let (socket, prefix) = listener().await;
    let route = two_hops(&prefix, 0, 2);
    let admission = Arc::new(ProbeAdmission::default());
    restore_due(&route, 1);
    timeout(WAIT, async {
        route.probe_rested(&admission);
        let (mut stream, _) = socket.accept().await.unwrap();
        greeting(&mut stream).await;
        stream.write_all(&[5, 255]).await.unwrap();
        drop(stream);
        drained(&admission).await;

        for _ in 0..3 {
            route.probe_rested(&admission);
            tokio::select! {
                biased;
                _ = socket.accept() => panic!("exit A retried before its deadline"),
                () = drained(&admission) => {}
            }
        }

        // Make B due without touching A's health or retry deadline.
        restore_due_range(&route, 1, 1);
        route.probe_rested(&admission);
        let (port, mut stream) = started(&socket).await;
        assert_eq!(port, 10001);
        reply(&mut stream, 0).await;
        drained(&admission).await;
        assert_eq!(route.health()["steps"][1]["alive"], 1);
    })
    .await
    .unwrap();

    advance_past_retry().await;
    route.probe_rested(&admission);
    let (port, mut stream) = timeout(WAIT, started(&socket)).await.unwrap();
    assert_eq!(port, 10000);
    reply(&mut stream, 0).await;
    timeout(WAIT, drained(&admission)).await.unwrap();
    assert_eq!(route.health()["steps"][1]["alive"], 2);
}

#[tokio::test]
async fn only_refusal_through_a_working_prefix_penalizes_the_exit() {
    let (socket, prefix) = listener().await;
    let route = two_hops(&prefix, 0, 1);
    let admission = Arc::new(ProbeAdmission::default());
    let expected = |up: bool| {
        json!({
            "up": up,
            "steps": [{"proxies": 1, "alive": 1}, {"proxies": 1, "alive": usize::from(up)}]
        })
    };
    timeout(WAIT + RETRY_ELAPSED, async {
        restore_due(&route, 1);
        let before = route.exit.health().remove(0).health;
        route.probe_rested(&admission);
        let (mut stream, _) = socket.accept().await.unwrap();
        greeting(&mut stream).await;
        stream.write_all(&[5, 255]).await.unwrap();
        drop(stream);
        drained(&admission).await;
        let rejected = route.exit.health().remove(0).health;
        assert_eq!(rejected.trips, before.trips);
        assert_eq!(rejected.consecutive, before.consecutive);
        assert_eq!(route.health(), expected(false));

        advance_past_retry().await;
        for rep in [0, 5] {
            if rep != 0 {
                restore_due(&route, 1);
            }
            route.probe_rested(&admission);
            let (port, mut stream) = started(&socket).await;
            assert_eq!(port, 10000);
            reply(&mut stream, rep).await;
            drained(&admission).await;
            assert_eq!(route.health(), expected(rep == 0));
            let after = route.exit.health().remove(0).health;
            if rep == 0 {
                assert_eq!((after.trips, after.consecutive), (0, 0));
            } else {
                assert!(after.trips > before.trips);
                assert!(after.remaining > Duration::ZERO);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn saturated_workers_coalesce_cancel_and_rotate_after_each_claim() {
    let (socket, prefix) = listener().await;
    let admission = Arc::new(ProbeAdmission::default());
    assert_eq!(PROBE_ADMISSION, 4);
    let make = |id| {
        // Two due exits and one healthy exit for foreground traffic.
        let route = two_hops(&prefix, id, 3);
        restore_due(&route, 2);
        route.probe_rested(&admission);
        route.probe_rested(&admission);
        route
    };
    timeout(WAIT, async {
        let mut active = Vec::new();
        let mut held = Vec::new();
        for id in 0..4 {
            active.push(make(id));
            let (port, stream) = started(&socket).await;
            assert!([10000, 10001].contains(&(port - 10 * id)));
            held.push((port, stream));
        }
        let first = make(4);
        let cancelled = make(5);
        let dropped = make(6);
        let last = make(7);
        let weak = Arc::downgrade(&dropped);
        drop(dropped);
        assert!(weak.upgrade().is_none());
        cancelled.close();
        assert!(timeout(Duration::from_millis(100), socket.accept())
            .await
            .is_err());

        // Any fifth probe would also reach this listener, but only the
        // foreground connection should request the healthy third exit.
        let foreground = async {
            let (port, mut stream) = started(&socket).await;
            assert_eq!(port, 10042);
            reply(&mut stream, 0).await;
            assert_eq!(request(&mut stream, [192, 0, 2, 1]).await, 80);
            reply(&mut stream, 0).await;
        };
        let (result, ()) = tokio::join!(first.connect("192.0.2.1", 80), foreground);
        assert!(result.is_ok());
        {
            let state = admission.state.lock().unwrap();
            assert_eq!(state.active, 4);
            assert_eq!(state.waiting.len(), 4);
        }

        active[0].close();
        let (_, mut aborted) = held.remove(0);
        assert_eq!(aborted.read(&mut [0]).await.unwrap(), 0);
        // Keep three slots occupied. The remaining slot must alternate
        // between live queued routes, regardless of exit claim order.
        let mut unseen = vec![10040, 10041, 10070, 10071];
        for id in [4, 7, 4, 7] {
            let (port, mut stream) = started(&socket).await;
            assert_eq!((port - 10000) / 10, id);
            unseen.remove(unseen.iter().position(|p| *p == port).unwrap());
            let current = if id == 4 { &first } else { &last };
            current.probe_rested(&admission);
            assert!(timeout(Duration::from_millis(50), socket.accept())
                .await
                .is_err());
            reply(&mut stream, 0).await;
        }
        assert!(unseen.is_empty());
        assert!(!cancelled.probing.load(Ordering::Acquire));
        for (port, mut stream) in held {
            reply(&mut stream, 0).await;
            let (next, mut second) = started(&socket).await;
            assert_eq!(next, port ^ 1);
            reply(&mut second, 0).await;
        }
        drained(&admission).await;
        for route in active[1..].iter().chain([&first, &last]) {
            assert!(!route.probing.load(Ordering::Acquire));
            assert_eq!(route.health()["steps"][1]["alive"], 3);
        }
        for route in [&active[0], &cancelled] {
            assert_eq!(route.health()["steps"][1]["alive"], 1);
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn stalled_retries_share_one_minute() {
    let (tx, mut greetings) = mpsc::unbounded_channel();
    let mut proxies = Vec::new();
    for _ in 0..4 {
        let (socket, uri) = listener().await;
        proxies.push(uri);
        let tx = tx.clone();
        tokio::spawn(async move {
            let (mut stream, _) = socket.accept().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 5);
            tx.send(stream).unwrap();
        });
    }
    drop(tx);
    let route = route("budget", proxies);
    let start = Instant::now();
    let dial = tokio::spawn(async move { route.connect("192.0.2.1", 80).await.is_err() });
    // Keep Tokio from auto-advancing while loopback I/O is pending.
    let mut stalled = Vec::new();
    for seconds in [0, 30] {
        let wall = std::time::Instant::now();
        loop {
            if let Ok(stream) = greetings.try_recv() {
                stalled.push(stream);
                break;
            }
            assert!(!dial.is_finished() && wall.elapsed() < WAIT);
            tokio::task::yield_now().await;
        }
        assert_eq!(start.elapsed(), Duration::from_secs(seconds));
        advance(Duration::from_secs(30)).await;
    }
    assert!(dial.await.unwrap());
    assert_eq!(start.elapsed(), Duration::from_secs(60));
    assert!(greetings.try_recv().is_err());
}

#[tokio::test]
async fn slow_probes_recover_all_three_exits_after_a_sweep_longer_than_25_seconds() {
    let (socket, prefix) = listener().await;
    let route = two_hops(&prefix, 0, 3);
    let admission = Arc::new(ProbeAdmission::default());
    restore_due(&route, 3);
    route.probe_rested(&admission);

    let mut unseen = std::collections::BTreeSet::from([10000, 10001, 10002]);
    let mut first = None;
    for _ in 0..3 {
        let (port, mut stream) = timeout(WAIT, started(&socket)).await.unwrap();
        tokio::time::pause();
        let start = first.get_or_insert_with(Instant::now);
        assert!(unseen.remove(&port));
        if unseen.is_empty() {
            assert!(start.elapsed() > Duration::from_secs(25));
        }
        // Each CONNECT fits its own deadline, but the sweep outlasts one lease.
        advance(Duration::from_secs(14)).await;
        tokio::time::resume();
        timeout(WAIT, reply(&mut stream, 0)).await.unwrap();
    }
    timeout(WAIT, drained(&admission)).await.unwrap();
    assert_eq!(route.health()["steps"][1]["alive"], 3);
}
