//! Against real local proxies: what matters is who was asked for what.

use super::route::Route;
use super::*;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use resocks5_net::connect::AnyUpstream;
use resocks5_net::server::Reply;
use socks5_proto::client::Credentials;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

#[path = "mixed.rs"]
mod mixed;

type Seen = Arc<Mutex<Vec<String>>>;

/// A SOCKS5 proxy that notes every target it is asked for.
async fn proxy() -> (SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Seen::default();
    let notes = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let notes = Arc::clone(&notes);
            tokio::spawn(async move {
                let deadline = Instant::now() + Duration::from_secs(5);
                let Ok(request) = socks5_proto::accept(&mut client, deadline, None).await else {
                    return;
                };
                notes.lock().unwrap().push(request.target().to_owned());
                let Ok(mut target) = TcpStream::connect(request.target()).await else {
                    let _ = request.reply(&mut client, Reply::ConnectionRefused).await;
                    return;
                };
                let _ = request.reply(&mut client, Reply::Established).await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
            });
        }
    });
    (address, seen)
}

/// Sends back what it gets and counts its connections.
async fn echo() -> (SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Seen::default();
    let notes = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut client, from)) = listener.accept().await {
            notes.lock().unwrap().push(from.to_string());
            tokio::spawn(async move {
                let (mut read, mut write) = client.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (address, seen)
}

async fn dead() -> SocketAddr {
    // Bound and dropped: nothing listens there.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

fn chain(login: &str, steps: &[&[SocketAddr]]) -> ChainSpec {
    let step = |step: &&[SocketAddr]| step.iter().map(|a| format!("socks5://{a}")).collect();
    ChainSpec {
        login: login.into(),
        password: format!("{login}-password"),
        steps: steps.iter().map(step).collect(),
    }
}

async fn open(
    server: &Server,
    login: &str,
    password: &str,
    target: SocketAddr,
) -> Option<AnyUpstream> {
    let stream = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    let login = Credentials::new(login, password).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let host = target.ip().to_string();
    let opened =
        socks5_proto::client::connect(stream, &host, target.port(), Some(&login), deadline);
    let mut opened = opened.await.ok()?;
    opened.write_all(b"ping").await.ok()?;
    let mut answer = [0; 4];
    opened.read_exact(&mut answer).await.ok()?;
    assert_eq!(&answer, b"ping");
    Some(opened)
}

/// The server owns a runtime, which must not be dropped inside another one.
fn test(run: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(run);
}

struct Running(Option<Server>);

impl std::ops::Deref for Running {
    type Target = Server;
    fn deref(&self) -> &Server {
        self.0.as_ref().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let server = self.0.take();
        std::thread::spawn(move || drop(server)).join().unwrap();
    }
}

fn start(chains: Vec<ChainSpec>) -> Running {
    let server = std::thread::spawn(|| Server::start().unwrap())
        .join()
        .unwrap();
    server.replace(chains).unwrap();
    Running(Some(server))
}

#[test]
fn the_steps_are_taken_in_their_order() {
    test(async {
        let ((a, asked_a), (b, asked_b), (c, asked_c)) =
            (proxy().await, proxy().await, proxy().await);
        let (target, _) = echo().await;
        let server = start(vec![chain("three", &[&[a], &[b], &[c]])]);
        assert!(open(&server, "three", "three-password", target)
            .await
            .is_some());
        assert_eq!(*asked_a.lock().unwrap(), [b.to_string()]);
        assert_eq!(*asked_b.lock().unwrap(), [c.to_string()]);
        assert_eq!(*asked_c.lock().unwrap(), [target.to_string()]);
    });
}

#[test]
fn a_login_opens_only_its_own_chain() {
    test(async {
        let ((a, asked_a), (b, asked_b)) = (proxy().await, proxy().await);
        let (target, _) = echo().await;
        let server = start(vec![chain("one", &[&[a]]), chain("two", &[&[b]])]);
        for (login, password) in [
            ("one", "two-password"),
            ("one", "one-passwore"),
            ("three", "three-password"),
        ] {
            assert!(open(&server, login, password, target).await.is_none());
        }
        assert!(open(&server, "two", "two-password", target).await.is_some());
        assert!(asked_a.lock().unwrap().is_empty());
        assert_eq!(asked_b.lock().unwrap().len(), 1);
    });
}

#[test]
fn a_dead_proxy_of_a_step_is_replaced_by_another() {
    test(async {
        let ((a, _), (b, asked_b), (target, _)) = (proxy().await, proxy().await, echo().await);
        let (x, y) = (dead().await, dead().await);
        let server = start(vec![chain("mixed", &[&[x, a], &[b, y]])]);
        for _ in 0..4 {
            assert!(open(&server, "mixed", "mixed-password", target)
                .await
                .is_some());
        }
        assert_eq!(asked_b.lock().unwrap().len(), 4);
    });
}

#[test]
fn a_chain_without_a_path_never_goes_direct() {
    test(async {
        let ((a, _), (target, visits)) = (proxy().await, echo().await);
        let server = start(vec![
            chain("first", &[&[dead().await], &[a]]),
            chain("last", &[&[a], &[dead().await]]),
        ]);
        for login in ["first", "last"] {
            let password = format!("{login}-password");
            assert!(open(&server, login, &password, target).await.is_none());
        }
        assert!(visits.lock().unwrap().is_empty());
    });
}

#[test]
fn a_replaced_chain_loses_its_connections_and_an_equal_one_keeps_them() {
    test(async {
        let ((a, _), (b, _), (target, _)) = (proxy().await, proxy().await, echo().await);
        let server = start(vec![chain("kept", &[&[a]]), chain("changed", &[&[a]])]);
        let mut kept = open(&server, "kept", "kept-password", target)
            .await
            .unwrap();
        let mut changed = open(&server, "changed", "changed-password", target)
            .await
            .unwrap();

        server
            .replace(vec![chain("kept", &[&[a]]), chain("changed", &[&[b]])])
            .unwrap();
        let mut byte = [0; 1];
        let ended = tokio::time::timeout(Duration::from_secs(5), changed.read(&mut byte)).await;
        assert!(matches!(ended, Ok(Ok(0) | Err(_))), "still open: {ended:?}");
        kept.write_all(b"x").await.unwrap();
        kept.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"x");
    });
}

#[test]
fn rejected_credential_replacement_keeps_the_live_route_and_connection() {
    test(async {
        let ((a, _), (target, _)) = (proxy().await, echo().await);
        let server = start(vec![chain("stable", &[&[a]])]);
        let mut live = open(&server, "stable", "stable-password", target)
            .await
            .unwrap();

        for invalid in credential_specs(a, 256) {
            assert!(server.replace(vec![invalid]).is_err());
            let mut byte = [0; 1];
            live.write_all(b"z").await.unwrap();
            live.read_exact(&mut byte).await.unwrap();
            assert_eq!(&byte, b"z");
            assert!(open(&server, "stable", "stable-password", target)
                .await
                .is_some());
        }
    });
}

#[test]
fn a_failed_intermediate_never_visits_the_target() {
    test(async {
        let ((first, asked_first), (target, target_visits)) = (proxy().await, echo().await);
        let unavailable = dead().await;
        let server = start(vec![chain("blocked", &[&[first], &[unavailable]])]);
        assert!(open(&server, "blocked", "blocked-password", target)
            .await
            .is_none());
        assert_eq!(*asked_first.lock().unwrap(), [unavailable.to_string()]);
        assert!(target_visits.lock().unwrap().is_empty());
    });
}

fn credential_specs(proxy: SocketAddr, bytes: usize) -> [ChainSpec; 2] {
    let value = format!("{}é", "x".repeat(bytes - "é".len()));
    let mut login = chain("stable", &[&[proxy]]);
    let mut password = chain("stable", &[&[proxy]]);
    login.login = value.clone();
    password.password = value;
    [login, password]
}

#[test]
fn credential_byte_limits_are_independent_for_multibyte_text() {
    let proxy = "127.0.0.1:1".parse().unwrap();
    for spec in credential_specs(proxy, 255) {
        assert!(Route::new(spec).is_ok());
    }
    for spec in credential_specs(proxy, 256) {
        assert!(Route::new(spec).is_err());
    }
}

async fn authenticate(server: &Server) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", server.port()))
        .await
        .unwrap();
    let mut reply = [0; 2];
    stream.write_all(&[5, 1, 2]).await.unwrap();
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 2]);
    stream.write_all(b"\x01\x01a\x0aa-password").await.unwrap();
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [1, 0]);
    stream
}

fn connect_request(target: SocketAddr) -> [u8; 10] {
    let [hi, lo] = target.port().to_be_bytes();
    [5, 1, 0, 1, 127, 0, 0, 1, hi, lo]
}

#[test]
fn replacing_the_proxy_after_authentication_closes_the_pending_connection() {
    test(async {
        let (a, original) = proxy().await;
        let (b, replacement) = proxy().await;
        let (target, visits) = echo().await;
        let server = start(vec![chain("a", &[&[a]])]);
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = authenticate(&server).await;
            server.replace(vec![chain("a", &[&[b]])]).unwrap();
            // Revocation may already have closed the socket before the write.
            let _ = stream.write_all(&connect_request(target)).await;
            let ended = stream.read(&mut [0; 1]).await;
            assert!(
                matches!(ended, Ok(0) | Err(_)),
                "unexpected reply: {ended:?}"
            );
        })
        .await
        .unwrap();
        assert!(original.lock().unwrap().is_empty());
        assert!(replacement.lock().unwrap().is_empty());
        assert!(visits.lock().unwrap().is_empty());
    });
}

#[test]
fn an_identical_set_after_authentication_allows_connect() {
    test(async {
        let (a, asked) = proxy().await;
        let (target, _) = echo().await;
        let server = start(vec![chain("a", &[&[a]])]);
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = authenticate(&server).await;
            server.replace(vec![chain("a", &[&[a]])]).unwrap();
            stream.write_all(&connect_request(target)).await.unwrap();
            let mut reply = [0; 10];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            stream.write_all(b"ping").await.unwrap();
            let mut answer = [0; 4];
            stream.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"ping");
        })
        .await
        .unwrap();
        assert_eq!(*asked.lock().unwrap(), [target.to_string()]);
    });
}

#[test]
fn a_set_with_a_bad_chain_changes_nothing() {
    test(async {
        let ((a, _), (target, _)) = (proxy().await, echo().await);
        let server = start(vec![chain("good", &[&[a]])]);
        let with = |step: &str| ChainSpec {
            steps: vec![vec![step.to_owned()]],
            ..chain("bad", &[&[a]])
        };
        for bad in [
            vec![with("secret-host")],
            vec![with("vless://secret-host:1")],
            vec![chain("bad", &[])],
            vec![chain("bad", &[&[]])],
            vec![chain("bad", &[&[a]]), chain("bad", &[&[a], &[a]])],
        ] {
            let why = server.replace(bad).unwrap_err();
            assert!(!why.contains("secret-host"), "{why}");
        }
        assert!(open(&server, "good", "good-password", target)
            .await
            .is_some());
    });
}

#[test]
fn health_tells_which_step_is_down() {
    test(async {
        let ((a, _), (target, _)) = (proxy().await, echo().await);
        let refused = tokio::net::TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let first = refused.local_addr().unwrap();
        let server = start(vec![chain("half", &[&[first], &[a]])]);
        assert_eq!(server.health()["half"]["up"], true);
        // Three failures in a row put a proxy to rest.
        for _ in 0..3 {
            assert!(open(&server, "half", "half-password", target)
                .await
                .is_none());
        }
        let health = &server.health()["half"];
        assert_eq!(health["up"], false);
        assert_eq!(health["steps"].as_array().unwrap().len(), 2);
        assert_eq!(health["steps"][0]["alive"], 0);
        assert_eq!(health["steps"][0]["proxies"], 1);
        assert_eq!(health["steps"][1]["alive"], 1);
        assert_eq!(health["steps"][1]["proxies"], 1);
    });
}

#[test]
fn requests_are_answered_without_their_secrets() {
    let ask = |request: &str| serde_json::from_str::<Value>(&handle(request)).unwrap();
    assert_eq!(ask(r#"{"op":"health"}"#)["ok"]["port"], Value::Null);
    let set = ask(
        r#"{"op":"set","chains":[{"login":"a","password":"b","steps":[["socks5://u:p@192.0.2.1:1"]]}]}"#,
    );
    assert!(set["ok"]["port"].as_u64().unwrap() > 0, "{set}");
    assert_eq!(ask(r#"{"op":"health"}"#)["ok"]["port"], set["ok"]["port"]);
    let bad = handle(r#"{"op":"set","chains":[{"login":"hidden","password":5}]}"#);
    assert!(bad.contains("error") && !bad.contains("hidden"), "{bad}");
    assert_eq!(ask(r#"{"op":"stop"}"#)["ok"], Value::Null);
    assert_eq!(ask(r#"{"op":"health"}"#)["ok"]["port"], Value::Null);
}
