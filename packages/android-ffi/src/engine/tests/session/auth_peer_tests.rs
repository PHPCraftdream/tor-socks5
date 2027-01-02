//! Regression: the Android session must verify credentials with the real peer
//! address, so an `init` account restricted by `allowed_clients` cannot be
//! claimed from another address.

use super::bridges::{handle_connection_with_egress, EgressConnector};
use super::*;

use auth::{AuthState, User, UsersConfig, INIT_SENTINEL};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Records that egress was dialled and always fails the dial.
struct DialRecorder {
    dialed: Arc<AtomicBool>,
}

impl EgressConnector for DialRecorder {
    async fn open_egress(
        self,
        _target: HostPort<'_>,
        _account_post: Option<&PoolOverride>,
    ) -> Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> {
        self.dialed.store(true, Ordering::SeqCst);
        Err::<tokio::net::TcpStream, _>(anyhow::anyhow!("injected egress failure"))
    }
}

fn init_state(users_path: &std::path::Path, allowed: &str) -> Arc<AuthState> {
    let user = User {
        name: "alice".into(),
        hash: INIT_SENTINEL.into(),
        is_enabled: true,
        allowed_onion: false,
        allowed_clients: Some(allowed.parse().expect("valid allow-list")),
        pre_proxies: None,
        post_proxies: None,
    };
    let users = UsersConfig { users: vec![user] };
    users.save(users_path).unwrap();
    Arc::new(AuthState::build_persistent(&users, users_path.to_path_buf()).unwrap())
}

/// HTTP CONNECT with Basic alice:hunter2, peer fixed by the test.
async fn login_from(
    state: Arc<AuthState>,
    peer: IpAddr,
    dialed: Arc<AtomicBool>,
) -> (Result<()>, Vec<u8>) {
    let (server, mut client) = tokio::io::duplex(2048);
    client
        .write_all(
            b"CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U6aHVudGVyMg==\r\n\r\n",
        )
        .await
        .unwrap();
    let result =
        handle_connection_with_egress(server, peer, Some(state), false, DialRecorder { dialed })
            .await;
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    (result, reply)
}

#[tokio::test]
async fn init_account_from_a_peer_outside_its_list_is_not_claimed() {
    let dir = tempfile::tempdir().unwrap();
    let users_path = dir.path().join("users.ktav");
    let state = init_state(&users_path, "192.0.2.1");
    let dialed = Arc::new(AtomicBool::new(false));

    let (result, reply) = login_from(state, "192.0.2.2".parse().unwrap(), dialed.clone()).await;

    assert!(
        result.is_err(),
        "authentication from a denied peer must fail"
    );
    assert!(
        reply.starts_with(b"HTTP/1.1 407 "),
        "denied peer must get the same refusal as a wrong password: {reply:?}"
    );
    assert!(!dialed.load(Ordering::SeqCst));
    let reloaded = UsersConfig::load(&users_path).unwrap();
    assert_eq!(
        reloaded.find("alice").unwrap().hash,
        INIT_SENTINEL,
        "a denied peer must not claim the init account"
    );
}

#[tokio::test]
async fn init_account_from_an_allowed_peer_is_claimed() {
    let dir = tempfile::tempdir().unwrap();
    let users_path = dir.path().join("users.ktav");
    let state = init_state(&users_path, "192.0.2.1");
    let dialed = Arc::new(AtomicBool::new(false));

    let (result, reply) = login_from(state, "192.0.2.1".parse().unwrap(), dialed.clone()).await;

    assert!(
        dialed.load(Ordering::SeqCst),
        "allowed peer must reach egress"
    );
    assert!(
        reply.starts_with(b"HTTP/1.1 502 "),
        "injected egress failure reply: {reply:?}"
    );
    assert!(result.is_err(), "injected egress failure is reported");
    let reloaded = UsersConfig::load(&users_path).unwrap();
    let hash = &reloaded.find("alice").unwrap().hash;
    assert_ne!(hash, INIT_SENTINEL, "allowed peer claims the init account");
    let admitted = AuthState::build(&reloaded).unwrap();
    assert!(admitted
        .verify_proof_from("alice", "hunter2", Some("192.0.2.1".parse().unwrap()))
        .unwrap()
        .is_some());
}
