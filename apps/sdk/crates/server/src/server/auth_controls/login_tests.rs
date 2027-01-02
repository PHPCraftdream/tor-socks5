use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::LoginSecurity;
use crate::startup::AuthStateVerifier;

fn single_user_state(name: &str, password: &str) -> Arc<auth::AuthState> {
    Arc::new(
        auth::AuthState::build(&auth::UsersConfig {
            users: vec![auth::User {
                name: name.into(),
                hash: auth::compute_hash(password).unwrap(),
                is_enabled: true,
                allowed_onion: false,
                allowed_clients: None,
                pre_proxies: None,
                post_proxies: None,
            }],
        })
        .unwrap(),
    )
}

fn two_user_state() -> Arc<auth::AuthState> {
    Arc::new(
        auth::AuthState::build(&auth::UsersConfig {
            users: vec![
                auth::User {
                    name: "alice".into(),
                    hash: auth::compute_hash("secret-a").unwrap(),
                    is_enabled: true,
                    allowed_onion: false,
                    allowed_clients: None,
                    pre_proxies: None,
                    post_proxies: None,
                },
                auth::User {
                    name: "bob".into(),
                    hash: auth::compute_hash("secret-b").unwrap(),
                    is_enabled: true,
                    allowed_onion: false,
                    allowed_clients: None,
                    pre_proxies: None,
                    post_proxies: None,
                },
            ],
        })
        .unwrap(),
    )
}

async fn run_handshake(
    state: &Arc<auth::AuthState>,
    security: &Arc<LoginSecurity>,
    peer: IpAddr,
    username: &str,
    password: &str,
) -> Result<auth::CredentialProof, socks5_proto::VerifiedError> {
    let (mut server, mut client) = tokio::io::duplex(1024);
    let verifier = Arc::new(AuthStateVerifier {
        state: Arc::clone(state),
        peer,
        security: Arc::clone(security),
    });
    let mut payload = Vec::with_capacity(3 + username.len() + password.len());
    payload.push(1);
    payload.push(username.len() as u8);
    payload.extend_from_slice(username.as_bytes());
    payload.push(password.len() as u8);
    payload.extend_from_slice(password.as_bytes());

    let client_fut = async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 2]);

        client.write_all(&payload).await.unwrap();
        let mut status = [0u8; 2];
        client.read_exact(&mut status).await.unwrap();
        if status != [1, 0] {
            assert_eq!(status, [1, 1]);
            return false;
        }

        client
            .write_all(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        true
    };
    let server_fut = socks5_proto::accept_verified(
        &mut server,
        tokio::time::Instant::now() + Duration::from_secs(30),
        Some(verifier),
    );
    let (result, authenticated) = tokio::join!(server_fut, client_fut);
    let result = result.map(|verified| verified.into_parts().1.expect("proof on success"));
    if authenticated {
        assert!(result.is_ok());
    } else {
        assert!(matches!(
            result,
            Err(socks5_proto::VerifiedError::Handshake(
                resocks5_net::server::ServerError::Authentication(_)
            ))
        ));
    }
    result
}

#[tokio::test]
async fn twenty_concurrent_correct_logins_from_one_ip_succeed_cold_and_warm() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let state = single_user_state("alice", "secret");
        let security = Arc::new(LoginSecurity::default());
        let peer: IpAddr = "192.0.2.1".parse().unwrap();

        for _phase in ["cold", "warm"] {
            let logins = (0..20).map(|_| {
                let state = Arc::clone(&state);
                let security = Arc::clone(&security);
                tokio::spawn(async move {
                    run_handshake(&state, &security, peer, "alice", "secret").await
                })
            });
            let results = futures::future::join_all(logins).await;
            for result in results {
                let proof = result.unwrap().expect("valid login must succeed");
                assert_eq!(proof.username(), "alice");
            }
        }
    })
    .await
    .expect("20 concurrent logins timed out");
}

#[tokio::test(start_paused = true)]
async fn correct_login_succeeds_while_another_accounts_failure_is_cooling_down() {
    let state = two_user_state();
    let security = Arc::new(LoginSecurity::default());
    let peer: IpAddr = "192.0.2.1".parse().unwrap();

    assert!(run_handshake(&state, &security, peer, "alice", "wrong")
        .await
        .is_err());

    let bob = tokio::spawn({
        let state = Arc::clone(&state);
        let security = Arc::clone(&security);
        async move { run_handshake(&state, &security, peer, "bob", "secret-b").await }
    });
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        !bob.is_finished(),
        "login from cooling-down peer must wait rather than fail immediately"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let proof = bob
        .await
        .unwrap()
        .expect("valid login must succeed once cooldown expires");
    assert_eq!(proof.username(), "bob");
}

#[tokio::test(start_paused = true)]
async fn burst_of_wrong_guesses_for_warm_cached_account_is_still_throttled() {
    let state = single_user_state("alice", "secret");
    let security = Arc::new(LoginSecurity::default());
    let peer: IpAddr = "192.0.2.1".parse().unwrap();

    run_handshake(&state, &security, peer, "alice", "secret")
        .await
        .expect("warm the cache");

    assert!(run_handshake(&state, &security, peer, "alice", "guess-1")
        .await
        .is_err());
    let t0 = tokio::time::Instant::now();

    let h2 = tokio::spawn({
        let state = Arc::clone(&state);
        let security = Arc::clone(&security);
        async move { run_handshake(&state, &security, peer, "alice", "guess-2").await }
    });
    let h3 = tokio::spawn({
        let state = Arc::clone(&state);
        let security = Arc::clone(&security);
        async move { run_handshake(&state, &security, peer, "alice", "guess-3").await }
    });
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(!h2.is_finished());
    assert!(!h3.is_finished());

    tokio::time::advance(Duration::from_millis(999)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!h2.is_finished());
    assert!(!h3.is_finished());

    tokio::time::advance(Duration::from_millis(1)).await;
    // Either of the two may have queued first; the other waits one more pause.
    let (mut h2, mut h3) = (h2, h3);
    let h2_first = tokio::select! {
        result = &mut h2 => {
            assert!(result.unwrap().is_err());
            true
        }
        result = &mut h3 => {
            assert!(result.unwrap().is_err());
            false
        }
    };
    let second = if h2_first { h3 } else { h2 };
    let t2 = tokio::time::Instant::now();
    assert!(t2.duration_since(t0) >= Duration::from_secs(1));

    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!second.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(second.await.unwrap().is_err());
    let t3 = tokio::time::Instant::now();
    assert!(t3.duration_since(t2) >= Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn unknown_name_enumeration_is_bounded_from_one_ip() {
    let state = single_user_state("alice", "secret");
    let security = Arc::new(LoginSecurity::default());
    let peer: IpAddr = "192.0.2.1".parse().unwrap();

    assert!(run_handshake(&state, &security, peer, "ghost-1", "x")
        .await
        .is_err());
    let t0 = tokio::time::Instant::now();

    let h2 = tokio::spawn({
        let state = Arc::clone(&state);
        let security = Arc::clone(&security);
        async move { run_handshake(&state, &security, peer, "ghost-2", "x").await }
    });
    let h3 = tokio::spawn({
        let state = Arc::clone(&state);
        let security = Arc::clone(&security);
        async move { run_handshake(&state, &security, peer, "ghost-3", "x").await }
    });
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(!h2.is_finished());
    assert!(!h3.is_finished());

    tokio::time::advance(Duration::from_secs(1)).await;
    // Either of the two may have queued first; the other waits one more pause.
    let (mut h2, mut h3) = (h2, h3);
    let h2_first = tokio::select! {
        result = &mut h2 => {
            assert!(result.unwrap().is_err());
            true
        }
        result = &mut h3 => {
            assert!(result.unwrap().is_err());
            false
        }
    };
    let second = if h2_first { h3 } else { h2 };
    let t2 = tokio::time::Instant::now();
    assert!(t2.duration_since(t0) >= Duration::from_secs(1));

    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(!second.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(second.await.unwrap().is_err());
    let t3 = tokio::time::Instant::now();
    assert!(t3.duration_since(t2) >= Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn ipv6_same_slash_64_shares_auth_throttle_different_slash_64_does_not() {
    let state = single_user_state("alice", "secret");
    let security = Arc::new(LoginSecurity::default());
    let a1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let a2: IpAddr = "2001:db8:1:2::99".parse().unwrap();
    let b1: IpAddr = "2001:db8:1:3::1".parse().unwrap();

    assert!(run_handshake(&state, &security, a1, "alice", "wrong")
        .await
        .is_err());
    let t0 = tokio::time::Instant::now();

    let other = run_handshake(&state, &security, b1, "alice", "secret")
        .await
        .expect("different /64 must not wait on a1 cooldown");
    assert_eq!(other.username(), "alice");
    assert_eq!(tokio::time::Instant::now(), t0);

    let same = tokio::spawn({
        let state = Arc::clone(&state);
        let security = Arc::clone(&security);
        async move { run_handshake(&state, &security, a2, "alice", "secret").await }
    });
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        !same.is_finished(),
        "second address in the same /64 must share the cooldown"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let proof = same
        .await
        .unwrap()
        .expect("same /64 login must succeed after cooldown");
    assert_eq!(proof.username(), "alice");
    assert!(tokio::time::Instant::now().duration_since(t0) >= Duration::from_secs(1));
}
