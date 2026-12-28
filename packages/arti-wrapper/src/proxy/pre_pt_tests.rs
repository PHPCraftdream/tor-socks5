use super::*;
use std::path::PathBuf;

#[test]
#[cfg(not(target_os = "android"))]
fn bootstrap_raw_guard_rejects_pre_pt_config_before_construction() {
    let mut settings = Settings {
        pre_endpoint: Some(Socks5PreEndpoint::new(
            "127.0.0.9:1087".parse().unwrap(),
            None,
        )),
        pt_binary: Some(std::env::current_exe().unwrap()),
        stock_pt_proxy: true,
        extra_pt_protocols: vec!["obfs4".to_owned()],
        ..Default::default()
    };
    // A real transport entry is required; otherwise the guard is not exercised.
    settings.bridges = vec![
        "obfs4 192.0.2.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0"
            .parse()
            .unwrap(),
    ];
    let pre_pt_config = build_config(&settings).expect("stock pre-PT config builds");
    assert!(!pre_pt_config.transports().is_empty());
    assert!(pre_pt_config.channel().outbound_proxy().is_some());
    let error =
        pre_endpoint::checked_raw(pre_pt_config).expect_err("raw pre-PT one-shot must fail closed");
    assert!(error.to_string().contains("bootstrap_raw"));

    let plain = Settings {
        pre_endpoint: Some(Socks5PreEndpoint::new(
            "127.0.0.9:1087".parse().unwrap(),
            None,
        )),
        ..Default::default()
    };
    let plain_config = build_config(&plain).expect("plain pre config builds");
    assert!(pre_endpoint::checked_raw(plain_config).is_ok());
    assert!(pre_endpoint::checked_raw(TorClientConfig::default()).is_ok());
}

#[test]
#[cfg(not(target_os = "android"))]
fn stock_pt_pre_guard_accepts_supported_and_rejects_untrusted() {
    let endpoint = Socks5PreEndpoint::new("127.0.0.1:1080".parse().unwrap(), None);
    let mut settings = Settings {
        pre_endpoint: Some(endpoint),
        pt_binary: Some(std::env::current_exe().unwrap()),
        stock_pt_proxy: true,
        ..Default::default()
    };
    settings.bridges = vec!["192.0.2.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        .parse()
        .unwrap()];
    for protocols in [vec!["obfs4"], vec!["webtunnel"], vec!["obfs4", "webtunnel"]] {
        settings.extra_pt_protocols = protocols.into_iter().map(str::to_owned).collect();
        assert!(
            pre_endpoint::configure_pre_endpoint(&mut TorClientConfig::builder(), &settings)
                .is_ok()
        );
    }
    for bridge in [
        "obfs4 192.0.2.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0",
        "webtunnel 192.0.2.2:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=https://example.com/x ver=0.0.3",
    ] {
        let mut mixed = settings.clone();
        mixed.bridges.push(bridge.parse().unwrap());
        assert!(pre_endpoint::configure_pre_endpoint(&mut TorClientConfig::builder(), &mixed).is_ok());
    }
    settings.stock_pt_proxy = false;
    assert!(settings.validate_stock_pt_proxy().is_err());
    settings.stock_pt_proxy = true;
    settings.extra_pt_protocols.push("unknownpt".into());
    assert!(settings.validate_stock_pt_proxy().is_err());
    settings.extra_pt_protocols.pop();
    settings.pt_binary = Some(PathBuf::from("external-pt"));
    assert!(settings.validate_stock_pt_proxy().is_err());
}

#[test]
fn android_helper_trust_is_rooted_in_native_lib_dir() {
    use crate::pre_endpoint::{canonical_regular_file, packaged_helper_in};
    let dir = tempfile::tempdir().unwrap();
    let helper = dir.path().join("pt-helper");
    std::fs::write(&helper, b"").unwrap();
    let helper = canonical_regular_file(&helper).unwrap();

    // Shipped names inside the installed native library directory are trusted.
    assert!(packaged_helper_in(Some(dir.path()), &helper));
    let jni = dir.path().join("libpt-helper.so");
    std::fs::write(&jni, b"").unwrap();
    let jni = canonical_regular_file(&jni).unwrap();
    assert!(packaged_helper_in(Some(dir.path()), &jni));

    // Unknown lib dir fails closed; wrong name or wrong directory is refused.
    assert!(!packaged_helper_in(None, &helper));
    let impostor = dir.path().join("evil-pt");
    std::fs::write(&impostor, b"").unwrap();
    let impostor = canonical_regular_file(&impostor).unwrap();
    assert!(!packaged_helper_in(Some(dir.path()), &impostor));
    let outside = tempfile::tempdir().unwrap();
    let outside_helper = outside.path().join("pt-helper");
    std::fs::write(&outside_helper, b"").unwrap();
    let outside_helper = canonical_regular_file(&outside_helper).unwrap();
    assert!(!packaged_helper_in(Some(dir.path()), &outside_helper));
}

/// One SOCKS5 exchange on an accepted pre-endpoint connection: verifies
/// authenticated negotiation, consumes the CONNECT address (IPv4 or IPv6)
/// and refuses every request, returning whether the requested address was
/// the synthetic target (bootstrap may connect to directory relays too).
async fn refusing_exchange(mut peer: tokio::net::TcpStream, target: std::net::SocketAddr) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut greeting = [0u8; 2];
    peer.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting[0], 5, "не SOCKS5 приветствие");
    let mut methods = vec![0; greeting[1] as usize];
    peer.read_exact(&mut methods).await.unwrap();
    assert_eq!(
        methods,
        vec![2u8],
        "SOCKS должен предложить только парольный метод"
    );
    peer.write_all(&[5, 2]).await.unwrap();
    let mut auth = [0u8; 2];
    peer.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth[0], 1, "не подзаговор пароля");
    let mut user = vec![0; auth[1] as usize];
    peer.read_exact(&mut user).await.unwrap();
    let mut len = [0u8; 1];
    peer.read_exact(&mut len).await.unwrap();
    let mut password = vec![0; len[0] as usize];
    peer.read_exact(&mut password).await.unwrap();
    assert!(user == b"warm-user%41", "неверное имя");
    assert!(password == b"warm-secret%25%2F%", "неверный пароль");
    peer.write_all(&[1, 0]).await.unwrap();
    let mut request = [0u8; 4];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[..3], &[5, 1, 0], "не CONNECT");
    let matched = match request[3] {
        1 => {
            let mut address = [0u8; 6];
            peer.read_exact(&mut address).await.unwrap();
            std::net::SocketAddr::from((
                [address[0], address[1], address[2], address[3]],
                u16::from_be_bytes([address[4], address[5]]),
            )) == target
        }
        4 => {
            let mut address = [0u8; 18];
            peer.read_exact(&mut address).await.unwrap();
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&address[..16]);
            std::net::SocketAddr::from((
                std::net::Ipv6Addr::from(octets),
                u16::from_be_bytes([address[16], address[17]]),
            )) == target
        }
        _ => false,
    };
    // Refuse every CONNECT, including directory relays.
    let _ = peer.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let _ = peer.shutdown().await;
    matched
}

/// With no bridges configured, a plain loopback bridge line produces a
/// `ChannelMethod::Direct` target; `warm_bridge` must still route it
/// through the pre-endpoint SOCKS5 proxy with password authentication,
/// never opening a direct connection to the synthetic target even while
/// bootstrap talks to other relays through the same proxy.
#[tokio::test]
async fn no_bridge_direct_warm_fails_when_pre_proxy_refuses_connect() {
    use std::future::Future;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use tor_linkspec::{ChannelMethod, HasChanMethod};

    ensure_crypto_provider();
    let state = tempfile::tempdir().unwrap();

    // Synthetic plain loopback target: never expected to see a connection.
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = direct.local_addr().unwrap();

    // A plain bridge line (no transport prefix) must build a Direct target.
    let warm_bridge: BridgeLine = format!("{} 2222222222222222222222222222222222222222", target)
        .parse()
        .unwrap();
    let (_serialized, warm_target) =
        build_bridge_target(&warm_bridge, None).expect("target builds");
    assert!(
        matches!(warm_target.chan_method(), ChannelMethod::Direct(_)),
        "plain bridge line must produce a direct target"
    );

    let pre = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let settings = Settings {
        state_dir: Some(state.path().to_path_buf()),
        bridges: vec![],
        disable_preemptive_circuits: true,
        pre_endpoint: Some(Socks5PreEndpoint::new(
            pre.local_addr().unwrap(),
            Some(("warm-user%41".to_owned(), "warm-secret%25%2F%".to_owned())),
        )),
        ..Default::default()
    };
    let tunnel = TorTunnel::create_unbootstrapped_with(settings).unwrap();

    // One poll constructs the channel manager; afterwards warm attempts are observable.
    let mut bootstrap = Box::pin(tunnel.wait_bootstrapped());
    let waker = futures::task::noop_waker();
    assert!(bootstrap
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    let warm = tunnel.warm_bridge(&warm_bridge);
    tokio::pin!(warm);

    let mut warm_result = None;
    let mut target_seen = false;
    let mut exchanges = futures::stream::FuturesUnordered::new();
    use futures::StreamExt;
    timeout(Duration::from_secs(20), async {
        while warm_result.is_none() || !target_seen {
            tokio::select! {
                _ = bootstrap.as_mut() => {
                    panic!("неожиданное завершение bootstrap")
                },
                _ = direct.accept() => {
                    panic!("прямое подключение в обход pre-endpoint")
                },
                result = &mut warm, if warm_result.is_none() => {
                    warm_result = Some(result);
                    assert!(
                        matches!(
                            direct.poll_accept(&mut Context::from_waker(&waker)),
                            Poll::Pending
                        ),
                        "в очереди обнаружено прямое подключение warm"
                    );
                },
                result = pre.accept() => {
                    let (peer, _) = result.unwrap();
                    exchanges.push(refusing_exchange(peer, target));
                },
                Some(matched) = exchanges.next(), if !exchanges.is_empty() => {
                    target_seen |= matched;
                },
            }
        }
    })
    .await
    .expect("warm не завершил наблюдаемую попытку до истечения срока");
    assert!(target_seen, "нет CONNECT к синтетической цели");

    // Error::Connect holds a list of errors, not a standard source chain.
    match warm_result.unwrap() {
        Err(TorError::Warm { source, .. }) => match *source {
            tor_chanmgr::Error::Connect { addresses } => {
                let errors = format!("{addresses:?}");
                assert!(
                    errors.contains("SocksError(SocksStatus(CONNECTION_REFUSED))"),
                    "неожиданные причины отказа"
                );
            }
            _ => panic!("ожидался отказ SOCKS"),
        },
        _ => panic!("ожидался Warm с отказом SOCKS"),
    }

    // No direct connection may be queued after the warm attempt completes.
    assert!(
        matches!(
            direct.poll_accept(&mut Context::from_waker(&waker)),
            Poll::Pending
        ),
        "в очереди обнаружено прямое подключение warm после завершения"
    );
}

/// A genuinely closed pre-endpoint port (listener dropped) must surface a
/// `TorError::Warm` connect failure — not `ChanMgrUnavailable` — and must
/// never fall back to a direct connection to the synthetic target.
#[tokio::test]
async fn no_bridge_direct_warm_fails_when_pre_proxy_port_is_closed() {
    use std::future::Future;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use tor_linkspec::{ChannelMethod, HasChanMethod};

    ensure_crypto_provider();
    let state = tempfile::tempdir().unwrap();

    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = direct.local_addr().unwrap();

    let warm_bridge: BridgeLine = format!("{} 2222222222222222222222222222222222222222", target)
        .parse()
        .unwrap();
    let (_serialized, warm_target) =
        build_bridge_target(&warm_bridge, None).expect("target builds");
    assert!(
        matches!(warm_target.chan_method(), ChannelMethod::Direct(_)),
        "plain bridge line must produce a direct target"
    );

    // Bind, capture the address, then drop: the port is genuinely closed.
    let pre = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pre_addr = pre.local_addr().unwrap();
    drop(pre);

    let settings = Settings {
        state_dir: Some(state.path().to_path_buf()),
        bridges: vec![],
        disable_preemptive_circuits: true,
        pre_endpoint: Some(Socks5PreEndpoint::new(
            pre_addr,
            Some(("warm-user%41".to_owned(), "warm-secret%25%2F%".to_owned())),
        )),
        ..Default::default()
    };
    let tunnel = TorTunnel::create_unbootstrapped_with(settings).unwrap();

    let mut bootstrap = Box::pin(tunnel.wait_bootstrapped());
    let waker = futures::task::noop_waker();
    assert!(bootstrap
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    let warm = tunnel.warm_bridge(&warm_bridge);
    tokio::pin!(warm);

    let warm_result = timeout(Duration::from_secs(20), async {
        tokio::select! {
            _ = bootstrap.as_mut() => {
                panic!("неожиданное завершение bootstrap")
            },
            _ = direct.accept() => {
                panic!("прямое подключение в обход pre-endpoint")
            },
            result = &mut warm => result,
        }
    })
    .await
    .expect("warm не завершился до истечения срока");

    assert!(
        matches!(warm_result, Err(TorError::Warm { .. })),
        "ожидалась ошибка Warm при закрытом pre-endpoint"
    );
    assert!(
        !matches!(warm_result, Err(TorError::ChanMgrUnavailable(_))),
        "недоступный pre-endpoint не должен выглядеть как недоступный ChanMgr"
    );

    assert!(
        matches!(
            direct.poll_accept(&mut Context::from_waker(&waker)),
            Poll::Pending
        ),
        "в очереди обнаружено прямое подключение warm после завершения"
    );
}

#[tokio::test]
async fn bootstrap_fails_closed_when_pre_proxy_selects_anonymous_method() {
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    ensure_crypto_provider();
    let state = tempfile::tempdir().unwrap();
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = trap.local_addr().unwrap();
    let trap_bridge: BridgeLine = format!("{} 3333333333333333333333333333333333333333", target)
        .parse()
        .unwrap();
    let pre = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let settings = Settings {
        state_dir: Some(state.path().to_path_buf()),
        bridges: vec![trap_bridge],
        disable_preemptive_circuits: true,
        pre_endpoint: Some(Socks5PreEndpoint::new(
            pre.local_addr().unwrap(),
            Some(("warm-user%41".to_owned(), "warm-secret%25%2F%".to_owned())),
        )),
        ..Default::default()
    };
    let tunnel = TorTunnel::create_unbootstrapped_with(settings).unwrap();

    timeout(Duration::from_secs(20), async {
        tokio::select! {
            _ = tunnel.wait_bootstrapped() => panic!("bootstrap ended"),
            _ = trap.accept() => panic!("direct"),
            _ = async {
                let (mut peer, _) = pre.accept().await.unwrap();
                let mut greeting = [0u8; 3];
                peer.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 2]);
                peer.write_all(&[5, 0]).await.unwrap();
                match peer.read(&mut [0u8; 1]).await {
                    Ok(0) => (),
                    Err(e) if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) => (),
                    _ => panic!("expected close without CONNECT"),
                }
            } => {}
        }
    })
    .await
    .unwrap();

    let waker = futures::task::noop_waker();
    assert!(matches!(
        trap.poll_accept(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
}
