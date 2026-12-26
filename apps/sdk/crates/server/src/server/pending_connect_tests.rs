use super::*;
use tokio::io::AsyncReadExt;

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    (client, listener.accept().await.unwrap().0)
}

#[tokio::test]
async fn early_bytes_survive_pending_connect_and_fin() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut client, mut server) = pair().await;
        let (release, gate) = tokio::sync::oneshot::channel();
        {
            let attempt = connect_while_open(&server, &[], gate);
            tokio::pin!(attempt);
            // Poll the dial before sending any data, then again with a ready peek.
            tokio::select! {
                biased;
                _ = &mut attempt => panic!("dial finished before release"),
                () = std::future::ready(()) => {}
            }
            client.write_all(b"early").await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(server.peek(&mut [0]).await.unwrap(), 1);
            tokio::select! {
                biased;
                _ = &mut attempt => panic!("early data cancelled the dial"),
                () = std::future::ready(()) => {}
            }
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::select! {
                biased;
                _ = &mut attempt => panic!("periodic probe cancelled a half-close"),
                () = std::future::ready(()) => {}
            }
            tokio::time::resume();
            release.send(42).unwrap();
            assert_eq!(attempt.await.unwrap().unwrap(), 42);
        }
        let mut bytes = Vec::new();
        server.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"early");
    })
    .await
    .expect("early data must not stall the dial");
}

#[tokio::test]
async fn fin_cancels_pending_dial_only_without_pipeline() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut client, server) = pair().await;
        let (release, gate) = tokio::sync::oneshot::channel::<()>();
        let (result, ()) = tokio::join!(
            biased;
            connect_while_open(&server, &[], gate),
            async { client.shutdown().await.unwrap() },
        );
        assert!(result.is_none());
        assert!(release.is_closed());
        tokio::time::pause();
        let dial = tokio::time::sleep(Duration::from_secs(2));
        assert_eq!(connect_while_open(&server, b"prefix", dial).await, Some(()));
    })
    .await
    .expect("FIN must release a pending dial");
}

#[tokio::test]
async fn later_reset_cancels_pending_dial_after_early_data() {
    for (pipeline, queued) in [(true, false), (false, true), (true, true)] {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut client, server) = pair().await;
            if queued {
                client.write_all(b"early").await.unwrap();
                assert_eq!(server.peek(&mut [0]).await.unwrap(), 1);
            }
            let prefix: &[u8] = if pipeline { b"prefix" } else { b"" };
            let (release, gate) = tokio::sync::oneshot::channel::<()>();
            let attempt = connect_while_open(&server, prefix, gate);
            tokio::pin!(attempt);
            // Drive the initial probe before resetting, not just before await.
            tokio::select! {
                biased;
                _ = &mut attempt => panic!("live client cancelled dial"),
                () = std::future::ready(()) => {}
            }
            client.set_zero_linger().unwrap();
            drop(client);
            assert!(attempt.await.is_none());
            assert!(release.is_closed());
        })
        .await
        .expect("later RST must release the pending dial");
    }
}
