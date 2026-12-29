//! SOCKS5 → HTTP CONNECT → TLS-wrapped CONNECT → echo.

use super::*;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::io::{Read, Write};
use std::net::TcpStream as BlockingStream;
use tokio::time::timeout;

const IO_LIMIT: Duration = Duration::from_secs(5);
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

fn destination(header: &[u8]) -> SocketAddr {
    let line = std::str::from_utf8(header).unwrap().lines().next().unwrap();
    line.strip_prefix("CONNECT ")
        .unwrap()
        .strip_suffix(" HTTP/1.1")
        .unwrap()
        .parse()
        .unwrap()
}

async fn middle(listener: TcpListener, reject: bool) -> SocketAddr {
    let (mut client, _) = listener.accept().await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 8192);
        header.push(client.read_u8().await.unwrap());
    }
    let next = destination(&header);
    if reject {
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap();
    } else {
        let mut upstream = TcpStream::connect(next).await.unwrap();
        client.write_all(ESTABLISHED).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
    next
}

fn bounded(socket: &BlockingStream) {
    socket.set_read_timeout(Some(IO_LIMIT)).unwrap();
    socket.set_write_timeout(Some(IO_LIMIT)).unwrap();
}

fn https(socket: BlockingStream) -> SocketAddr {
    socket.set_nonblocking(false).unwrap();
    bounded(&socket);
    // Throwaway localhost test material, not production credentials.
    let cert = CertificateDer::from_pem_slice(include_bytes!("mixed-cert.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("mixed-key.pem")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    let mut client = rustls::StreamOwned::new(connection, socket);
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 8192);
        let mut byte = [0];
        client.read_exact(&mut byte).unwrap();
        header.push(byte[0]);
    }
    let target = destination(&header);
    let mut upstream = BlockingStream::connect_timeout(&target, IO_LIMIT).unwrap();
    bounded(&upstream);
    client.write_all(ESTABLISHED).unwrap();
    client.flush().unwrap();
    let mut data = [0; 4];
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"ping");
    upstream.write_all(&data).unwrap();
    upstream.read_exact(&mut data).unwrap();
    client.write_all(&data).unwrap();
    client.conn.send_close_notify();
    client.flush().unwrap();
    target
}

async fn exercise(reject: bool) {
    let (first, asked) = proxy().await;
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = http.local_addr().unwrap();
    let tls = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let third = tls.local_addr().unwrap();
    let (target, visits) = echo().await;
    let mut spec = chain("mixed", &[&[first]]);
    spec.steps.push(vec![format!("http://{second}")]);
    spec.steps.push(vec![format!("https://{third}")]);
    let server = start(vec![spec]);
    let relay = tokio::spawn(middle(http, reject));
    let request = open(&server, "mixed", "mixed-password", target);
    if reject {
        assert!(request.await.is_none());
        assert!(timeout(Duration::from_millis(100), tls.accept())
            .await
            .is_err());
        assert!(visits.lock().unwrap().is_empty());
    } else {
        let last = tokio::spawn(async move {
            let (socket, _) = tls.accept().await.unwrap();
            tokio::task::spawn_blocking(move || https(socket.into_std().unwrap()))
                .await
                .unwrap()
        });
        assert!(request.await.is_some());
        assert_eq!(last.await.unwrap(), target);
        assert_eq!(visits.lock().unwrap().len(), 1);
    }
    assert_eq!(relay.await.unwrap(), third);
    assert_eq!(*asked.lock().unwrap(), [second.to_string()]);
}

#[test]
fn mixed_hops_tunnel_a_ping_to_echo() {
    test(async {
        timeout(Duration::from_secs(15), exercise(false))
            .await
            .unwrap()
    });
}

#[test]
fn rejected_middle_connect_never_reaches_https_or_echo() {
    test(async {
        timeout(Duration::from_secs(15), exercise(true))
            .await
            .unwrap()
    });
}
