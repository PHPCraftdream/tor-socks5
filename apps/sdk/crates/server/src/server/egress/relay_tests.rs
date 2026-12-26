//! Deterministic relay tests: no sockets or wall-clock sleeps.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::FutureExt;
use tokio::io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream, ReadBuf};
use tokio::time::{advance, timeout};

use super::{relay, RelayParty, RelayRemote, HALF_CLOSE_IDLE};

#[tokio::test(start_paused = true)]
async fn buffered_pipeline_reaches_peer_before_any_client_read_or_eof() {
    let (mut client, _idle_client) = duplex(32);
    let (wire, mut peer) = duplex(32);
    let mut remote = BufStream::new(wire);
    let mut request = [0; 4];
    // Negative control: Tokio doesn't know about the pre-copy buffered write.
    remote.write_all(b"ping").await.unwrap();
    {
        let copy = tokio::io::copy_bidirectional(&mut client, &mut remote);
        tokio::pin!(copy);
        assert!(futures::poll!(&mut copy).is_pending());
        assert!(peer.read(&mut request).now_or_never().is_none());
    }

    let (wire, mut peer) = duplex(32);
    let mut remote = BufStream::new(wire);
    let run = relay(&mut client, &mut remote, 1, RelayRemote::Tor, b"ping");
    tokio::pin!(run);
    assert!(futures::poll!(&mut run).is_pending());
    assert!(matches!(
        peer.read(&mut request).now_or_never(),
        Some(Ok(4))
    ));
    assert_eq!(&request, b"ping");
}

#[derive(Default)]
struct MockIo {
    cells: &'static [u8],
    error: Option<io::Error>,
    writes: Vec<Vec<u8>>,
    block_first_write: bool,
    stall_shutdown: bool,
    shutdown_polled: bool,
}

impl AsyncRead for MockIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some((&byte, rest)) = self.cells.split_first() {
            buf.put_slice(&[byte]);
            self.cells = rest;
        } else if let Some(error) = self.error.take() {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MockIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if std::mem::take(&mut self.block_first_write) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.writes.push(bytes.to_vec());
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown_polled = true;
        if self.stall_shutdown {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[tokio::test]
async fn ready_tor_cells_share_one_write_without_losing_terminal_error() {
    for (kind, party, writes) in [
        (RelayRemote::Tor, RelayParty::Tor, 1),
        (RelayRemote::Upstream, RelayParty::Upstream, 8),
    ] {
        let mut client = MockIo::default();
        let mut remote = MockIo {
            cells: b"response",
            error: Some(io::ErrorKind::InvalidData.into()),
            ..MockIo::default()
        };
        let result = relay(&mut client, &mut remote, 2, kind, b"").await;
        assert_eq!(client.writes.len(), writes);
        assert_eq!(client.writes.concat(), b"response");
        assert_eq!(result.bytes_remote_to_client, 8);
        assert_eq!(result.error.unwrap().kind(), io::ErrorKind::InvalidData);
        assert_eq!(result.io_error_side, party);
    }
}

#[tokio::test(start_paused = true)]
async fn first_eof_bounds_even_permanently_pending_shutdown() {
    let mut client = MockIo::default();
    let mut remote = MockIo {
        stall_shutdown: true,
        ..MockIo::default()
    };
    let start = tokio::time::Instant::now();
    let result = timeout(
        HALF_CLOSE_IDLE * 2,
        relay(&mut client, &mut remote, 3, RelayRemote::Tor, b""),
    )
    .await
    .expect("shutdown must not strand the relay");
    assert!(remote.shutdown_polled);
    assert!(start.elapsed() >= HALF_CLOSE_IDLE);
    assert!(start.elapsed() < HALF_CLOSE_IDLE + std::time::Duration::from_secs(1));
    assert_eq!(result.first_closing_party, RelayParty::Client);
    assert_eq!(result.error.unwrap().kind(), io::ErrorKind::TimedOut);
    assert_eq!(result.io_error_side, RelayParty::Unknown);
}

#[tokio::test(start_paused = true)]
async fn quiet_relay_has_no_deadline_until_first_eof() {
    assert_eq!(HALF_CLOSE_IDLE, std::time::Duration::from_secs(300));
    let (mut client, _sender) = duplex(32);
    let (mut remote, mut receiver) = duplex(32);
    let run = relay(&mut client, &mut remote, 4, RelayRemote::Upstream, b"");
    tokio::pin!(run);
    assert!(futures::poll!(&mut run).is_pending());
    advance(HALF_CLOSE_IDLE * 10).await;
    assert!(futures::poll!(&mut run).is_pending());
    receiver.shutdown().await.unwrap();
    assert!(futures::poll!(&mut run).is_pending());
    let start = tokio::time::Instant::now();
    let result = timeout(HALF_CLOSE_IDLE * 2, run).await.unwrap();
    assert!(start.elapsed() >= HALF_CLOSE_IDLE);
    assert!(start.elapsed() < HALF_CLOSE_IDLE + std::time::Duration::from_secs(1));
    assert_eq!(result.first_closing_party, RelayParty::Upstream);
    assert_eq!(result.error.unwrap().kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn active_half_close_drains_to_completion_in_either_direction() {
    for first in [RelayParty::Client, RelayParty::Upstream] {
        let (mut client, mut a) = duplex(32);
        let (mut remote, mut b) = duplex(32);
        let (sender, receiver) = if first == RelayParty::Client {
            (&mut b, &mut a)
        } else {
            (&mut a, &mut b)
        };
        receiver.shutdown().await.unwrap();
        let run = relay(&mut client, &mut remote, 6, RelayRemote::Upstream, b"");
        tokio::pin!(run);
        assert!(futures::poll!(&mut run).is_pending());
        for byte in 1..=4 {
            advance(HALF_CLOSE_IDLE * 3 / 4).await;
            assert!(futures::poll!(&mut run).is_pending());
            sender.write_all(&[byte]).await.unwrap();
            assert!(futures::poll!(&mut run).is_pending());
            assert_eq!(receiver.read_u8().now_or_never().unwrap().unwrap(), byte);
        }
        sender.shutdown().await.unwrap();
        let result = timeout(HALF_CLOSE_IDLE, run).await.unwrap();
        assert!(result.error.is_none());
        assert_eq!(result.first_closing_party, first);
        assert_eq!(
            result.bytes_client_to_remote + result.bytes_remote_to_client,
            4
        );
    }
}

#[tokio::test(start_paused = true)]
async fn client_eof_during_backpressure_cannot_excuse_earlier_tor_failure() {
    for error in [
        io::Error::from(tor_proto::Error::CircuitClosed),
        io::Error::from(io::ErrorKind::NotConnected),
    ] {
        let kind = error.kind();
        let (mut client, mut peer) = duplex(7);
        client.write_all(b"blocked").await.unwrap();
        let mut remote = MockIo {
            cells: b"payload",
            error: Some(error),
            ..MockIo::default()
        };
        let result = {
            let run = relay(&mut client, &mut remote, 7, RelayRemote::Tor, b"");
            tokio::pin!(run);
            // Tor returns all cells and the error synchronously; client write stalls.
            assert!(futures::poll!(&mut run).is_pending());
            peer.shutdown().await.unwrap();
            assert!(futures::poll!(&mut run).is_pending());
            let mut bytes = [0; 7];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"blocked");
            timeout(HALF_CLOSE_IDLE, run).await.unwrap()
        };
        assert!(remote.shutdown_polled);
        assert_eq!(result.first_closing_party, RelayParty::Client);
        assert_eq!(result.bytes_remote_to_client, 7);
        assert_eq!(result.io_error_side, RelayParty::Tor);
        assert_eq!(result.error.unwrap().kind(), kind);
        let mut bytes = [0; 7];
        peer.read_exact(&mut bytes).now_or_never().unwrap().unwrap();
        assert_eq!(&bytes, b"payload");
    }
}

#[tokio::test(start_paused = true)]
async fn blocked_writer_drains_before_deferred_error() {
    let mut client = MockIo {
        block_first_write: true,
        ..MockIo::default()
    };
    let mut remote = MockIo {
        cells: b"payload",
        error: Some(io::ErrorKind::InvalidData.into()),
        ..MockIo::default()
    };
    let result = relay(&mut client, &mut remote, 5, RelayRemote::Tor, b"").await;
    assert_eq!(client.writes.concat(), b"payload");
    assert_eq!(result.error.unwrap().kind(), io::ErrorKind::InvalidData);
    assert_eq!(result.io_error_side, RelayParty::Tor);
}
