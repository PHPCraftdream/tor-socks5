//! Deterministic relay tests: no sockets or wall-clock sleeps.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::FutureExt;
use tokio::io::{duplex, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream, ReadBuf};
use tokio::time::{advance, timeout};

use super::{relay, RelayParty, RelayRemote, HALF_CLOSE_GRACE};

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
        HALF_CLOSE_GRACE * 2,
        relay(&mut client, &mut remote, 3, RelayRemote::Tor, b""),
    )
    .await
    .expect("shutdown must not strand the relay");
    assert!(remote.shutdown_polled);
    assert!(start.elapsed() >= HALF_CLOSE_GRACE);
    assert!(start.elapsed() < HALF_CLOSE_GRACE + std::time::Duration::from_secs(1));
    assert_eq!(result.first_closing_party, RelayParty::Client);
    assert_eq!(result.error.unwrap().kind(), io::ErrorKind::TimedOut);
    assert_eq!(result.io_error_side, RelayParty::Unknown);
}

#[tokio::test(start_paused = true)]
async fn quiet_relay_survives_then_remote_eof_starts_fixed_drain_budget() {
    let (mut client, mut sender) = duplex(32);
    let (mut remote, mut receiver) = duplex(32);
    let run = relay(&mut client, &mut remote, 4, RelayRemote::Upstream, b"");
    tokio::pin!(run);
    assert!(futures::poll!(&mut run).is_pending());
    advance(HALF_CLOSE_GRACE * 10).await;
    receiver.write_all(b"ok").await.unwrap();
    assert!(futures::poll!(&mut run).is_pending());
    let mut response = [0; 2];
    assert!(matches!(
        sender.read(&mut response).now_or_never(),
        Some(Ok(2))
    ));
    assert_eq!(&response, b"ok");
    receiver.shutdown().await.unwrap();
    assert!(futures::poll!(&mut run).is_pending());
    advance(HALF_CLOSE_GRACE / 2).await;
    sender.write_all(b"late").await.unwrap();
    assert!(futures::poll!(&mut run).is_pending());
    let result = timeout(HALF_CLOSE_GRACE * 3 / 4, run)
        .await
        .expect("traffic must not renew grace");
    assert_eq!(result.first_closing_party, RelayParty::Upstream);
    assert_eq!(result.bytes_client_to_remote, 4);
    assert_eq!(result.error.unwrap().kind(), io::ErrorKind::TimedOut);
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
