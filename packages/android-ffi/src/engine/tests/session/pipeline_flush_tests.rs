//! Regression: the Android session must flush pipelined client bytes after
//! the Established reply, so a client that sends CONNECT and data in one write
//! is not stalled waiting for another client byte.

use super::bridges::{handle_connection_with_egress, EgressConnector};
use super::*;

use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Upstream that holds writes until `poll_flush` and then serves them back
/// (as an echo), modelling a buffered Tor stream.
#[derive(Default)]
struct FlushGatedUpstream {
    pending: Vec<u8>,
    flushed: Vec<u8>,
}

impl AsyncWrite for FlushGatedUpstream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.pending.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let pending = std::mem::take(&mut self.pending);
        self.flushed.extend_from_slice(&pending);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for FlushGatedUpstream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = buf.remaining().min(self.flushed.len());
        if n == 0 {
            return Poll::Pending;
        }
        let chunk: Vec<u8> = self.flushed.drain(..n).collect();
        buf.put_slice(&chunk);
        Poll::Ready(Ok(()))
    }
}

struct ReadyEcho(FlushGatedUpstream);

impl EgressConnector for ReadyEcho {
    async fn open_egress(
        self,
        _target: HostPort<'_>,
        _account_post: Option<&PoolOverride>,
    ) -> Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> {
        Ok(self.0)
    }
}

#[tokio::test(start_paused = true)]
async fn pipelined_data_reaches_the_upstream_without_a_further_client_byte() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (server, mut client) = tokio::io::duplex(2048);
        let handler = tokio::spawn(handle_connection_with_egress(
            server,
            std::net::Ipv4Addr::LOCALHOST.into(),
            None,
            false,
            ReadyEcho(FlushGatedUpstream::default()),
        ));
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\npayload")
            .await
            .unwrap();
        let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let mut reply = vec![0; established.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, established);
        let mut echoed = vec![0; b"payload".len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"payload");
        handler.abort();
    })
    .await
    .expect("pipelined payload must reach the upstream without another client byte");
}
