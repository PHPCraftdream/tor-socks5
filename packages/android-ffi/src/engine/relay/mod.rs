//! Copying bytes between a client and its Tor stream, and wording its errors for the log.

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use arti_wrapper::TorError;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tracing::{debug, warn};

/// How long a client may take to close once the remote has ended the stream.
const CLIENT_LINGER: Duration = Duration::from_secs(5);

/// Relays until both directions are done.
///
/// A Tor stream has no half-close: once the remote ends it, nothing can be sent, but the answer
/// may still be queued. What the client sends then is read and dropped: aborting would cut the
/// answer off, and closing a socket with unread bytes resets it.
pub(super) async fn relay<C, U>(client: &mut C, upstream: &mut U) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(TorSide {
        stream: upstream,
        refused: false,
    });
    let upload = one_way(&mut client_read, &mut upstream_write);
    let download = one_way(&mut upstream_read, &mut client_write);
    tokio::pin!(upload, download);
    tokio::select! {
        sent = &mut upload => {
            sent?;
            download.await
        }
        received = &mut download => {
            received?;
            tokio::time::timeout(CLIENT_LINGER, upload).await.unwrap_or(Ok(()))
        }
    }
}

async fn one_way<R, W>(from: &mut R, to: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tokio::io::copy(from, to).await?;
    match to.shutdown().await {
        // The other end is already gone.
        Err(error) if error.kind() == ErrorKind::NotConnected => Ok(()),
        other => other,
    }
}

/// The Tor end of a relay, where the reading side alone decides whether the stream failed.
///
/// On a stream the remote has ended, arti fails the first write with `ConnectionReset` and the
/// next ones with `NotConnected`; a broken circuit looks the same, but also fails the reads.
struct TorSide<S> {
    stream: S,
    /// A write failed: the rest is dropped.
    refused: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for TorSide<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match ready!(Pin::new(&mut self.stream).poll_read(cx, buf)) {
            // The stream was closed from this side. As an end of file, not an error: `copy`
            // drops what it has buffered on an error.
            Err(error) if error.kind() == ErrorKind::NotConnected => Poll::Ready(Ok(())),
            other => Poll::Ready(other),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TorSide<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.refused {
            match ready!(Pin::new(&mut self.stream).poll_write(cx, buf)) {
                Ok(written) => return Poll::Ready(Ok(written)),
                Err(_) => self.refused = true,
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.refused {
            self.refused = ready!(Pin::new(&mut self.stream).poll_flush(cx)).is_err();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.refused {
            self.refused = ready!(Pin::new(&mut self.stream).poll_shutdown(cx)).is_err();
        }
        Poll::Ready(Ok(()))
    }
}

/// Records why a connection failed, without naming where it went.
pub(super) fn log_failed_connection(peer: SocketAddr, error: &anyhow::Error) {
    let text = log_text(error);
    if ["handshake", "reset", "broken pipe"]
        .iter()
        .any(|client_side| text.contains(client_side))
    {
        debug!(%peer, error = %text, "connection error (client-side)");
    } else {
        warn!(%peer, error = %text, "connection error");
    }
}

/// The error as the log may show it: a failed connect names no destination.
fn log_text(error: &anyhow::Error) -> String {
    let connect = error
        .chain()
        .find_map(|cause| match cause.downcast_ref::<TorError>() {
            Some(failed @ TorError::Connect { .. }) => Some(failed),
            _ => None,
        });
    match connect {
        Some(failed) => format!("failed to connect through Tor: {}", failed.connect_kind()),
        None => format!("{error:#}"),
    }
}

#[cfg(test)]
pub(in crate::engine) mod tests;
