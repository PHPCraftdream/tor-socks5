//! Copying bytes between a client and its Tor stream, and wording its errors for the log.

use std::io::{self, ErrorKind};

use arti_wrapper::TorError;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Relays until both directions are done.
///
/// A Tor stream has no half-close: once either side ends it, arti answers `NotConnected`. That is
/// how a connection ends, not a failure, and it must not cut off what the other direction still
/// has to deliver. Any other error ends both directions at once.
pub(super) async fn relay<C, U>(client: &mut C, upstream: &mut U) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    tokio::try_join!(
        one_way(&mut client_read, &mut upstream_write),
        one_way(&mut upstream_read, &mut client_write),
    )?;
    Ok(())
}

async fn one_way<R, W>(from: &mut R, to: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    ended(tokio::io::copy(from, to).await.map(drop))?;
    // No more is coming, also when the source ended with `NotConnected`.
    ended(to.shutdown().await)
}

fn ended(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == ErrorKind::NotConnected => Ok(()),
        other => other,
    }
}

/// The error as the log may show it: a failed connect names no destination.
pub(super) fn log_text(error: &anyhow::Error) -> String {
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
mod tests {
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, ReadBuf};

    use super::*;

    /// Answers like arti's `DataStream`: no half-close, `NotConnected` once it is over.
    #[derive(Default)]
    struct TorStream {
        /// What the remote sent before it ended the stream.
        cells: VecDeque<Vec<u8>>,
        /// The remote ended the stream: nothing more can be sent to it.
        ended: bool,
        /// Why a read fails once the cells are gone.
        failure: Option<ErrorKind>,
        closed: bool,
        reader: Option<Waker>,
    }

    impl AsyncRead for TorStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(mut cell) = self.cells.pop_front() {
                let rest = cell.split_off(cell.len().min(buf.remaining()));
                buf.put_slice(&cell);
                if !rest.is_empty() {
                    self.cells.push_front(rest);
                }
                return Poll::Ready(Ok(()));
            }
            if self.closed {
                return Poll::Ready(Err(ErrorKind::NotConnected.into()));
            }
            if let Some(kind) = self.failure {
                return Poll::Ready(Err(kind.into()));
            }
            if self.ended {
                return Poll::Ready(Ok(()));
            }
            self.reader = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for TorStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.ended || self.closed {
                return Poll::Ready(Err(ErrorKind::NotConnected.into()));
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.closed {
                return Poll::Ready(Err(ErrorKind::NotConnected.into()));
            }
            self.closed = true;
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    async fn within<F: std::future::Future>(future: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .expect("the relay ends")
    }

    #[tokio::test]
    async fn a_client_that_closes_first_ends_the_relay_cleanly() {
        let (mut client, mut far) = tokio::io::duplex(64);
        let mut upstream = TorStream::default();
        far.shutdown().await.unwrap();
        within(relay(&mut client, &mut upstream)).await.unwrap();
        assert!(upstream.closed);
    }

    #[tokio::test]
    async fn late_client_bytes_do_not_cut_off_the_rest_of_the_answer() {
        let (mut client, mut far) = tokio::io::duplex(64);
        let answer: Vec<u8> = (0..32 * 1024).map(|i| i as u8).collect();
        let mut upstream = TorStream {
            cells: answer.chunks(498).map(<[u8]>::to_vec).collect(),
            ended: true,
            ..Default::default()
        };
        far.write_all(b"one more request").await.unwrap();

        let mut received = Vec::new();
        let (relayed, read) = within(async {
            tokio::join!(
                relay(&mut client, &mut upstream),
                far.read_to_end(&mut received)
            )
        })
        .await;

        relayed.unwrap();
        read.unwrap();
        assert_eq!(received, answer);
    }

    #[tokio::test]
    async fn a_real_failure_ends_both_directions() {
        let (mut client, _far) = tokio::io::duplex(64);
        let mut upstream = TorStream {
            failure: Some(ErrorKind::ConnectionReset),
            ..Default::default()
        };
        let error = within(relay(&mut client, &mut upstream)).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    }
}
