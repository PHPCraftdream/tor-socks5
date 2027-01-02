//! Bidirectional local forwarding for accepted onion-service streams.
//!
//! Deliberately Tor-free: `forward` is generic over any tokio
//! `AsyncRead + AsyncWrite + Unpin` pair, so it is unit-tested with
//! `tokio::io::duplex` and a real loopback echo listener, without arti.
//!
//! The copy is hand-rolled instead of `copy_bidirectional` so both halves
//! share one activity clock guarded by ONE pair-level timer: a connection
//! with no traffic in either direction is torn down after
//! [`FORWARD_IDLE_TIMEOUT`] (a hostile or wedged client must not hold a
//! permit and two sockets forever), while active transfers run unbounded and
//! half-close (FIN) still propagates. The clock advances after every read,
//! every write — partial write progress included — and every completed
//! flush, because a peer that stopped reading wedges the write half; the
//! pair timer is what ends it, and it also covers a waiting flush.
//!
//! Each direction writes and flushes the way `copy_bidirectional` does:
//! more input that is immediately available is read and written first, and
//! the writer is flushed only when the reader pauses. A writer that buffers
//! (Arti's `DataStream` holds a partly filled cell) therefore delivers the
//! tail promptly instead of keeping it until close or the idle timeout, and
//! a continuous stream is not split into partial cells by a flush after
//! every write.

use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Idle time after which a forwarding pair with no traffic in either
/// direction is torn down.
const FORWARD_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Copy in both directions between an accepted onion stream and the local
/// target connection until both halves are closed or the pair goes idle.
pub(crate) async fn forward<S, T>(client: S, target: T) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    forward_with_idle_timeout(client, target, FORWARD_IDLE_TIMEOUT).await
}

/// Like [`forward`], with an explicit idle timeout (tests inject a short one
/// and drive a paused clock).
async fn forward_with_idle_timeout<S, T>(
    client: S,
    target: T,
    idle: Duration,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut target_read, mut target_write) = tokio::io::split(target);
    // Milliseconds since the pair started at the most recent completed
    // read/write in either direction — one shared activity clock.
    let last = Arc::new(AtomicU64::new(0));
    let start = tokio::time::Instant::now();
    // One pair-level idle deadline around BOTH halves: the loop polls the
    // joined copy until it ends, and the timer observes the shared clock —
    // any read or write (partial progress included) moves it and re-arms.
    // On timeout the join future is dropped, tearing down the whole pair.
    let pair = async {
        tokio::try_join!(
            copy_half(&mut client_read, &mut target_write, &last, start),
            copy_half(&mut target_read, &mut client_write, &last, start),
        )?;
        Ok(())
    };
    tokio::pin!(pair);
    loop {
        let last_snapshot = last.load(Ordering::Relaxed);
        let deadline = start + Duration::from_millis(last_snapshot) + idle;
        tokio::select! {
            biased;
            // Timer first: once the deadline has fired, later-arriving data
            // (or a dropped peer) must not mask the idle timeout.
            () = tokio::time::sleep_until(deadline) => {
                if last.load(Ordering::Relaxed) != last_snapshot {
                    continue; // activity happened while sleeping: re-arm
                }
                return Err(idle_timeout_error());
            }
            result = &mut pair => return result,
        }
    }
}

/// The idle error the pair timer returns.
fn idle_timeout_error() -> std::io::Error {
    std::io::Error::new(ErrorKind::TimedOut, "onion service forwarding idle timeout")
}

/// Copy one direction with NO timer of its own; the pair-level deadline
/// guards both halves, including a flush that cannot finish. EOF propagates
/// the half-close.
async fn copy_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    last: &AtomicU64,
    start: tokio::time::Instant,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 8 * 1024];
    let mut filled = 0usize;
    let mut written = 0usize;
    let mut need_flush = false;
    let mut read_eof = false;
    let mut reader = Pin::new(reader);
    let mut writer = Pin::new(writer);
    std::future::poll_fn(|cx| -> Poll<std::io::Result<()>> {
        loop {
            // Read while there is room. Input that is available immediately
            // is written before any flush, so a continuous stream is not
            // split into partial cells by a flush after every write.
            if filled < buf.len() && !read_eof {
                let mut read_buf = ReadBuf::new(&mut buf);
                read_buf.set_filled(filled);
                match reader.as_mut().poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let now_filled = read_buf.filled().len();
                        if now_filled == filled {
                            read_eof = true;
                        } else {
                            filled = now_filled;
                            last.store(elapsed_millis(start), Ordering::Relaxed);
                        }
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {
                        // No input is ready. Once everything read has been
                        // written, flush so a buffering writer (Arti's
                        // DataStream keeps a partly filled cell) delivers the
                        // tail; the flush wait is covered by the pair idle
                        // timeout, and a completed flush counts as activity.
                        if written == filled {
                            if need_flush {
                                match writer.as_mut().poll_flush(cx) {
                                    Poll::Ready(Ok(())) => {
                                        need_flush = false;
                                        last.store(elapsed_millis(start), Ordering::Relaxed);
                                    }
                                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                    Poll::Pending => return Poll::Pending,
                                }
                            }
                            return Poll::Pending;
                        }
                    }
                }
            }
            // Write what was read; partial writes count as activity.
            while written < filled {
                match writer.as_mut().poll_write(cx, &buf[written..filled]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            ErrorKind::WriteZero,
                            "onion service forwarding: write half returned zero bytes",
                        )));
                    }
                    Poll::Ready(Ok(count)) => {
                        written += count;
                        need_flush = true;
                        last.store(elapsed_millis(start), Ordering::Relaxed);
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            written = 0;
            filled = 0;
            if read_eof {
                // Flush the tail, then let the caller shut the half down.
                if need_flush {
                    match writer.as_mut().poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            need_flush = false;
                            last.store(elapsed_millis(start), Ordering::Relaxed);
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                return Poll::Ready(Ok(()));
            }
        }
    })
    .await?;
    // EOF: propagate the half-close.
    writer.as_mut().shutdown().await
}

fn elapsed_millis(start: tokio::time::Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod flush_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Semaphore;

    const BUF: usize = 4096;
    /// Short idle timeout used by the paused-clock tests.
    const TEST_IDLE: Duration = Duration::from_secs(10);

    /// Echo task: copies everything back until EOF.
    async fn echo(mut stream: tokio::net::TcpStream) -> std::io::Result<()> {
        let mut buf = vec![0u8; BUF];
        loop {
            let read = stream.read(&mut buf).await?;
            if read == 0 {
                return Ok(());
            }
            stream.write_all(&buf[..read]).await?;
        }
    }

    #[tokio::test]
    async fn duplex_forward_moves_data_both_ways() {
        // forward() bridges two in-memory pipes: `client` plays the onion
        // client, `server` plays the local target.
        let (mut client, client_to_fwd) = tokio::io::duplex(BUF);
        let (fwd_to_server, mut server) = tokio::io::duplex(BUF);
        let task = tokio::spawn(forward(client_to_fwd, fwd_to_server));

        // Client → target.
        client.write_all(b"ping").await.expect("write");
        client.flush().await.expect("flush");
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");

        // Target → client.
        server.write_all(b"pong").await.expect("write");
        server.flush().await.expect("flush");
        client.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"pong");

        // duplex shutdown is a no-op: dropping both ends is the EOF signal
        drop(client);
        drop(server);
        task.await.expect("forward").expect("no io error");
    }

    #[tokio::test]
    async fn duplex_forward_propagates_close() {
        let (client, client_to_fwd) = tokio::io::duplex(BUF);
        let (fwd_to_server, server) = tokio::io::duplex(BUF);
        let task = tokio::spawn(forward(client_to_fwd, fwd_to_server));
        // Dropping one end must terminate the forward loop: the half-close
        // propagates EOF to the other side.
        drop(client);
        drop(server);
        task.await.expect("forward").expect("no io error");
    }

    /// Just under the idle window: advancing the full window would fire the
    /// deadline before the exchange can reset the shared clock.
    const NEAR_IDLE: Duration = Duration::from_millis(9_000);

    #[tokio::test(start_paused = true)]
    async fn an_active_pair_survives_repeated_near_idle_windows() {
        let (mut client, client_to_fwd) = tokio::io::duplex(BUF);
        let (fwd_to_server, mut server) = tokio::io::duplex(BUF);
        let task = tokio::spawn(forward_with_idle_timeout(
            client_to_fwd,
            fwd_to_server,
            TEST_IDLE,
        ));

        // Exchanges spaced almost one idle window apart keep the shared
        // clock alive: every completed write resets it.
        for round in 0..3u8 {
            tokio::time::advance(NEAR_IDLE).await;
            let payload = [round; 4];
            client.write_all(&payload).await.expect("write");
            client.flush().await.expect("flush");
            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.expect("read");
            assert_eq!(&buf, &payload);
        }

        drop(client);
        drop(server);
        task.await.expect("join").expect("no io error");
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_pair_is_torn_down_with_a_timeout_error() {
        let (client, client_to_fwd) = tokio::io::duplex(BUF);
        let (fwd_to_server, server) = tokio::io::duplex(BUF);
        let task = tokio::spawn(forward_with_idle_timeout(
            client_to_fwd,
            fwd_to_server,
            TEST_IDLE,
        ));
        // Open and silent: the deadline fires with nothing to re-arm from.
        // Let the task poll once first so `start` is captured before the
        // clock advances.
        tokio::task::yield_now().await;
        tokio::time::advance(TEST_IDLE * 2).await;
        drop(client);
        drop(server);
        let error = task
            .await
            .expect("join")
            .expect_err("the idle pair must fail");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
    }

    /// Regression: a large response wedges forwarding until the pair idle
    /// deadline.
    #[tokio::test(start_paused = true)]
    async fn a_wedged_write_half_times_out_the_whole_pair() {
        let (mut client, client_to_fwd) = tokio::io::duplex(1);
        let (fwd_to_server, mut server) = tokio::io::duplex(64);
        let task = tokio::spawn(forward_with_idle_timeout(
            client_to_fwd,
            fwd_to_server,
            TEST_IDLE,
        ));

        let answer = [7u8; 32];
        tokio::time::timeout(TEST_IDLE, server.write_all(&answer))
            .await
            .expect("server write completes after its first byte is drained")
            .expect("server write");
        let mut first = [0u8; 1];
        client.read_exact(&mut first).await.expect("first byte");
        assert_eq!(first, [7]);

        let timed_out = tokio::time::timeout(TEST_IDLE * 2, task)
            .await
            .expect("forwarding task should time out")
            .expect("join");
        assert_eq!(
            timed_out.expect_err("idle pair must fail").kind(),
            ErrorKind::TimedOut
        );
        drop(client);
        drop(server);
    }

    /// Partial writes count as activity; periodic one-byte reads keep the
    /// stalled pair alive, then silence lets the pair-level timeout fire.
    #[tokio::test(start_paused = true)]
    async fn partial_write_progress_resets_the_shared_clock() {
        let (mut client, client_to_fwd) = tokio::io::duplex(1);
        let (fwd_to_server, mut server) = tokio::io::duplex(64);
        let task = tokio::spawn(forward_with_idle_timeout(
            client_to_fwd,
            fwd_to_server,
            TEST_IDLE,
        ));

        let answer = [9u8; 32];
        tokio::time::timeout(TEST_IDLE, server.write_all(&answer))
            .await
            .expect("server write completes after its first byte is drained")
            .expect("server write");
        let mut first = [0u8; 1];
        client.read_exact(&mut first).await.expect("first byte");
        assert_eq!(first, [9]);

        for _ in 0..6 {
            tokio::time::advance(TEST_IDLE / 3).await;
            let mut byte = [0u8; 1];
            client.read_exact(&mut byte).await.expect("drain one byte");
            assert_eq!(byte, [9]);
        }

        let timed_out = tokio::time::timeout(TEST_IDLE * 2, task)
            .await
            .expect("forwarding task should time out")
            .expect("join");
        assert_eq!(
            timed_out.expect_err("idle pair must fail").kind(),
            ErrorKind::TimedOut
        );
        drop(client);
        drop(server);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silence_shorter_than_the_timeout_does_not_abort_the_pair() {
        let (mut client, client_to_fwd) = tokio::io::duplex(BUF);
        let (fwd_to_server, mut server) = tokio::io::duplex(BUF);
        let task = tokio::spawn(forward_with_idle_timeout(
            client_to_fwd,
            fwd_to_server,
            TEST_IDLE,
        ));

        // Half the idle window with no traffic, then traffic: the clock
        // resets and the pair continues.
        tokio::time::advance(TEST_IDLE / 2).await;
        client.write_all(b"late").await.expect("write");
        client.flush().await.expect("flush");
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"late");

        // Another silence shorter than the timeout, then EOF: still fine.
        tokio::time::advance(TEST_IDLE / 2).await;
        drop(client);
        drop(server);
        task.await.expect("join").expect("no io error");
    }

    #[tokio::test]
    async fn forward_over_real_tcp_listener_echoes_both_ways() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(echo(stream));
            }
        });

        let (client_side, target_side) = tokio::io::duplex(BUF);
        let target = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let fwd = tokio::spawn(forward(client_side, target));

        // Drive the "remote onion client" side of the duplex.
        let mut remote = target_side;
        remote.write_all(b"hello").await.expect("write");
        remote.flush().await.expect("flush");
        let mut buf = [0u8; 5];
        remote.read_exact(&mut buf).await.expect("read echo");
        assert_eq!(&buf, b"hello");
        remote.write_all(b"world").await.expect("write 2");
        remote.flush().await.expect("flush 2");
        let mut buf2 = [0u8; 5];
        remote.read_exact(&mut buf2).await.expect("read echo 2");
        assert_eq!(&buf2, b"world");

        // Close: forward must end cleanly.
        // Dropping the remote sends EOF through the duplex; forward then
        // shuts down the TCP write half, the echo exits, and its TCP EOF
        // completes the other direction.
        drop(remote);
        fwd.await.expect("join").expect("io ok");
    }

    #[tokio::test]
    async fn semaphore_caps_concurrent_forwards() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let max_in_handler = Arc::new(AtomicUsize::new(0));
        let current = Arc::new(AtomicUsize::new(0));
        // Handler that tracks concurrency.
        let h_max = max_in_handler.clone();
        let h_cur = current.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let h_max = h_max.clone();
                let h_cur = h_cur.clone();
                tokio::spawn(async move {
                    let now = h_cur.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                    h_max.fetch_max(now, AtomicOrdering::SeqCst);
                    // Hold the connection briefly so overlap is observable.
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    let mut stream = stream;
                    let _ = stream.shutdown().await;
                    h_cur.fetch_sub(1, AtomicOrdering::SeqCst);
                });
            }
        });

        let cap = Arc::new(Semaphore::new(2));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let permit = cap.clone().acquire_owned().await.expect("permit");
            let target = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let (client_side, remote) = tokio::io::duplex(BUF);
            tasks.push(tokio::spawn(async move {
                let _ = forward(client_side, target).await;
                drop(permit);
            }));
            // EOF on both ends so forward completes promptly and releases
            // its permit (the handler's own shutdown covers the TCP side).
            drop(remote);
        }
        for task in tasks {
            task.await.expect("join");
        }
        assert!(
            max_in_handler.load(AtomicOrdering::SeqCst) <= 2,
            "more than the cap ran concurrently: {}",
            max_in_handler.load(AtomicOrdering::SeqCst)
        );
    }
}
