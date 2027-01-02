//! Flush and idle-timeout regressions for the onion-service forwarder.

use super::*;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::task::{ready, Context, Poll};

use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

/// Short idle timeout used by the paused-clock tests.
const TEST_IDLE: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Counters {
    writes: AtomicUsize,
    flushes: AtomicUsize,
    flush_polled: tokio::sync::Notify,
}

#[derive(Clone, Copy)]
enum FlushMode {
    /// Buffered bytes are delivered as soon as flush is called.
    Immediate,
    /// Flush completes after this delay.
    Delayed(Duration),
    /// Flush never completes: only the pair idle timeout can end the pair.
    Stuck,
}

/// A visitor-side stream that models Arti's `DataStream` cell buffering:
/// bytes written stay in the buffer and reach the visitor only when a flush
/// completes.
struct BufferingClient {
    reader: tokio::io::DuplexStream,
    pending: Vec<u8>,
    mode: FlushMode,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    delivered: mpsc::Sender<Vec<u8>>,
    counters: Arc<Counters>,
}

impl BufferingClient {
    fn new(
        reader: tokio::io::DuplexStream,
        mode: FlushMode,
        delivered: mpsc::Sender<Vec<u8>>,
        counters: Arc<Counters>,
    ) -> Self {
        Self {
            reader,
            pending: Vec::new(),
            mode,
            sleep: None,
            delivered,
            counters,
        }
    }
}

impl AsyncRead for BufferingClient {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for BufferingClient {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.counters.writes.fetch_add(1, AtomicOrdering::Relaxed);
        self.pending.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.pending.is_empty() {
            return Poll::Ready(Ok(()));
        }
        self.counters.flush_polled.notify_one();
        match self.mode {
            FlushMode::Immediate => {}
            FlushMode::Stuck => return Poll::Pending,
            FlushMode::Delayed(delay) => {
                let sleep = self
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(delay)));
                ready!(sleep.as_mut().poll(cx));
                self.sleep = None;
            }
        }
        let pending = std::mem::take(&mut self.pending);
        self.counters.flushes.fetch_add(1, AtomicOrdering::Relaxed);
        self.delivered
            .try_send(pending)
            .expect("the test keeps room for every flushed chunk");
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

/// A stream built from a separate reader and writer half.
struct Stream<R, W> {
    read: R,
    write: W,
}

impl<R, W> AsyncRead for Stream<R, W>
where
    R: AsyncRead + Unpin,
    W: Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<R, W> AsyncWrite for Stream<R, W>
where
    R: Unpin,
    W: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

/// A reader that yields prepared chunks back-to-back, then stays open with
/// no more data (a target keeping the connection alive).
struct ChunkReader {
    chunks: VecDeque<Vec<u8>>,
}

impl AsyncRead for ChunkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Some(mut chunk) = self.chunks.pop_front() else {
            return Poll::Pending;
        };
        let take = chunk.len().min(buf.remaining());
        let rest = chunk.split_off(take);
        buf.put_slice(&chunk);
        if !rest.is_empty() {
            self.chunks.push_front(rest);
        }
        Poll::Ready(Ok(()))
    }
}

/// Regression (R-01): a target answers and keeps the connection open; the
/// visitor must receive the whole answer promptly, not only on close.
#[tokio::test(start_paused = true)]
async fn a_response_tail_is_flushed_to_an_open_connection() {
    let (mut target_writer, target_side) = tokio::io::duplex(4096);
    let (visitor_test_end, visitor_side) = tokio::io::duplex(16);
    let (delivered_tx, mut delivered_rx) = mpsc::channel(16);
    let counters = Arc::new(Counters::default());
    let client = BufferingClient::new(
        visitor_side,
        FlushMode::Immediate,
        delivered_tx,
        Arc::clone(&counters),
    );
    let target = Stream {
        read: target_side,
        write: tokio::io::sink(),
    };
    let task = tokio::spawn(forward_with_idle_timeout(client, target, TEST_IDLE));

    let answer: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
    target_writer
        .write_all(&answer)
        .await
        .expect("write answer");
    target_writer.flush().await.expect("flush target");

    let received = tokio::time::timeout(Duration::from_secs(1), delivered_rx.recv())
        .await
        .expect("the visitor receives the tail while the target stays open")
        .expect("writer still connected");
    assert_eq!(received, answer);
    assert_eq!(counters.flushes.load(AtomicOrdering::Relaxed), 1);

    // Closing both peers ends the pair cleanly.
    drop(visitor_test_end);
    drop(target_writer);
    task.await.expect("join").expect("no io error");
}

/// A continuous stream is coalesced into one write batch and one flush once
/// the reader pauses, not flushed after every write.
#[tokio::test(start_paused = true)]
async fn a_continuous_stream_is_flushed_once_after_writes_stop() {
    let (visitor_test_end, visitor_side) = tokio::io::duplex(16);
    let (delivered_tx, mut delivered_rx) = mpsc::channel(16);
    let counters = Arc::new(Counters::default());
    let client = BufferingClient::new(
        visitor_side,
        FlushMode::Immediate,
        delivered_tx,
        Arc::clone(&counters),
    );
    let chunks: VecDeque<Vec<u8>> = (b'a'..=b'd').map(|byte| vec![byte; 100]).collect();
    let target = Stream {
        read: ChunkReader { chunks },
        write: tokio::io::sink(),
    };
    let task = tokio::spawn(forward_with_idle_timeout(client, target, TEST_IDLE));

    let delivered = tokio::time::timeout(Duration::from_secs(1), delivered_rx.recv())
        .await
        .expect("the batch is flushed once the reader pauses")
        .expect("writer still connected");
    assert_eq!(delivered.len(), 400);
    assert_eq!(counters.writes.load(AtomicOrdering::Relaxed), 4);
    assert_eq!(counters.flushes.load(AtomicOrdering::Relaxed), 1);

    task.abort();
    let _ = task.await;
    drop(visitor_test_end);
}

/// Waiting for a flush is covered by the pair idle timeout: a flush that
/// never completes ends the pair instead of hanging forever.
#[tokio::test(start_paused = true)]
async fn a_stuck_flush_is_ended_by_the_pair_idle_timeout() {
    let (mut target_writer, target_side) = tokio::io::duplex(4096);
    let (_keep_open, visitor_side) = tokio::io::duplex(16);
    let (delivered_tx, _delivered_rx) = mpsc::channel(16);
    let counters = Arc::new(Counters::default());
    let client = BufferingClient::new(
        visitor_side,
        FlushMode::Stuck,
        delivered_tx,
        Arc::clone(&counters),
    );
    let target = Stream {
        read: target_side,
        write: tokio::io::sink(),
    };
    let task = tokio::spawn(forward_with_idle_timeout(client, target, TEST_IDLE));

    target_writer
        .write_all(&[7u8; 300])
        .await
        .expect("write answer");
    target_writer.flush().await.expect("flush target");
    tokio::time::timeout(Duration::from_secs(1), counters.flush_polled.notified())
        .await
        .expect("the tail must reach the flush");
    tokio::time::advance(TEST_IDLE * 2).await;
    let result = tokio::time::timeout(TEST_IDLE, task)
        .await
        .expect("the pair ends")
        .expect("join");
    assert_eq!(
        result.expect_err("stuck flush must fail").kind(),
        ErrorKind::TimedOut
    );
    drop(target_writer);
}

/// A completed flush counts as activity: consecutive flushes that each take
/// most of an idle window keep the pair alive instead of being cut as idle.
#[tokio::test(start_paused = true)]
async fn a_progressing_flush_is_not_cut_by_the_idle_timeout() {
    const FLUSH_DELAY: Duration = Duration::from_secs(9);
    let (mut target_writer, target_side) = tokio::io::duplex(4096);
    let (visitor_test_end, visitor_side) = tokio::io::duplex(16);
    let (delivered_tx, mut delivered_rx) = mpsc::channel(16);
    let counters = Arc::new(Counters::default());
    let client = BufferingClient::new(
        visitor_side,
        FlushMode::Delayed(FLUSH_DELAY),
        delivered_tx,
        Arc::clone(&counters),
    );
    let target = Stream {
        read: target_side,
        write: tokio::io::sink(),
    };
    let task = tokio::spawn(forward_with_idle_timeout(client, target, TEST_IDLE));

    for round in 0..2u8 {
        target_writer
            .write_all(&[round; 300])
            .await
            .expect("write answer");
        target_writer.flush().await.expect("flush target");
        let delivered = tokio::time::timeout(TEST_IDLE * 10, delivered_rx.recv())
            .await
            .expect("the slow flush completes")
            .expect("writer still connected");
        assert_eq!(delivered, vec![round; 300]);
        if round == 0 {
            // Past the idle window of the write, not of the completed flush.
            tokio::time::advance(Duration::from_secs(2)).await;
        }
    }
    assert!(!task.is_finished(), "no slow flush may be cut as idle");
    assert_eq!(counters.flushes.load(AtomicOrdering::Relaxed), 2);

    drop(visitor_test_end);
    drop(target_writer);
    task.await.expect("join").expect("no io error");
}
