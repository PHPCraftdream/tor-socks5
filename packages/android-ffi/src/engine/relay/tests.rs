use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::task::Waker;

use tokio::io::{AsyncReadExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};

use super::*;

/// Data bytes arti packs into one cell.
const CELL: usize = 498;

/// Answers like arti's `DataStream` (tor-proto 0.48): a write fills a cell and a flush sends it,
/// so that is what finds the stream ended, with `ConnectionReset`; after that, and after a close,
/// `NotConnected`.
#[derive(Default)]
pub(in crate::engine) struct TorStream {
    /// What the remote sent and the reader has not taken yet.
    cells: VecDeque<Vec<u8>>,
    /// The remote ended the stream: nothing more can be sent to it.
    ended: bool,
    /// Why a read fails once the cells are gone.
    failure: Option<ErrorKind>,
    /// Bytes of the cell that waits for a flush.
    unflushed: usize,
    /// The writing side is over: closed, or failed.
    write_closed: bool,
    /// Closed from this side: the reads end too.
    closed: bool,
    reader: Option<Waker>,
}

impl TorStream {
    /// The remote sent `answer` and ended the stream.
    pub(in crate::engine) fn answered(answer: &[u8]) -> Self {
        Self {
            cells: cells(answer),
            ended: true,
            ..Default::default()
        }
    }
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
        if let Some(kind) = self.failure {
            return Poll::Ready(Err(kind.into()));
        }
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        if self.closed {
            return Poll::Ready(Err(ErrorKind::NotConnected.into()));
        }
        self.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for TorStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(ErrorKind::NotConnected.into()));
        }
        if self.unflushed == CELL {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        let taken = buf.len().min(CELL - self.unflushed);
        self.unflushed += taken;
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Err(ErrorKind::NotConnected.into()));
        }
        if std::mem::take(&mut self.unflushed) > 0 && self.ended {
            self.write_closed = true;
            return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        self.write_closed = true;
        self.closed = true;
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
        Poll::Ready(Ok(()))
    }
}

/// A client connection that fails where the test says.
struct FailingClient {
    pipe: DuplexStream,
    read_error: Option<ErrorKind>,
    shutdown_error: Option<ErrorKind>,
}

impl AsyncRead for FailingClient {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.read_error {
            Some(kind) => Poll::Ready(Err(kind.into())),
            None => Pin::new(&mut self.pipe).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FailingClient {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.shutdown_error {
            Some(kind) => Poll::Ready(Err(kind.into())),
            None => Pin::new(&mut self.pipe).poll_shutdown(cx),
        }
    }
}

/// What the log got while the guard lived.
#[derive(Clone, Default)]
pub(in crate::engine) struct CapturedLog(Arc<Mutex<Vec<u8>>>);

impl CapturedLog {
    /// Captures this thread's events, for the current-thread test runtime.
    pub(in crate::engine) fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let sink = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    pub(in crate::engine) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl io::Write for CapturedLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(in crate::engine) fn answer() -> Vec<u8> {
    (0..32 * 1024).map(|i| i as u8).collect()
}

fn cells(answer: &[u8]) -> VecDeque<Vec<u8>> {
    answer.chunks(CELL).map(<[u8]>::to_vec).collect()
}

async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .expect("the relay ends")
}

#[tokio::test(start_paused = true)]
async fn a_client_that_closes_first_ends_the_relay_cleanly() {
    let (mut client, mut far) = tokio::io::duplex(64);
    let mut upstream = TorStream::default();
    far.shutdown().await.unwrap();
    within(relay(&mut client, &mut upstream)).await.unwrap();
    assert!(upstream.closed);
}

/// More than the pipe holds, so the client gets it all out only if the relay keeps reading.
#[tokio::test(start_paused = true)]
async fn late_client_bytes_do_not_cut_off_the_rest_of_the_answer() {
    let (mut client, far) = tokio::io::duplex(64);
    let answer = answer();
    let mut upstream = TorStream::answered(&answer);
    let (mut far_read, mut far_write) = tokio::io::split(far);

    let mut received = Vec::new();
    let (relayed, sent, read) = within(async {
        tokio::join!(
            relay(&mut client, &mut upstream),
            async {
                far_write.write_all(&[7; 4096]).await?;
                far_write.shutdown().await
            },
            far_read.read_to_end(&mut received)
        )
    })
    .await;

    relayed.unwrap();
    sent.unwrap();
    read.unwrap();
    assert!(upstream.write_closed, "the late bytes met the ended stream");
    assert_eq!(received, answer);
}

/// The relay still holds a part of the answer when the closed stream stops giving more.
#[tokio::test(start_paused = true)]
async fn a_client_that_stops_sending_gets_all_that_was_queued() {
    let (mut client, mut far) = tokio::io::duplex(64);
    let answer = answer();
    let mut upstream = TorStream {
        cells: cells(&answer),
        ..Default::default()
    };
    far.shutdown().await.unwrap();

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

#[tokio::test(start_paused = true)]
async fn a_client_that_never_closes_is_let_go_after_the_remote_ends() {
    let (mut client, _far) = tokio::io::duplex(64);
    let mut upstream = TorStream {
        ended: true,
        ..Default::default()
    };
    let started = tokio::time::Instant::now();
    within(relay(&mut client, &mut upstream)).await.unwrap();
    let waited = started.elapsed();
    assert!(waited >= CLIENT_LINGER, "{waited:?}");
    assert!(waited < 2 * CLIENT_LINGER, "{waited:?}");
}

#[tokio::test(start_paused = true)]
async fn a_real_failure_ends_both_directions() {
    let (mut client, _far) = tokio::io::duplex(64);
    let mut upstream = TorStream {
        failure: Some(ErrorKind::ConnectionReset),
        ..Default::default()
    };
    let error = within(relay(&mut client, &mut upstream)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
}

#[tokio::test(start_paused = true)]
async fn bytes_pass_both_ways_and_each_side_learns_that_the_other_is_done() {
    let (mut client, mut near) = tokio::io::duplex(64);
    let (mut upstream, mut far) = tokio::io::duplex(64);
    let request = answer();
    let reply: Vec<u8> = request.iter().rev().copied().collect();

    let (relayed, (), ()) = within(async {
        tokio::join!(
            relay(&mut client, &mut upstream),
            async {
                near.write_all(&request).await.unwrap();
                near.shutdown().await.unwrap();
                let mut got = Vec::new();
                near.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, reply);
            },
            async {
                let mut got = Vec::new();
                far.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, request);
                far.write_all(&reply).await.unwrap();
                far.shutdown().await.unwrap();
            }
        )
    })
    .await;
    relayed.unwrap();
}

/// The write itself meets the ended stream when the client sends more than one cell at once.
#[tokio::test(start_paused = true)]
async fn late_client_bytes_of_more_than_a_cell_do_not_cut_off_the_answer() {
    let (mut client, mut far) = tokio::io::duplex(8192);
    let answer = answer();
    let mut upstream = TorStream::answered(&answer);
    far.write_all(&[7; 4096]).await.unwrap();
    far.shutdown().await.unwrap();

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
    assert!(upstream.write_closed, "the late bytes met the ended stream");
    assert_eq!(received, answer);
}

#[tokio::test(start_paused = true)]
async fn the_client_learns_of_the_end_while_its_own_side_is_still_open() {
    let (mut client, mut far) = tokio::io::duplex(64);
    let answer = answer();
    let mut upstream = TorStream::answered(&answer);
    let started = tokio::time::Instant::now();
    let mut received = Vec::new();
    let (relayed, ()) = within(async {
        tokio::join!(relay(&mut client, &mut upstream), async {
            far.read_to_end(&mut received).await.unwrap();
            assert!(started.elapsed() < CLIENT_LINGER);
        })
    })
    .await;
    relayed.unwrap();
    assert_eq!(received, answer);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_keeps_sending_is_let_go_too() {
    let (mut client, mut far) = tokio::io::duplex(64);
    let mut upstream = TorStream {
        ended: true,
        ..Default::default()
    };
    let started = tokio::time::Instant::now();
    within(async {
        tokio::select! {
            relayed = relay(&mut client, &mut upstream) => relayed.unwrap(),
            () = async {
                loop {
                    far.write_all(&[7; 16]).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            } => {}
        }
    })
    .await;
    let waited = started.elapsed();
    assert!(waited >= CLIENT_LINGER, "{waited:?}");
    assert!(waited < 2 * CLIENT_LINGER, "{waited:?}");
}

#[tokio::test(start_paused = true)]
async fn a_refused_write_does_not_hide_a_broken_circuit() {
    let (mut client, mut far) = tokio::io::duplex(64);
    let mut upstream = TorStream {
        ended: true,
        failure: Some(ErrorKind::ConnectionReset),
        ..Default::default()
    };
    far.write_all(b"request").await.unwrap();
    let error = within(relay(&mut client, &mut upstream)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
}

#[tokio::test(start_paused = true)]
async fn a_client_reset_is_still_an_error() {
    let (pipe, _far) = tokio::io::duplex(64);
    let mut client = FailingClient {
        pipe,
        read_error: Some(ErrorKind::ConnectionReset),
        shutdown_error: None,
    };
    let mut upstream = TorStream::default();
    let error = within(relay(&mut client, &mut upstream)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_vanished_ends_the_relay() {
    let (mut client, far) = tokio::io::duplex(64);
    drop(far);
    let mut upstream = TorStream {
        cells: cells(&answer()),
        ..Default::default()
    };
    let error = within(relay(&mut client, &mut upstream)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
}

#[tokio::test(start_paused = true)]
async fn a_client_already_disconnected_at_shutdown_is_not_an_error() {
    let (pipe, _far) = tokio::io::duplex(64);
    let mut client = FailingClient {
        pipe,
        read_error: None,
        shutdown_error: Some(ErrorKind::NotConnected),
    };
    let mut upstream = TorStream {
        ended: true,
        ..Default::default()
    };
    within(relay(&mut client, &mut upstream)).await.unwrap();
}

/// Over a real socket, where closing with unread bytes would reset the connection.
#[tokio::test]
async fn over_tcp_the_whole_answer_arrives_despite_late_client_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut far = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut client, _) = listener.accept().await.unwrap();
    let answer = answer();
    let mut upstream = TorStream::answered(&answer);
    far.write_all(&[7; 4096]).await.unwrap();
    far.shutdown().await.unwrap();

    let mut received = Vec::new();
    let (relayed, read) = within(async {
        tokio::join!(
            async move {
                let relayed = relay(&mut client, &mut upstream).await;
                drop(client);
                relayed
            },
            far.read_to_end(&mut received)
        )
    })
    .await;

    relayed.unwrap();
    read.unwrap();
    assert_eq!(received, answer);
}

#[tokio::test]
async fn a_failure_is_logged_at_the_level_its_side_calls_for() {
    let peer = "127.0.0.1:50000".parse().unwrap();
    let (log, _guard) = CapturedLog::start();
    log_failed_connection(
        peer,
        &anyhow::anyhow!("connection reset").context("data relay failed"),
    );
    log_failed_connection(peer, &anyhow::anyhow!("recorded").context("egress"));

    let text = log.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains("DEBUG"), "{text}");
    assert!(
        lines[0].contains("data relay failed: connection reset"),
        "{text}"
    );
    assert!(lines[1].contains("WARN"), "{text}");
    assert!(lines[1].contains("egress: recorded"), "{text}");
}
