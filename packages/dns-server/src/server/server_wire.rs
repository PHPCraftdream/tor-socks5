//! DNS packet projection and finite TCP framing stages.
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::RecordType;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub(super) fn hostname_of(question: &Query) -> String {
    let mut host = question.name().to_string();
    host.make_ascii_lowercase();
    if host.ends_with('.') {
        host.truncate(host.len() - 1);
    }
    host
}

pub(super) fn parse_query(bytes: &[u8]) -> Option<Message> {
    let message = Message::from_vec(bytes).ok()?;
    if message.metadata.message_type != MessageType::Query {
        return None;
    }
    Some(message)
}

pub(super) fn unsupported_response(request: &Message) -> Option<Message> {
    let transfer = request
        .queries
        .iter()
        .any(|question| matches!(question.query_type(), RecordType::AXFR | RecordType::IXFR));
    (request.metadata.op_code != OpCode::Query || transfer)
        .then(|| build_response(request, None, ResponseCode::NotImp))
}

pub(super) fn formerr(request: &Message) -> Message {
    build_response(request, None, ResponseCode::FormErr)
}

/// RFC 1035 §4.1: preserve complete backend sections and rcode, replace the
/// transaction ID/question with the client's own values. AD is never asserted:
/// this frontend does not validate DNSSEC and modifies the packet (RFC 4035).
pub(super) fn build_response(
    request: &Message,
    answer: Option<Message>,
    failure: ResponseCode,
) -> Message {
    let mut reply =
        answer.unwrap_or_else(|| Message::error_msg(request.metadata.id, OpCode::Query, failure));
    reply.metadata.id = request.metadata.id;
    reply.metadata.message_type = MessageType::Response;
    reply.metadata.op_code = request.metadata.op_code;
    reply.metadata.recursion_available = true;
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.checking_disabled = request.metadata.checking_disabled;
    reply.metadata.authentic_data = false;
    reply.queries = request.queries.first().cloned().into_iter().collect();
    reply.signature = None;
    // DEVIATION from RFC 6891 §6.1.1: EDNS is not supported by this frontend.
    reply.edns = None;
    reply
}

pub(super) fn encode_udp_response(message: Message) -> Option<Vec<u8>> {
    let bytes = message.to_vec().ok()?;
    if bytes.len() <= 512 {
        return Some(bytes);
    }
    let mut truncated = message.truncate();
    truncated.metadata.authentic_data = false;
    let bytes = truncated.to_vec().ok()?;
    (bytes.len() <= 512).then_some(bytes)
}

/// cancel-safe: yes — send_to is atomic per datagram; output is bounded and
/// best-effort, never retaining receive-loop resources indefinitely.
pub(super) async fn send_udp_response(socket: &UdpSocket, peer: SocketAddr, message: Message) {
    if let Some(bytes) = encode_udp_response(message) {
        let _ = timeout(Duration::from_millis(100), socket.send_to(&bytes, peer)).await;
    }
}

/// cancel-safe: NO for resumable use — partial framing state is discarded.
/// The caller MUST close the connection on timeout/error/cancellation.
/// RFC 1035 §4.2.2: one absolute budget covers prefix AND body, not two budgets.
pub(super) async fn read_framed_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    budget: Duration,
) -> io::Result<Option<Vec<u8>>> {
    timeout(budget, async {
        let mut prefix = [0; 2];
        if reader.read(&mut prefix[..1]).await? == 0 {
            return Ok(None);
        }
        reader.read_exact(&mut prefix[1..]).await?;
        let length = usize::from(u16::from_be_bytes(prefix));
        if length == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero-length dns message",
            ));
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).await?;
        Ok(Some(body))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns frame deadline"))?
}

/// cancel-safe: NO for resumable use — a partial frame may already be on the wire.
/// On error/timeout the caller closes the socket; it never restarts this frame.
pub(super) async fn write_framed_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    body: &[u8],
    budget: Duration,
) -> io::Result<()> {
    let length = u16::try_from(body.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "dns message exceeds 65535 bytes",
        )
    })?;
    let prefix = length.to_be_bytes();
    timeout(budget, async {
        if writer.is_write_vectored() {
            let mut slices = [IoSlice::new(&prefix), IoSlice::new(body)];
            let mut remaining = &mut slices[..];
            while !remaining.is_empty() {
                let written = writer.write_vectored(remaining).await?;
                if written == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write dns frame",
                    ));
                }
                IoSlice::advance_slices(&mut remaining, written);
            }
        } else {
            // A separate prefix write can let Nagle delay the body until the peer's ACK.
            let mut frame = Vec::with_capacity(2 + body.len());
            frame.extend_from_slice(&prefix);
            frame.extend_from_slice(body);
            writer.write_all(&frame).await?;
        }
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns write deadline"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[derive(Default)]
    struct FrameWriter<'a> {
        vectored_body: Option<&'a [u8]>,
        limits: &'a [usize],
        bytes: Vec<u8>,
        flushed: bool,
    }

    impl AsyncWrite for FrameWriter<'_> {
        fn is_write_vectored(&self) -> bool {
            self.vectored_body.is_some()
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let body = self.vectored_body.expect("unexpected vectored write");
            let offset = self.bytes.len().saturating_sub(2);
            let last = bufs.last().expect("missing body");
            assert!(std::ptr::eq(&**last, &body[offset..]));
            let (&limit, rest) = self.limits.split_first().expect("unexpected retry");
            self.limits = rest;
            let mut written = 0;
            for buf in bufs {
                let n = buf.len().min(limit - written);
                self.bytes.extend_from_slice(&buf[..n]);
                written += n;
            }
            Poll::Ready(Ok(written))
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert!(!self.is_write_vectored());
            assert_eq!(buf, &b"\0\x04data"[self.bytes.len()..]);
            let n = buf.len().min(3);
            self.bytes.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushed = true;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!("unexpected shutdown")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn partial_vectored_writes_borrow_the_original_body() -> io::Result<()> {
        let body = *b"data";
        let mut writer = FrameWriter {
            vectored_body: Some(&body),
            // Split the prefix, cross into the body, then finish in two writes.
            limits: &[1, 2, 1, 2],
            ..Default::default()
        };
        write_framed_message(&mut writer, &body, Duration::from_secs(1)).await?;
        assert_eq!(writer.bytes.as_slice(), b"\0\x04data");
        assert!(writer.flushed);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn vectored_write_zero_stops_without_flushing() {
        let body = b"data";
        let mut writer = FrameWriter {
            vectored_body: Some(body),
            limits: &[2, 0],
            ..Default::default()
        };
        let err = write_framed_message(&mut writer, body, Duration::from_secs(1))
            .await
            .expect_err("zero progress must fail");
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(writer.bytes, [0, 4]);
        assert!(!writer.flushed);
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_offers_one_contiguous_frame_and_retries_short_writes() -> io::Result<()> {
        let mut writer = FrameWriter::default();
        write_framed_message(&mut writer, b"data", Duration::from_secs(1)).await?;
        assert_eq!(writer.bytes.as_slice(), b"\0\x04data");
        assert!(writer.flushed);
        Ok(())
    }
}
