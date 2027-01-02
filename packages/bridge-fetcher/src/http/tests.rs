use super::*;

const TEST_MAX_BODY: usize = 1024 * 1024;

#[test]
fn build_request_format() {
    let req = build_get_request("example.com", "/bridges", &[], &[]);
    let s = String::from_utf8(req).unwrap();
    assert!(s.starts_with("GET /bridges HTTP/1.1\r\n"));
    assert!(s.contains("Host: example.com\r\n"));
    assert!(s.contains("Connection: close\r\n"));
    assert!(s.ends_with("\r\n\r\n"));
    // No obs-fold: no line starts with whitespace after CRLF
    assert!(!s.contains("\r\n "));
    assert!(!s.contains("\r\n\t"));
}

#[test]
fn build_request_with_headers_and_cookies() {
    let headers = vec![
        "Authorization: Bearer xyz".to_string(),
        "X-Api: 1".to_string(),
    ];
    let cookies = vec!["sid=abc".to_string(), "lang=en".to_string()];
    let s = String::from_utf8(build_get_request("h.com", "/b", &headers, &cookies)).unwrap();
    assert!(s.contains("Authorization: Bearer xyz\r\n"));
    assert!(s.contains("X-Api: 1\r\n"));
    // Cookies are folded into one Cookie line, "; "-joined.
    assert!(s.contains("Cookie: sid=abc; lang=en\r\n"));
    assert!(s.ends_with("\r\n\r\n"));
}

#[test]
fn header_value_crlf_is_stripped() {
    // A malicious value must not inject extra header lines.
    let headers = vec!["X-Evil: a\r\nInjected: yes".to_string()];
    let s = String::from_utf8(build_get_request("h.com", "/b", &headers, &[])).unwrap();
    // The CR/LF is stripped, so "Injected" never starts its own header
    // line — it is glued onto the previous value instead of smuggled in.
    assert!(
        !s.contains("\r\nInjected:"),
        "CRLF injection must be neutralised"
    );
    assert!(s.contains("X-Evil: aInjected: yes\r\n"));
}

#[test]
fn parse_response_200_with_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let info = parse_response_headers(raw).unwrap().unwrap();
    assert_eq!(info.status, 200);
    assert_eq!(info.content_length, Some(5));
    assert_eq!(&raw[info.header_len..], b"hello");
}

#[test]
fn parse_response_301_with_location() {
    let raw = b"HTTP/1.1 301 Moved\r\nLocation: https://new.example.com/x\r\n\r\n";
    let info = parse_response_headers(raw).unwrap().unwrap();
    assert_eq!(info.status, 301);
    assert_eq!(info.location.as_deref(), Some("https://new.example.com/x"));
}

#[test]
fn parse_response_partial() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Len";
    assert!(parse_response_headers(raw).unwrap().is_none());
}

#[test]
fn parse_response_404() {
    let raw = b"HTTP/1.1 404 Not Found\r\n\r\n";
    let info = parse_response_headers(raw).unwrap().unwrap();
    assert_eq!(info.status, 404);
}

#[test]
fn parse_response_no_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n";
    let info = parse_response_headers(raw).unwrap().unwrap();
    assert_eq!(info.status, 200);
    assert!(info.content_length.is_none());
}

#[tokio::test]
async fn read_response_200_from_mock() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap();
    match result {
        ResponseBody::Ok(body) => assert_eq!(body, "hello world"),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}

#[tokio::test]
async fn read_response_redirect() {
    let response = b"HTTP/1.1 302 Found\r\nLocation: https://other.com/x\r\n\r\n";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap();
    match result {
        ResponseBody::Redirect(loc) => {
            assert_eq!(loc, "https://other.com/x");
        }
        ResponseBody::Ok(_) => panic!("expected redirect"),
    }
}

#[tokio::test]
async fn read_response_404_is_error() {
    let response = b"HTTP/1.1 404 Not Found\r\n\r\n";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let err = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("HTTP 404"));
}

#[tokio::test]
async fn read_response_connection_closed_before_headers() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Len";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let err = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("closed before headers"));
}

#[tokio::test]
async fn read_response_empty_stream() {
    let response: &[u8] = b"";
    let mut cursor = tokio::io::BufReader::new(response);
    let err = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("closed before headers"));
}

#[tokio::test]
async fn read_response_200_no_content_length_reads_to_eof() {
    let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall the data";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap();
    match result {
        ResponseBody::Ok(body) => assert_eq!(body, "all the data"),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}

/// A 200 without Content-Length/chunked whose whole body arrived in the
/// FIRST read (with the headers) and closed with EOF must be rejected
/// over the cap: the pre-fix reader checked the limit only after a later
/// non-EOF read, so this response was accepted at `max_body_bytes = 0`.
#[tokio::test]
async fn eof_body_fully_buffered_with_headers_over_limit_is_too_large() {
    let response =
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nobfs4 192.0.2.1:443 0123 cert=aaaa";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let err = read_http_response(&mut cursor, 0).await.unwrap_err();
    assert!(
        matches!(err, FetchError::TooLarge { max_bytes: 0 }),
        "expected TooLarge, got: {err}"
    );
}

/// Boundary that must remain accepted: the fully-buffered EOF body is
/// exactly at the cap.
#[tokio::test]
async fn eof_body_fully_buffered_exactly_at_the_limit_is_accepted() {
    let body = b"obfs4 192.0.2.1:443 0123 cert=aaaa";
    let mut response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    response.extend_from_slice(body);
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, body.len()).await.unwrap();
    match result {
        ResponseBody::Ok(text) => assert_eq!(text, String::from_utf8_lossy(body)),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}

/// Boundary that must remain accepted: no body at all under a zero cap.
#[tokio::test]
async fn eof_response_without_a_body_is_accepted_at_max_zero() {
    let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, 0).await.unwrap();
    match result {
        ResponseBody::Ok(text) => assert_eq!(text, ""),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}

#[tokio::test]
async fn read_response_200_content_length_truncates() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello extra ignored";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap();
    match result {
        ResponseBody::Ok(body) => assert_eq!(body, "hello"),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}

#[tokio::test]
async fn read_response_redirect_307_preserves_location() {
    let response = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /new-path\r\n\r\n";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap();
    match result {
        ResponseBody::Redirect(loc) => assert_eq!(loc, "/new-path"),
        ResponseBody::Ok(_) => panic!("expected redirect"),
    }
}

#[tokio::test]
async fn read_response_redirect_without_location_is_error() {
    let response = b"HTTP/1.1 301 Moved\r\n\r\n";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let err = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Location"));
}

#[tokio::test]
async fn read_response_content_length_short_body_is_error() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello";
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let err = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("incomplete response body"), "{msg}");
    assert!(msg.contains("expected 11"), "{msg}");
    assert!(msg.contains("got 5"), "{msg}");
}

#[tokio::test]
async fn read_response_content_length_one_byte_short_mid_line() {
    let line =
        b"obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=aaaa iat-mode=0\n";
    let body = &line[..line.len() - 1];
    let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: ".to_vec();
    response.extend_from_slice((body.len() + 1).to_string().as_bytes());
    response.extend_from_slice(b"\r\n\r\n");
    response.extend_from_slice(body);
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let err = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("incomplete response body"));
}

#[tokio::test]
async fn read_response_content_length_one_byte_short_after_full_line() {
    let body: &[u8] =
        b"obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=aaaa iat-mode=0\n\
        obfs4 192.0.2.2:443 7A3CDE9876ABCDEF0123456789ABCDEF01234567 cert=bbbb iat-mode=0\n";
    let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: ".to_vec();
    response.extend_from_slice((body.len() + 1).to_string().as_bytes());
    response.extend_from_slice(b"\r\n\r\n");
    response.extend_from_slice(body);
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let err = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("incomplete response body"));
}

#[test]
fn parse_response_chunked_flag() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let info = parse_response_headers(raw).unwrap().unwrap();
    assert!(info.chunked);
    assert!(info.content_length.is_none());
}

#[test]
fn parse_response_chunked_case_insensitive() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED\r\n\r\n";
    let info = parse_response_headers(raw).unwrap().unwrap();
    assert!(info.chunked);
}

#[test]
fn parse_response_chunked_in_coding_list() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    let info = parse_response_headers(raw).unwrap().unwrap();
    assert!(info.chunked);
}

#[test]
fn parse_response_transfer_encoding_non_chunked() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n";
    let info = parse_response_headers(raw).unwrap().unwrap();
    assert!(!info.chunked);
}

#[tokio::test]
async fn read_response_chunked_decodes() {
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    response.extend_from_slice(b"2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n");
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap();
    match result {
        ResponseBody::Ok(body) => assert_eq!(body, "hello"),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}

#[tokio::test]
async fn read_response_chunked_truncated_is_error() {
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    response.extend_from_slice(b"5\r\nhel");
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let err = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("chunked") || msg.contains("closed"), "{msg}");
}

#[tokio::test]
async fn read_response_chunked_takes_priority_over_content_length() {
    let mut response =
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    response.extend_from_slice(b"5\r\nhello\r\n0\r\n\r\n");
    let mut cursor = tokio::io::BufReader::new(&response[..]);
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap();
    match result {
        ResponseBody::Ok(body) => assert_eq!(body, "hello"),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}

/// Yields at most `drip` bytes per `read()` to force arbitrary read
/// boundaries.
struct DripReader<'a> {
    data: &'a [u8],
    pos: usize,
    drip: usize,
}

impl tokio::io::AsyncRead for DripReader<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let remaining = self.data.len() - self.pos;
        let n = remaining.min(self.drip).min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn read_response_chunked_bridge_line_split_inside_fingerprint() {
    let line =
        b"obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=aaaa/bbbb iat-mode=0\n";
    // Cut offsets land inside transport bytes and mid-fingerprint.
    let cuts = [10usize, 15, 36, 50, 60];
    let mut framed = Vec::new();
    let mut prev = 0usize;
    for &c in cuts.iter().chain(std::iter::once(&line.len())) {
        let piece = &line[prev..c];
        framed.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        framed.extend_from_slice(piece);
        framed.extend_from_slice(b"\r\n");
        prev = c;
    }
    framed.extend_from_slice(b"0\r\n\r\n");

    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    response.extend_from_slice(&framed);

    let mut cursor = DripReader {
        data: &response,
        pos: 0,
        drip: 3,
    };
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .unwrap();
    match result {
        ResponseBody::Ok(body) => assert_eq!(body, String::from_utf8_lossy(line)),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}

/// Stream that serves a fixed prefix and then an endless run of `fill`
/// bytes, counting everything it handed out.
struct EndlessHeaderStream {
    prefix: &'static [u8],
    fill: u8,
    prefix_sent: usize,
    served: usize,
}

impl tokio::io::AsyncRead for EndlessHeaderStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        if self.prefix_sent < self.prefix.len() {
            let n = (self.prefix.len() - self.prefix_sent).min(buf.remaining());
            buf.put_slice(&self.prefix[self.prefix_sent..self.prefix_sent + n]);
            self.prefix_sent += n;
        }
        let rest = buf.remaining();
        if rest > 0 {
            let fill = self.fill;
            let unfilled = buf.initialize_unfilled();
            unfilled.fill(fill);
            buf.advance(rest);
        }
        self.served += buf.filled().len() - before;
        std::task::Poll::Ready(Ok(()))
    }
}

/// An endless response header value must stop at the header byte budget,
/// not at `max_body_bytes` and without growing to it.
#[tokio::test]
async fn endless_response_header_stops_at_header_limit() {
    let mut stream = EndlessHeaderStream {
        prefix: b"HTTP/1.1 200 OK\r\nX-Long: ",
        fill: b'a',
        prefix_sent: 0,
        served: 0,
    };
    let err = read_http_response(&mut stream, 1024 * 1024)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, FetchError::Http(message) if message.contains("headers exceed")),
        "expected a header limit error, got: {err}"
    );
    assert_eq!(stream.served, MAX_HEADER_BYTES);
}

/// The header budget must not cut a body that arrives in the same read as
/// the headers, and a head longer than the old 8 KiB read buffer must fit.
#[tokio::test]
async fn body_arriving_with_headers_is_not_cut_by_header_limit() {
    let long_value = "h".repeat(12 * 1024);
    let body = "b".repeat(MAX_HEADER_BYTES);
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nX-Long: {long_value}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body.as_bytes());

    let mut cursor = tokio::io::BufReader::with_capacity(64 * 1024, &response[..]);
    let result = read_http_response(&mut cursor, TEST_MAX_BODY)
        .await
        .expect("body with headers must be accepted");
    match result {
        ResponseBody::Ok(text) => assert_eq!(text, body),
        ResponseBody::Redirect(_) => panic!("expected Ok"),
    }
}
