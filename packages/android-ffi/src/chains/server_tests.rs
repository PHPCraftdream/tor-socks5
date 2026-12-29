use super::{write_buffered, REPLY_TIMEOUT};
use tokio::io::{duplex, AsyncReadExt};
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn buffered_write_times_out_after_partial_progress_or_writes_once() {
    let (mut writer, mut reader) = duplex(1);
    let start = Instant::now();
    let error = write_buffered(&mut writer, b"ab").await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), REPLY_TIMEOUT);
    assert_eq!(reader.read_u8().await.unwrap(), b'a');

    let mut output = Vec::<u8>::new();
    write_buffered(&mut output, b"ab").await.unwrap();
    assert_eq!(output, b"ab");
}
