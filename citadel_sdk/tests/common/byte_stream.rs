//! Helpers for the byte-stream tests: a pseudo-random payload, and writes and reads of sizes that
//! never line up with each other or with a message.

use citadel_io::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::io;

/// Test value (PCND): odd and prime, so message boundaries never line up with the write or read
/// sizes below.
pub const CHUNK: usize = 65_521;

/// Odd write sizes, from one byte to past three chunks, so a write is sometimes cut to one chunk.
pub const WRITES: &[usize] = &[1, 7, 4_093, 65_537, 3, 196_613, 911];

/// Odd read sizes, so a read takes part of a message or spans several.
pub const READS: &[usize] = &[5, 131_071, 2, 8_191, 99_991, 1];

/// `len` pseudo-random bytes (xorshift), so a lost, doubled or reordered span fails the comparison.
pub fn payload(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Writes all of `data` in writes of `sizes`, in turn, then flushes.
pub async fn write_in<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    sizes: &[usize],
) -> io::Result<()> {
    let mut at = 0;
    for size in sizes.iter().cycle() {
        if at == data.len() {
            break;
        }
        let end = (at + size).min(data.len());
        at += writer.write(&data[at..end]).await?;
    }
    writer.flush().await
}

/// Reads exactly `len` bytes in reads of at most `sizes`, in turn; end of file before that fails.
pub async fn read_in<Rd: AsyncRead + Unpin>(
    reader: &mut Rd,
    len: usize,
    sizes: &[usize],
) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut buf = vec![0u8; sizes.iter().copied().max().unwrap_or(1)];
    for size in sizes.iter().cycle() {
        if out.len() == len {
            break;
        }
        let want = (*size).min(len - out.len());
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Fails, naming the first differing offset, unless `got` is `want`.
pub fn assert_same(got: &[u8], want: &[u8]) {
    assert_eq!(got.len(), want.len(), "lengths differ");
    if let Some(at) = got.iter().zip(want).position(|(g, w)| g != w) {
        panic!("bytes differ first at offset {at}");
    }
}
