//! TLS-record-aligned reader used underneath rustls for XTLS Vision.
//!
//! XTLS Vision switches a connection from "inside the outer TLS" to "raw TCP" at a precise
//! byte offset: right after the TLS record that carries the `PaddingDirect` command. If rustls
//! were allowed to read ahead freely, it could swallow raw bytes that follow that record and try
//! to decrypt them. This wrapper hands rustls at most one TLS record per read, and rustls only
//! reads while it has no buffered plaintext, so every byte past the current record stays here
//! and can be recovered with [`TlsRecordReader::into_parts`].

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const RECORD_HEADER_LEN: usize = 5;

pub struct TlsRecordReader<IO> {
    inner: IO,
    buf: Vec<u8>,
    pos: usize,
    /// Bytes of the current record (header included) not yet handed to the reader above.
    record_left: usize,
}

impl<IO> TlsRecordReader<IO> {
    pub fn new(inner: IO) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(RECORD_HEADER_LEN + 16 * 1024),
            pos: 0,
            record_left: 0,
        }
    }

    /// Returns the inner stream and every byte read from it that was not handed out yet.
    pub fn into_parts(mut self) -> (IO, Vec<u8>) {
        let rest = self.buf.split_off(self.pos);
        (self.inner, rest)
    }

    fn buffered(&self) -> usize {
        self.buf.len() - self.pos
    }
}

impl<IO: AsyncRead + Unpin> TlsRecordReader<IO> {
    /// Reads from `inner` until at least `min` bytes are buffered. Returns `false` on EOF.
    fn poll_fill(&mut self, cx: &mut Context<'_>, min: usize) -> Poll<io::Result<bool>> {
        while self.buffered() < min {
            if self.pos > 0 && self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                return Poll::Ready(Ok(false));
            }
            self.buf.extend_from_slice(rb.filled());
        }
        Poll::Ready(Ok(true))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for TlsRecordReader<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        if this.record_left == 0 {
            if !ready!(this.poll_fill(cx, RECORD_HEADER_LEN))? {
                // EOF: pass through whatever partial bytes are left and let rustls judge them.
                let n = this.buffered().min(out.remaining());
                out.put_slice(&this.buf[this.pos..this.pos + n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            let hdr = &this.buf[this.pos..this.pos + RECORD_HEADER_LEN];
            let body_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            this.record_left = RECORD_HEADER_LEN + body_len;
        }

        if this.buffered() == 0 && !ready!(this.poll_fill(cx, 1))? {
            return Poll::Ready(Ok(()));
        }

        let n = this.record_left.min(this.buffered()).min(out.remaining());
        out.put_slice(&this.buf[this.pos..this.pos + n]);
        this.pos += n;
        this.record_left -= n;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for TlsRecordReader<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn never_reads_past_the_current_record() {
        let (mut peer, io) = tokio::io::duplex(1024);
        // One 3-byte record followed by raw bytes in the same TCP segment.
        peer.write_all(&[
            0x17, 0x03, 0x03, 0x00, 0x03, b'a', b'b', b'c', b'R', b'A', b'W',
        ])
        .await
        .unwrap();

        let mut reader = TlsRecordReader::new(io);
        let mut got = Vec::new();
        while got.len() < 8 {
            let mut buf = [0u8; 64];
            let n = reader.read(&mut buf).await.unwrap();
            assert!(got.len() + n <= 8, "handed out bytes beyond the record");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, [0x17, 0x03, 0x03, 0x00, 0x03, b'a', b'b', b'c']);

        let (_io, rest) = reader.into_parts();
        assert_eq!(rest, b"RAW");
    }
}
