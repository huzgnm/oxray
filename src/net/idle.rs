//! Connection timeouts modeled after Xray-core's default `policy` levels.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// Time allowed for the TLS handshake and, separately, for reading the protocol request header.
/// Matches Xray's `policy.levels.0.handshake` default.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);

/// A relayed TCP connection with no traffic in either direction for this long is closed.
/// Matches Xray's `policy.levels.0.connIdle` default.
pub const CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Tracks the last moment data moved through a connection. Cheap to clone and share.
#[derive(Debug, Clone)]
pub struct ActivityTimer {
    inner: Arc<TimerInner>,
}

#[derive(Debug)]
struct TimerInner {
    start: Instant,
    last_ms: AtomicU64,
}

impl Default for ActivityTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityTimer {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(TimerInner {
                start: Instant::now(),
                last_ms: AtomicU64::new(0),
            }),
        }
    }

    fn now_ms(&self) -> u64 {
        self.inner.start.elapsed().as_millis() as u64
    }

    /// Marks the connection as active right now.
    pub fn touch(&self) {
        self.inner.last_ms.store(self.now_ms(), Ordering::Relaxed);
    }

    /// How long it has been since the last `touch`.
    pub fn idle_for(&self) -> Duration {
        let last = self.inner.last_ms.load(Ordering::Relaxed);
        Duration::from_millis(self.now_ms().saturating_sub(last))
    }

    /// Resolves once the connection has been idle for at least `timeout`.
    pub async fn wait_idle(&self, timeout: Duration) {
        loop {
            let idle = self.idle_for();
            if idle >= timeout {
                return;
            }
            tokio::time::sleep(timeout - idle).await;
        }
    }
}

/// Stream wrapper that refreshes an [`ActivityTimer`] whenever bytes are read or written.
struct ActivityStream<S> {
    inner: S,
    timer: ActivityTimer,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.timer.touch();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            this.timer.touch();
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Like [`tokio::io::copy_bidirectional`], but fails with [`io::ErrorKind::TimedOut`]
/// once neither side has moved data for `idle`.
pub async fn copy_bidirectional_idle<A, B>(
    a: &mut A,
    b: &mut B,
    idle: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let timer = ActivityTimer::new();
    let mut a = ActivityStream {
        inner: a,
        timer: timer.clone(),
    };
    let mut b = ActivityStream {
        inner: b,
        timer: timer.clone(),
    };

    tokio::select! {
        res = tokio::io::copy_bidirectional(&mut a, &mut b) => res,
        _ = timer.wait_idle(idle) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("connection idle for {}s", idle.as_secs()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test(start_paused = true)]
    async fn idle_relay_times_out_without_traffic() {
        let (mut client, mut a) = tokio::io::duplex(64);
        let (mut b, _remote) = tokio::io::duplex(64);

        let relay = tokio::spawn(async move {
            copy_bidirectional_idle(&mut a, &mut b, Duration::from_secs(10)).await
        });

        // Traffic at t=6s pushes the deadline out to t=16s.
        tokio::time::sleep(Duration::from_secs(6)).await;
        client.write_all(b"ping").await.unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(!relay.is_finished());

        let err = relay.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        drop(client);
    }
}
