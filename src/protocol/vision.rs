use std::io;

use anyhow::{bail, Result};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FLOW_VISION: &str = "xtls-rprx-vision";
pub const FLOW_VISION_UDP443: &str = "xtls-rprx-vision-udp443";

pub const COMMAND_PADDING_CONTINUE: u8 = 0x00;
pub const COMMAND_PADDING_END: u8 = 0x01;
pub const COMMAND_PADDING_DIRECT: u8 = 0x02;

/// Maximum plaintext payload per Vision padding frame so each frame stays comfortably
/// inside a single 16 KiB TLS 1.3 record even after padding overhead.
const MAX_VISION_CONTENT_CHUNK: usize = 8192;

/// Inspects whether a payload slice begins with a TLS 1.2/1.3 handshake (`0x16 0x03 ...`)
/// or TLS Application Data (`0x17 0x03 0x03 ...`).
fn is_tls_handshake_record(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04
}

fn is_tls_app_data_record(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03
}

/// Generates XTLS-Vision obfuscation padding length (matching Xray's randomized length ranges).
fn compute_padding_len(content_len: usize, is_long_padding: bool) -> usize {
    let mut rng = rand::thread_rng();
    if is_long_padding && content_len < 900 {
        let base = 900 - content_len;
        base + rng.gen_range(0..=500)
    } else {
        rng.gen_range(0..=256)
    }
}

/// Encodes a single XTLS-Vision padding block into `out`.
pub fn encode_vision_block(
    out: &mut Vec<u8>,
    uuid_once: Option<&[u8; 16]>,
    command: u8,
    content: &[u8],
    padding_len: usize,
) {
    if let Some(uuid) = uuid_once {
        out.extend_from_slice(uuid);
    }
    out.push(command);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    if padding_len > 0 {
        let start = out.len();
        out.resize(start + padding_len, 0);
        rand::thread_rng().fill(&mut out[start..]);
    }
}

/// Stateful reader that strips XTLS-Vision padding blocks from an incoming client stream
/// and switches transparently to raw passthrough upon `CommandPaddingEnd` / `CommandPaddingDirect`.
pub struct VisionUnpadder {
    expected_uuid: [u8; 16],
    uuid_verified: bool,
    passthrough: bool,
    buf: Vec<u8>,
}

impl VisionUnpadder {
    pub fn new(expected_uuid: [u8; 16]) -> Self {
        Self {
            expected_uuid,
            uuid_verified: false,
            passthrough: false,
            buf: Vec::with_capacity(16384),
        }
    }

    pub fn is_passthrough(&self) -> bool {
        self.passthrough
    }

    /// Reads the next chunk of unpadded application payload from `reader` into `out`.
    /// Returns `Ok(0)` on clean EOF.
    pub async fn read_payload<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<usize> {
        out.clear();

        if self.passthrough {
            if !self.buf.is_empty() {
                out.append(&mut self.buf);
                return Ok(out.len());
            }
            let mut tmp = [0u8; 16384];
            let n = reader.read(&mut tmp).await?;
            out.extend_from_slice(&tmp[..n]);
            return Ok(n);
        }

        // First block must start with the 16-byte user UUID
        if !self.uuid_verified {
            self.fill_at_least(reader, 16).await?;
            if self.buf.len() < 16 {
                return Ok(0); // clean EOF before any Vision block
            }
            if &self.buf[..16] != self.expected_uuid.as_slice() {
                // Some non-padded or legacy data; fail closed for strict Vision validation
                bail!("XTLS-Vision initial UUID mismatch");
            }
            self.buf.drain(..16);
            self.uuid_verified = true;
        }

        // Read 5-byte Vision block header: [command: u8, content_len: u16 BE, padding_len: u16 BE]
        self.fill_at_least(reader, 5).await?;
        if self.buf.len() < 5 {
            if self.buf.is_empty() {
                return Ok(0);
            }
            bail!("truncated XTLS-Vision block header");
        }

        let cmd = self.buf[0];
        let content_len = u16::from_be_bytes([self.buf[1], self.buf[2]]) as usize;
        let padding_len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
        self.buf.drain(..5);

        let total = content_len + padding_len;
        self.fill_at_least(reader, total).await?;
        if self.buf.len() < total {
            bail!(
                "truncated XTLS-Vision block body (expected {total} bytes, got {})",
                self.buf.len()
            );
        }

        out.extend_from_slice(&self.buf[..content_len]);
        self.buf.drain(..total);

        match cmd {
            COMMAND_PADDING_CONTINUE => {}
            COMMAND_PADDING_END | COMMAND_PADDING_DIRECT => {
                self.passthrough = true;
                if !self.buf.is_empty() {
                    out.append(&mut self.buf);
                }
            }
            other => bail!("unknown XTLS-Vision command byte: 0x{other:02x}"),
        }

        Ok(out.len())
    }

    async fn fill_at_least<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        needed: usize,
    ) -> io::Result<()> {
        let mut tmp = [0u8; 8192];
        while self.buf.len() < needed {
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }
}

/// Stateful writer that wraps initial outbound chunks in XTLS-Vision padding blocks
/// and transitions to direct raw writes once inner TLS handshake completes (or for non-TLS traffic).
pub struct VisionPadder {
    uuid: [u8; 16],
    vless_version: u8,
    response_header_sent: bool,
    uuid_sent: bool,
    passthrough: bool,
    inner_tls_seen: bool,
    padded_packets: usize,
}

impl VisionPadder {
    pub fn new(uuid: [u8; 16], vless_version: u8) -> Self {
        Self {
            uuid,
            vless_version,
            response_header_sent: false,
            uuid_sent: false,
            passthrough: false,
            inner_tls_seen: false,
            padded_packets: 0,
        }
    }

    pub async fn write_payload<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        data: &[u8],
    ) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }

        if self.passthrough {
            writer.write_all(data).await?;
            return writer.flush().await;
        }

        let mut frame = Vec::with_capacity(data.len() + 1024);

        if !self.response_header_sent {
            frame.push(self.vless_version);
            frame.push(0x00);
            self.response_header_sent = true;
        }

        if is_tls_handshake_record(data) {
            self.inner_tls_seen = true;
        }

        let end_now = if self.inner_tls_seen {
            // Keep padding through inner TLS handshake; switch to direct on TLS 1.3 AppData or after 4 blocks
            is_tls_app_data_record(data) || self.padded_packets >= 4
        } else {
            // Non-TLS inner protocol: pad initial chunk then switch to passthrough
            true
        };

        let final_cmd = if end_now {
            if self.inner_tls_seen {
                COMMAND_PADDING_DIRECT
            } else {
                COMMAND_PADDING_END
            }
        } else {
            COMMAND_PADDING_CONTINUE
        };

        let chunks: Vec<&[u8]> = data.chunks(MAX_VISION_CONTENT_CHUNK).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let is_last = i + 1 == chunks.len();
            let cmd = if is_last {
                final_cmd
            } else {
                COMMAND_PADDING_CONTINUE
            };
            let uuid_opt = if !self.uuid_sent {
                self.uuid_sent = true;
                Some(&self.uuid)
            } else {
                None
            };
            let pad_len = compute_padding_len(chunk.len(), self.inner_tls_seen);
            encode_vision_block(&mut frame, uuid_opt, cmd, chunk, pad_len);
            self.padded_packets += 1;
        }

        if end_now {
            self.passthrough = true;
        }

        writer.write_all(&frame).await?;
        writer.flush().await
    }
}

/// Runs a full bidirectional XTLS-Vision relay between an authenticated VLESS client stream
/// and the dialed remote TCP destination.
pub async fn relay_vless_vision<C, R>(
    client: C,
    remote: R,
    uuid: [u8; 16],
    vless_version: u8,
) -> Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (up, down, _) = relay_vless_vision_controlled(
        client,
        remote,
        uuid,
        vless_version,
        &crate::net::ratelimit::SessionControls::default(),
        None,
        "",
        "",
        "",
    )
    .await?;
    Ok((up, down))
}

/// Runs an XTLS-Vision relay with optional per-user bandwidth rate limiting and live quota enforcement.
#[allow(clippy::too_many_arguments)]
pub async fn relay_vless_vision_controlled<C, R>(
    client: C,
    remote: R,
    uuid: [u8; 16],
    vless_version: u8,
    controls: &crate::net::ratelimit::SessionControls,
    stats: Option<&std::sync::Arc<crate::stats::StatsRegistry>>,
    inbound_tag: &str,
    user_email: &str,
    outbound_tag: &str,
) -> Result<(u64, u64, bool)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);

    let mut unpadder = VisionUnpadder::new(uuid);
    let mut padder = VisionPadder::new(uuid, vless_version);

    let live_stats = controls.is_active() && stats.is_some();
    let up_lim = controls.uplink_limiter.clone();
    let down_lim = controls.downlink_limiter.clone();
    let quota = controls.traffic_quota;

    let c2r = async {
        let mut total = 0u64;
        let mut payload = Vec::with_capacity(16384);
        loop {
            let n = unpadder
                .read_payload(&mut client_read, &mut payload)
                .await?;
            if n == 0 {
                let _ = remote_write.shutdown().await;
                break;
            }
            if let Some(ref lim) = up_lim {
                lim.acquire(n).await;
            }
            if live_stats {
                if let Some(s) = stats {
                    s.record_traffic(inbound_tag, Some(user_email), outbound_tag, n as u64, 0);
                    if let Some(limit) = quota {
                        if s.user_total_traffic(user_email) > limit {
                            bail!("user '{user_email}' exceeded traffic quota ({limit} bytes)");
                        }
                    }
                }
            }
            remote_write.write_all(&payload).await?;
            remote_write.flush().await?;
            total += n as u64;
        }
        Ok::<u64, anyhow::Error>(total)
    };

    let r2c = async {
        let mut total = 0u64;
        let mut buf = [0u8; 16384];
        loop {
            let n = remote_read.read(&mut buf).await?;
            if n == 0 {
                let _ = client_write.shutdown().await;
                break;
            }
            if let Some(ref lim) = down_lim {
                lim.acquire(n).await;
            }
            if live_stats {
                if let Some(s) = stats {
                    s.record_traffic(inbound_tag, Some(user_email), outbound_tag, 0, n as u64);
                    if let Some(limit) = quota {
                        if s.user_total_traffic(user_email) > limit {
                            bail!("user '{user_email}' exceeded traffic quota ({limit} bytes)");
                        }
                    }
                }
            }
            padder.write_payload(&mut client_write, &buf[..n]).await?;
            total += n as u64;
        }
        Ok::<u64, anyhow::Error>(total)
    };

    let (up, down) = tokio::try_join!(c2r, r2c)?;
    Ok((up, down, live_stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn vision_padding_and_unpadding_roundtrip_with_passthrough() {
        let uuid = [0xab; 16];
        let mut wire = Vec::new();
        encode_vision_block(
            &mut wire,
            Some(&uuid),
            COMMAND_PADDING_CONTINUE,
            b"hello ",
            17,
        );
        encode_vision_block(&mut wire, None, COMMAND_PADDING_DIRECT, b"world!", 9);
        wire.extend_from_slice(b"raw-direct-bytes");

        let mut cursor = Cursor::new(wire);
        let mut unpadder = VisionUnpadder::new(uuid);
        let mut collected = Vec::new();
        let mut chunk = Vec::new();
        while unpadder
            .read_payload(&mut cursor, &mut chunk)
            .await
            .unwrap()
            > 0
        {
            collected.extend_from_slice(&chunk);
        }

        assert!(unpadder.is_passthrough());
        assert_eq!(collected, b"hello world!raw-direct-bytes");
    }
}
