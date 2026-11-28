//! XTLS Vision (`flow: xtls-rprx-vision`), server side.
//!
//! The padding rules, inner-TLS detection and the switch to raw copying follow Xray-core's
//! `proxy/proxy.go` (`XtlsFilterTls`, `XtlsPadding`, `XtlsUnpadding`, `VisionReader`,
//! `VisionWriter`) so that stock Xray clients interoperate.
//!
//! After a side sends `CommandPaddingDirect`, everything it sends next bypasses the outer
//! TLS/REALITY layer and goes straight onto the TCP socket. Each direction switches on its own.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use rand::Rng;
use rustls::ServerConnection;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::net::idle::{ActivityTimer, CONN_IDLE_TIMEOUT};
use crate::transport::XtlsParts;

pub const FLOW_VISION: &str = "xtls-rprx-vision";
pub const FLOW_VISION_UDP443: &str = "xtls-rprx-vision-udp443";

pub const COMMAND_PADDING_CONTINUE: u8 = 0x00;
pub const COMMAND_PADDING_END: u8 = 0x01;
pub const COMMAND_PADDING_DIRECT: u8 = 0x02;

/// Xray's `buf.Size`; a padded block (header + content + padding) never exceeds it.
const BUF_SIZE: usize = 8192;
/// UUID (16) + command (1) + content length (2) + padding length (2).
const BLOCK_OVERHEAD: usize = 21;

const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

/// What Vision has learned about the inner (proxied) traffic. Shared by both directions.
#[derive(Debug)]
pub struct TrafficState {
    packets_to_filter: i32,
    enable_xtls: bool,
    is_tls12_or_above: bool,
    is_tls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl Default for TrafficState {
    fn default() -> Self {
        Self {
            packets_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }
}

impl TrafficState {
    /// Port of `XtlsFilterTls`: looks for an inner TLS 1.3 ServerHello to decide whether the
    /// connection may later be copied raw.
    pub fn filter_tls(&mut self, b: &[u8]) {
        if self.packets_to_filter <= 0 {
            return;
        }
        self.packets_to_filter -= 1;

        if b.len() >= 6 {
            if b[..3] == TLS_SERVER_HANDSHAKE_START && b[5] == 0x02 {
                self.remaining_server_hello = ((b[3] as i32) << 8 | b[4] as i32) + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if b.len() >= 79 && self.remaining_server_hello >= 79 {
                    let sid_len = b[43] as usize;
                    if b.len() >= 46 + sid_len {
                        self.cipher = u16::from_be_bytes([b[44 + sid_len], b[45 + sid_len]]);
                    }
                }
            } else if b[..2] == TLS_CLIENT_HANDSHAKE_START && b[5] == 0x01 {
                self.is_tls = true;
            }
        }

        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(b.len());
            self.remaining_server_hello -= b.len() as i32;
            if contains(&b[..end], &TLS13_SUPPORTED_VERSIONS) {
                // TLS 1.3 suites except TLS_AES_128_CCM_8_SHA256 (0x1305).
                if matches!(self.cipher, 0x1301..=0x1304) {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packets_to_filter = 0;
            }
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn padding_len(content_len: usize, long_padding: bool) -> usize {
    let mut rng = rand::thread_rng();
    let len = if long_padding && content_len < 900 {
        rng.gen_range(0..500) + 900 - content_len
    } else {
        rng.gen_range(0..256)
    };
    len.min(BUF_SIZE.saturating_sub(BLOCK_OVERHEAD + content_len))
}

/// Encodes a single Vision padding block into `out`.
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

/// Removes Vision padding from the peer's stream (port of `XtlsUnpadding` + `VisionReader`).
/// Works for either side: the server uses it on uplink data, a client on downlink data.
#[derive(Debug)]
pub struct VisionReader {
    uuid: [u8; 16],
    remaining_command: i32,
    remaining_content: i32,
    remaining_padding: i32,
    current_command: u8,
    within_padding: bool,
    direct: bool,
}

impl VisionReader {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            within_padding: true,
            direct: false,
        }
    }

    /// True once the peer sent `CommandPaddingDirect`: its next bytes arrive on raw TCP.
    pub fn switched_to_direct(&self) -> bool {
        self.direct
    }

    /// Processes one chunk of decrypted data and returns the payload it carries.
    pub fn process(&mut self, b: &[u8], state: &mut TrafficState) -> io::Result<Vec<u8>> {
        let payload = if self.within_padding || state.packets_to_filter > 0 {
            let payload = self.unpad(b);
            // `remaining_command > 0` (not in Xray): a block header split across chunks means
            // the block is still in progress, so the command byte is not final yet.
            if self.remaining_command > 0
                || self.remaining_content > 0
                || self.remaining_padding > 0
                || self.current_command == 0
            {
                self.within_padding = true;
            } else if self.current_command == COMMAND_PADDING_END {
                self.within_padding = false;
            } else if self.current_command == COMMAND_PADDING_DIRECT {
                self.within_padding = false;
                self.direct = true;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown Vision command {}", self.current_command),
                ));
            }
            payload
        } else {
            b.to_vec()
        };
        if state.packets_to_filter > 0 {
            state.filter_tls(&payload);
        }
        Ok(payload)
    }

    fn unpad(&mut self, mut b: &[u8]) -> Vec<u8> {
        if self.remaining_command == -1
            && self.remaining_content == -1
            && self.remaining_padding == -1
        {
            if b.len() >= 21 && b[..16] == self.uuid {
                b = &b[16..];
                self.remaining_command = 5;
            } else {
                return b.to_vec();
            }
        }

        let mut out = Vec::with_capacity(b.len());
        while !b.is_empty() {
            if self.remaining_command > 0 {
                let byte = b[0];
                b = &b[1..];
                match self.remaining_command {
                    5 => self.current_command = byte,
                    4 => self.remaining_content = (byte as i32) << 8,
                    3 => self.remaining_content |= byte as i32,
                    2 => self.remaining_padding = (byte as i32) << 8,
                    1 => self.remaining_padding |= byte as i32,
                    _ => {}
                }
                self.remaining_command -= 1;
            } else if self.remaining_content > 0 {
                let n = (self.remaining_content as usize).min(b.len());
                out.extend_from_slice(&b[..n]);
                b = &b[n..];
                self.remaining_content -= n as i32;
            } else {
                let n = (self.remaining_padding.max(0) as usize).min(b.len());
                b = &b[n..];
                self.remaining_padding -= n as i32;
            }

            if self.remaining_command <= 0
                && self.remaining_content <= 0
                && self.remaining_padding <= 0
            {
                if self.current_command == COMMAND_PADDING_CONTINUE {
                    self.remaining_command = 5;
                } else {
                    self.remaining_command = -1;
                    self.remaining_content = -1;
                    self.remaining_padding = -1;
                    out.extend_from_slice(b);
                    break;
                }
            }
        }
        out
    }
}

/// Adds Vision padding to data sent to the peer (port of `VisionWriter`).
#[derive(Debug)]
pub struct VisionWriter {
    uuid: Option<[u8; 16]>,
    header: Option<[u8; 2]>,
    is_padding: bool,
}

impl VisionWriter {
    /// `response_header` is written in front of the first block (the VLESS response header on
    /// the server side; `None` for a client).
    pub fn new(uuid: [u8; 16], response_header: Option<[u8; 2]>) -> Self {
        Self {
            uuid: Some(uuid),
            header: response_header,
            is_padding: true,
        }
    }

    /// Encodes one chunk read from the other end. Returns the bytes to send inside the outer
    /// TLS layer and whether everything after them must be written to raw TCP.
    pub fn encode(&mut self, data: &[u8], state: &mut TrafficState) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(data.len() + 1024);
        if let Some(h) = self.header.take() {
            out.extend_from_slice(&h);
        }
        if state.packets_to_filter > 0 {
            state.filter_tls(data);
        }
        if !self.is_padding {
            out.extend_from_slice(data);
            return (out, false);
        }

        let chunks: Vec<&[u8]> = data.chunks(BUF_SIZE - BLOCK_OVERHEAD).collect();
        let last = chunks.len().saturating_sub(1);
        let final_command = if state.enable_xtls {
            COMMAND_PADDING_DIRECT
        } else {
            COMMAND_PADDING_END
        };
        let mut long_padding = state.is_tls;
        let mut switch_direct = false;

        for (i, b) in chunks.iter().enumerate() {
            if state.is_tls && b.len() >= 6 && b[..3] == TLS_APPLICATION_DATA_START {
                if state.enable_xtls {
                    switch_direct = true;
                }
                let command = if i == last {
                    final_command
                } else {
                    COMMAND_PADDING_CONTINUE
                };
                let pad = padding_len(b.len(), true);
                encode_vision_block(&mut out, self.uuid.take().as_ref(), command, b, pad);
                self.is_padding = false;
                long_padding = false;
                continue;
            } else if !state.is_tls12_or_above && state.packets_to_filter <= 1 {
                // Not TLS (or old TLS): stop padding, send the rest of this read unpadded.
                self.is_padding = false;
                let pad = padding_len(b.len(), long_padding);
                encode_vision_block(
                    &mut out,
                    self.uuid.take().as_ref(),
                    COMMAND_PADDING_END,
                    b,
                    pad,
                );
                for rest in &chunks[i + 1..] {
                    out.extend_from_slice(rest);
                }
                break;
            }

            let command = if i == last && !self.is_padding {
                final_command
            } else {
                COMMAND_PADDING_CONTINUE
            };
            let pad = padding_len(b.len(), long_padding);
            encode_vision_block(&mut out, self.uuid.take().as_ref(), command, b, pad);
        }

        (out, switch_direct)
    }
}

fn tls_err(e: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

fn take_tls_output(conn: &mut ServerConnection) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out)?;
    }
    Ok(out)
}

/// Write side of a connection that can move from the outer TLS layer to raw TCP.
#[derive(Clone)]
struct XtlsSink {
    conn: Arc<Mutex<ServerConnection>>,
    tcp: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
}

impl XtlsSink {
    async fn write_tls(&self, data: &[u8]) -> io::Result<()> {
        // Hold the socket lock while encrypting so records leave in sequence-number order.
        let mut tcp = self.tcp.lock().await;
        let out = {
            let mut conn = self.conn.lock().expect("tls state poisoned");
            conn.writer().write_all(data)?;
            take_tls_output(&mut conn)?
        };
        tcp.write_all(&out).await
    }

    async fn flush_tls(&self) -> io::Result<()> {
        self.write_tls(&[]).await
    }

    async fn write_raw(&self, data: &[u8]) -> io::Result<()> {
        self.tcp.lock().await.write_all(data).await
    }

    async fn close(&self, direct: bool) {
        let mut tcp = self.tcp.lock().await;
        if !direct {
            let out = {
                let mut conn = self.conn.lock().expect("tls state poisoned");
                conn.send_close_notify();
                take_tls_output(&mut conn).unwrap_or_default()
            };
            let _ = tcp.write_all(&out).await;
        }
        let _ = tcp.shutdown().await;
    }
}

/// Read side of a connection that can move from the outer TLS layer to raw TCP.
struct XtlsSource {
    conn: Arc<Mutex<ServerConnection>>,
    tcp: OwnedReadHalf,
    pending: Vec<u8>,
    sink: XtlsSink,
}

impl XtlsSource {
    /// Reads decrypted data, feeding rustls exactly one TLS record at a time so no raw bytes
    /// past a `PaddingDirect` record are ever consumed. Returns 0 at end of stream.
    async fn read_tls(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            {
                let mut conn = self.conn.lock().expect("tls state poisoned");
                match conn.reader().read(out) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }

            let Some(record) = self.next_record().await? else {
                return Ok(0);
            };
            let needs_flush = {
                let mut conn = self.conn.lock().expect("tls state poisoned");
                let mut rd: &[u8] = &record;
                while !rd.is_empty() {
                    conn.read_tls(&mut rd)?;
                    conn.process_new_packets().map_err(tls_err)?;
                }
                conn.wants_write()
            };
            if needs_flush {
                self.sink.flush_tls().await?;
            }
        }
    }

    /// Plaintext rustls already decrypted but nobody read yet.
    fn drain_plaintext(&mut self) -> io::Result<Vec<u8>> {
        let mut conn = self.conn.lock().expect("tls state poisoned");
        let mut out = Vec::new();
        match conn.reader().read_to_end(&mut out) {
            Ok(_) => Ok(out),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(out),
            Err(e) => Err(e),
        }
    }

    async fn read_raw(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.pending.is_empty() {
            let n = self.pending.len().min(out.len());
            out[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            return Ok(n);
        }
        self.tcp.read(out).await
    }

    async fn fill(&mut self, n: usize) -> io::Result<bool> {
        let mut tmp = [0u8; 16 * 1024];
        while self.pending.len() < n {
            let got = self.tcp.read(&mut tmp).await?;
            if got == 0 {
                return Ok(false);
            }
            self.pending.extend_from_slice(&tmp[..got]);
        }
        Ok(true)
    }

    async fn next_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        if !self.fill(5).await? {
            if self.pending.is_empty() {
                return Ok(None);
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let len = 5 + u16::from_be_bytes([self.pending[3], self.pending[4]]) as usize;
        if !self.fill(len).await? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(Some(self.pending.drain(..len).collect()))
    }
}

/// Relays an authenticated VLESS Vision session between the client and `remote`.
pub async fn relay_vless_vision<R>(
    parts: XtlsParts,
    remote: R,
    uuid: [u8; 16],
    vless_version: u8,
) -> Result<(u64, u64)>
where
    R: AsyncRead + AsyncWrite + Unpin,
{
    let XtlsParts { conn, tcp, pending } = parts;
    let (tcp_read, tcp_write) = tcp.into_split();
    let sink = XtlsSink {
        conn: Arc::new(Mutex::new(conn)),
        tcp: Arc::new(tokio::sync::Mutex::new(tcp_write)),
    };
    let mut source = XtlsSource {
        conn: Arc::clone(&sink.conn),
        tcp: tcp_read,
        pending,
        sink: sink.clone(),
    };
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);
    let state = Mutex::new(TrafficState::default());
    let activity = ActivityTimer::new();

    let uplink = async {
        let mut reader = VisionReader::new(uuid);
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0u64;
        let mut direct = false;
        loop {
            let n = if direct {
                source.read_raw(&mut buf).await?
            } else {
                source.read_tls(&mut buf).await?
            };
            if n == 0 {
                break;
            }
            activity.touch();

            let mut payload = if direct {
                buf[..n].to_vec()
            } else {
                let mut st = state.lock().expect("vision state poisoned");
                reader.process(&buf[..n], &mut st)?
            };
            if !direct && reader.switched_to_direct() {
                direct = true;
                payload.extend_from_slice(&source.drain_plaintext()?);
            }
            if !payload.is_empty() {
                remote_write.write_all(&payload).await?;
                total += payload.len() as u64;
            }
        }
        let _ = remote_write.shutdown().await;
        Ok::<u64, io::Error>(total)
    };

    let downlink = async {
        let mut writer = VisionWriter::new(uuid, Some([vless_version, 0x00]));
        let mut buf = vec![0u8; BUF_SIZE];
        let mut total = 0u64;
        let mut direct = false;
        loop {
            let n = remote_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            activity.touch();
            total += n as u64;

            if direct {
                sink.write_raw(&buf[..n]).await?;
                continue;
            }
            let (frame, switch_direct) = {
                let mut st = state.lock().expect("vision state poisoned");
                writer.encode(&buf[..n], &mut st)
            };
            sink.write_tls(&frame).await?;
            direct = switch_direct;
        }
        sink.close(direct).await;
        Ok::<u64, io::Error>(total)
    };

    let relay = async { tokio::try_join!(uplink, downlink) };
    tokio::select! {
        res = relay => Ok(res?),
        _ = activity.wait_idle(CONN_IDLE_TIMEOUT) => {
            anyhow::bail!("Vision connection idle for {}s", CONN_IDLE_TIMEOUT.as_secs())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls13_server_hello() -> Vec<u8> {
        // Record header + ServerHello with TLS_AES_128_GCM_SHA256 and supported_versions=TLS 1.3.
        let mut body = vec![0x02, 0, 0, 0, 0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(32);
        body.extend_from_slice(&[0x22; 32]); // session id
        body.extend_from_slice(&[0x13, 0x01, 0x00]); // cipher, compression
        let exts = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let hs_len = body.len() - 4;
        body[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        rec
    }

    #[test]
    fn writer_switches_to_direct_on_inner_tls13_application_data() {
        let uuid = [0xab; 16];
        let mut state = TrafficState::default();
        let mut writer = VisionWriter::new(uuid, Some([0, 0]));
        let mut client_state = TrafficState::default();
        let mut client = VisionReader::new(uuid);

        let (frame, direct) = writer.encode(&tls13_server_hello(), &mut state);
        assert!(!direct);
        assert!(state.enable_xtls);
        let got = client.process(&frame[2..], &mut client_state).unwrap();
        assert_eq!(got, tls13_server_hello());
        assert!(!client.switched_to_direct());

        let app_data = [0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb];
        let (frame, direct) = writer.encode(&app_data, &mut state);
        assert!(direct, "TLS 1.3 application data must trigger direct copy");
        assert_eq!(client.process(&frame, &mut client_state).unwrap(), app_data);
        assert!(client.switched_to_direct());
    }

    #[test]
    fn non_tls_traffic_ends_padding_without_direct() {
        let uuid = [0x01; 16];
        let mut state = TrafficState::default();
        let mut writer = VisionWriter::new(uuid, None);
        let mut client_state = TrafficState::default();
        let mut client = VisionReader::new(uuid);

        let mut received = Vec::new();
        for i in 0..10u8 {
            let msg = [b'x', i];
            let (frame, direct) = writer.encode(&msg, &mut state);
            assert!(!direct);
            received.extend(client.process(&frame, &mut client_state).unwrap());
        }
        assert!(!client.switched_to_direct());
        let expected: Vec<u8> = (0..10u8).flat_map(|i| [b'x', i]).collect();
        assert_eq!(received, expected);
    }

    #[test]
    fn reader_handles_blocks_split_across_chunks() {
        let uuid = [0x5a; 16];
        let mut wire = Vec::new();
        encode_vision_block(
            &mut wire,
            Some(&uuid),
            COMMAND_PADDING_CONTINUE,
            b"hello ",
            30,
        );
        encode_vision_block(&mut wire, None, COMMAND_PADDING_END, b"world", 7);
        wire.extend_from_slice(b"!");

        let mut reader = VisionReader::new(uuid);
        let mut state = TrafficState::default();
        let mut got = reader.process(&wire[..25], &mut state).unwrap();
        for chunk in wire[25..].chunks(3) {
            got.extend(reader.process(chunk, &mut state).unwrap());
        }
        assert_eq!(got, b"hello world!");
        assert!(!reader.switched_to_direct());
    }
}
