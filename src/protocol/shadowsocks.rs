use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{ShadowsocksInboundSettings, SniffingConfig};
use crate::net::addr::{Address, Destination};
use crate::net::idle::{ActivityTimer, CONN_IDLE_TIMEOUT, HANDSHAKE_TIMEOUT};
use crate::net::sniff::sniff_bytes;
use crate::router::Router;
use crate::stats::StatsRegistry;
use crate::transport::ConnectionMeta;

const SS2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SS2022_TYPE_CLIENT: u8 = 0x00;
const SS2022_TYPE_SERVER: u8 = 0x01;
const SS2022_TAG_LEN: usize = 16;
const SS2022_MAX_CHUNK_LEN: usize = 0x3fff;
const SS2022_MAX_TIME_DIFF_SECS: u64 = 30;
const SS2022_SALT_CACHE_LIMIT: usize = 16384;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Cipher {
    Aes128Gcm,
    Aes256Gcm,
}

impl Ss2022Cipher {
    pub fn parse(method: &str) -> Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm),
            other => bail!(
                "unsupported Shadowsocks method '{other}' (supported: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm)"
            ),
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
        }
    }

    fn aead_alg(&self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
        }
    }
}

pub fn validate_settings(settings: &ShadowsocksInboundSettings) -> Result<()> {
    let cipher = Ss2022Cipher::parse(&settings.method)?;
    let psk = STANDARD
        .decode(settings.password.trim())
        .context("Shadowsocks 2022 password must be standard base64")?;
    if psk.len() != cipher.key_len() {
        bail!(
            "method '{}' requires a {}-byte base64 PSK, got {} bytes",
            settings.method,
            cipher.key_len(),
            psk.len()
        );
    }
    Ok(())
}

/// Derives a Shadowsocks 2022 session subkey using BLAKE3 key derivation.
pub fn derive_ss2022_subkey(cipher: Ss2022Cipher, psk: &[u8], salt: &[u8]) -> LessSafeKey {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let derived = blake3::derive_key(SS2022_SUBKEY_CONTEXT, &material);
    let unbound = UnboundKey::new(cipher.aead_alg(), &derived[..cipher.key_len()])
        .expect("valid derived key length");
    LessSafeKey::new(unbound)
}

fn make_le_nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(n)
}

pub struct ShadowsocksHandler {
    pub tag: String,
    cipher: Ss2022Cipher,
    psk: Vec<u8>,
    email: String,
    sniffing: SniffingConfig,
    seen_salts: Mutex<HashSet<Vec<u8>>>,
}

impl ShadowsocksHandler {
    pub fn from_settings(
        tag: String,
        settings: ShadowsocksInboundSettings,
        sniffing: SniffingConfig,
    ) -> Result<Self> {
        validate_settings(&settings)?;
        let cipher = Ss2022Cipher::parse(&settings.method)?;
        let psk = STANDARD.decode(settings.password.trim())?;
        let email = settings.email.unwrap_or_else(|| format!("ss2022-{tag}"));
        Ok(Self {
            tag,
            cipher,
            psk,
            email,
            sniffing,
            seen_salts: Mutex::new(HashSet::new()),
        })
    }

    fn record_salt(&self, salt: &[u8]) -> Result<()> {
        let mut guard = self
            .seen_salts
            .lock()
            .map_err(|_| anyhow!("salt cache lock poisoned"))?;
        if guard.contains(salt) {
            bail!("replayed Shadowsocks 2022 salt rejected");
        }
        if guard.len() >= SS2022_SALT_CACHE_LIMIT {
            guard.clear();
        }
        guard.insert(salt.to_vec());
        Ok(())
    }

    pub async fn handle_connection<S>(
        &self,
        mut stream: S,
        meta: ConnectionMeta,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let key_len = self.cipher.key_len();

        // 1. Read client salt + fixed request header + variable request header within HANDSHAKE_TIMEOUT
        let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut client_salt = vec![0u8; key_len];
            stream.read_exact(&mut client_salt).await?;
            self.record_salt(&client_salt)?;

            let read_key = derive_ss2022_subkey(self.cipher, &self.psk, &client_salt);
            let mut read_nonce = 0u64;

            // Fixed header: [type(1) | timestamp(8) | var_len(2)] + tag(16)
            let mut fixed_ct = [0u8; 11 + SS2022_TAG_LEN];
            stream.read_exact(&mut fixed_ct).await?;
            let fixed_pt = read_key
                .open_in_place(make_le_nonce(read_nonce), Aad::empty(), &mut fixed_ct)
                .map_err(|_| anyhow!("Shadowsocks 2022 fixed header authentication failed"))?;
            read_nonce += 1;

            if fixed_pt[0] != SS2022_TYPE_CLIENT {
                bail!(
                    "unexpected Shadowsocks 2022 header type: 0x{:02x}",
                    fixed_pt[0]
                );
            }
            let ts = u64::from_be_bytes(fixed_pt[1..9].try_into().unwrap());
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now.abs_diff(ts) > SS2022_MAX_TIME_DIFF_SECS {
                bail!("Shadowsocks 2022 timestamp skew exceeds {SS2022_MAX_TIME_DIFF_SECS}s");
            }
            let var_len = u16::from_be_bytes([fixed_pt[9], fixed_pt[10]]) as usize;
            if var_len < 7 {
                bail!("Shadowsocks 2022 variable header too short: {var_len}");
            }

            // Variable header: [SOCKS5 addr + port | padding_len(2) | padding | initial_payload] + tag(16)
            let mut var_ct = vec![0u8; var_len + SS2022_TAG_LEN];
            stream.read_exact(&mut var_ct).await?;
            let var_pt = read_key
                .open_in_place(make_le_nonce(read_nonce), Aad::empty(), &mut var_ct)
                .map_err(|_| anyhow!("Shadowsocks 2022 variable header authentication failed"))?;
            read_nonce += 1;

            let (addr, port, after_addr) = parse_socks5_slice(var_pt)?;
            if after_addr + 2 > var_pt.len() {
                bail!("Shadowsocks 2022 missing padding length");
            }
            let pad_len = u16::from_be_bytes([var_pt[after_addr], var_pt[after_addr + 1]]) as usize;
            let payload_start = after_addr + 2 + pad_len;
            if payload_start > var_pt.len() {
                bail!("Shadowsocks 2022 padding length exceeds variable header");
            }
            let initial_payload = var_pt[payload_start..].to_vec();

            Ok::<_, anyhow::Error>((
                client_salt,
                read_key,
                read_nonce,
                Destination::tcp(addr, port),
                initial_payload,
            ))
        })
        .await;

        let Ok(handshake) = handshake else {
            bail!(
                "Shadowsocks 2022 request header not received within {}s",
                HANDSHAKE_TIMEOUT.as_secs()
            );
        };
        let (client_salt, read_key, mut read_nonce, orig_dest, initial_payload) = handshake?;

        // Optional sniffing on initial payload
        let sniffed = if self.sniffing.enabled && !initial_payload.is_empty() {
            sniff_bytes(&initial_payload, &self.sniffing.dest_override)
        } else {
            None
        };
        let mut route_dest = orig_dest.clone();
        let mut dial_dest = orig_dest;
        let sniffed_proto = sniffed.as_ref().map(|s| s.protocol.as_str());
        if let Some(ref s) = sniffed {
            route_dest.address = Address::Domain(s.domain.clone());
            if !self.sniffing.route_only {
                dial_dest.address = Address::Domain(s.domain.clone());
            }
        }

        let outbound = router.route_with_protocol(&self.tag, &route_dest, sniffed_proto);
        tracing::info!(
            inbound = %self.tag,
            user = %self.email,
            peer = %meta.peer_addr,
            dest = %dial_dest,
            outbound = %outbound.tag(),
            "accepted Shadowsocks 2022 TCP"
        );

        let remote = outbound.dial_tcp(&dial_dest).await?;
        let (mut remote_read, mut remote_write) = tokio::io::split(remote);
        let (mut client_read, mut client_write) = tokio::io::split(stream);

        let mut up_total = 0u64;
        if !initial_payload.is_empty() {
            remote_write.write_all(&initial_payload).await?;
            remote_write.flush().await?;
            up_total += initial_payload.len() as u64;
        }

        let activity = ActivityTimer::new();

        let uplink = async {
            let mut len_ct = [0u8; 2 + SS2022_TAG_LEN];
            let mut chunk_ct = vec![0u8; SS2022_MAX_CHUNK_LEN + SS2022_TAG_LEN];
            let mut transferred = up_total;
            loop {
                match client_read.read_exact(&mut len_ct).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        let _ = remote_write.shutdown().await;
                        return Ok(transferred);
                    }
                    Err(e) => return Err(e.into()),
                }
                let len_pt = read_key
                    .open_in_place(make_le_nonce(read_nonce), Aad::empty(), &mut len_ct)
                    .map_err(|_| anyhow!("Shadowsocks 2022 chunk length auth failed"))?;
                read_nonce += 1;
                let chunk_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                if chunk_len > SS2022_MAX_CHUNK_LEN {
                    bail!("Shadowsocks 2022 chunk length {chunk_len} exceeds max");
                }
                let ct_slice = &mut chunk_ct[..chunk_len + SS2022_TAG_LEN];
                client_read.read_exact(ct_slice).await?;
                let pt = read_key
                    .open_in_place(make_le_nonce(read_nonce), Aad::empty(), ct_slice)
                    .map_err(|_| anyhow!("Shadowsocks 2022 chunk payload auth failed"))?;
                read_nonce += 1;
                activity.touch();
                remote_write.write_all(pt).await?;
                remote_write.flush().await?;
                transferred += pt.len() as u64;
            }
        };

        let cipher = self.cipher;
        let psk = self.psk.clone();
        let downlink = async {
            let mut server_salt = vec![0u8; key_len];
            rand::rngs::OsRng.fill_bytes(&mut server_salt);
            let write_key = derive_ss2022_subkey(cipher, &psk, &server_salt);
            let mut write_nonce = 0u64;
            let mut resp_header_sent = false;
            let mut plain_buf = vec![0u8; SS2022_MAX_CHUNK_LEN];
            let mut transferred = 0u64;

            loop {
                let n = remote_read.read(&mut plain_buf).await?;
                if n == 0 {
                    let _ = client_write.shutdown().await;
                    return Ok::<u64, anyhow::Error>(transferred);
                }
                activity.touch();
                let chunk = &plain_buf[..n];

                if !resp_header_sent {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let mut hdr = Vec::with_capacity(1 + 8 + key_len + 2 + SS2022_TAG_LEN);
                    hdr.push(SS2022_TYPE_SERVER);
                    hdr.extend_from_slice(&now.to_be_bytes());
                    hdr.extend_from_slice(&client_salt);
                    hdr.extend_from_slice(&(n as u16).to_be_bytes());
                    write_key
                        .seal_in_place_append_tag(
                            make_le_nonce(write_nonce),
                            Aad::empty(),
                            &mut hdr,
                        )
                        .map_err(|_| anyhow!("SS2022 response header seal failed"))?;
                    write_nonce += 1;

                    let mut payload = Vec::with_capacity(n + SS2022_TAG_LEN);
                    payload.extend_from_slice(chunk);
                    write_key
                        .seal_in_place_append_tag(
                            make_le_nonce(write_nonce),
                            Aad::empty(),
                            &mut payload,
                        )
                        .map_err(|_| anyhow!("SS2022 initial payload seal failed"))?;
                    write_nonce += 1;

                    client_write.write_all(&server_salt).await?;
                    client_write.write_all(&hdr).await?;
                    client_write.write_all(&payload).await?;
                    client_write.flush().await?;
                    resp_header_sent = true;
                } else {
                    let mut len_buf = Vec::with_capacity(2 + SS2022_TAG_LEN);
                    len_buf.extend_from_slice(&(n as u16).to_be_bytes());
                    write_key
                        .seal_in_place_append_tag(
                            make_le_nonce(write_nonce),
                            Aad::empty(),
                            &mut len_buf,
                        )
                        .map_err(|_| anyhow!("SS2022 chunk len seal failed"))?;
                    write_nonce += 1;

                    let mut payload = Vec::with_capacity(n + SS2022_TAG_LEN);
                    payload.extend_from_slice(chunk);
                    write_key
                        .seal_in_place_append_tag(
                            make_le_nonce(write_nonce),
                            Aad::empty(),
                            &mut payload,
                        )
                        .map_err(|_| anyhow!("SS2022 chunk payload seal failed"))?;
                    write_nonce += 1;

                    client_write.write_all(&len_buf).await?;
                    client_write.write_all(&payload).await?;
                    client_write.flush().await?;
                }
                transferred += n as u64;
            }
        };

        let (up, down) = tokio::select! {
            res = async { tokio::try_join!(uplink, downlink) } => res?,
            _ = activity.wait_idle(CONN_IDLE_TIMEOUT) => {
                bail!("Shadowsocks 2022 TCP session idle timeout");
            }
        };

        if let Some(s) = &stats {
            s.record_traffic(&self.tag, Some(&self.email), outbound.tag(), up, down);
        }
        Ok(())
    }
}

fn parse_socks5_slice(buf: &[u8]) -> Result<(Address, u16, usize)> {
    if buf.is_empty() {
        bail!("empty SOCKS5 address");
    }
    let (addr, pos) = match buf[0] {
        ATYP_IPV4 => {
            if buf.len() < 1 + 4 + 2 {
                bail!("truncated IPv4 SOCKS5 address");
            }
            let ip: [u8; 4] = buf[1..5].try_into().unwrap();
            (Address::Ipv4(Ipv4Addr::from(ip)), 5)
        }
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                bail!("truncated domain length");
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                bail!("truncated domain SOCKS5 address");
            }
            let dom = std::str::from_utf8(&buf[2..2 + len])
                .context("invalid UTF-8 in domain")?
                .to_string();
            (Address::Domain(dom), 2 + len)
        }
        ATYP_IPV6 => {
            if buf.len() < 1 + 16 + 2 {
                bail!("truncated IPv6 SOCKS5 address");
            }
            let ip: [u8; 16] = buf[1..17].try_into().unwrap();
            let v6 = Ipv6Addr::from(ip);
            let addr = match v6.to_ipv4_mapped() {
                Some(v4) => Address::Ipv4(v4),
                None => Address::Ipv6(v6),
            };
            (addr, 17)
        }
        other => bail!("unsupported SOCKS5 atyp 0x{other:02x}"),
    };
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    Ok((addr, port, pos + 2))
}

/// Encodes a Shadowsocks 2022 client request stream prefix (salt + fixed header + variable header
/// with initial payload) and returns `(wire_bytes, client_salt, write_key, next_nonce)`.
pub fn encode_ss2022_client_handshake(
    cipher: Ss2022Cipher,
    psk: &[u8],
    dest: &Destination,
    initial_payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, LessSafeKey, u64)> {
    let key_len = cipher.key_len();
    let mut salt = vec![0u8; key_len];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let key = derive_ss2022_subkey(cipher, psk, &salt);

    let mut var_plain = crate::protocol::trojan::encode_socks5_addr(dest);
    let pad_len: u16 = 16;
    var_plain.extend_from_slice(&pad_len.to_be_bytes());
    var_plain.resize(var_plain.len() + pad_len as usize, 0x55);
    var_plain.extend_from_slice(initial_payload);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut fixed = Vec::with_capacity(11 + SS2022_TAG_LEN);
    fixed.push(SS2022_TYPE_CLIENT);
    fixed.extend_from_slice(&now.to_be_bytes());
    fixed.extend_from_slice(&(var_plain.len() as u16).to_be_bytes());
    key.seal_in_place_append_tag(make_le_nonce(0), Aad::empty(), &mut fixed)
        .map_err(|_| anyhow!("seal fixed failed"))?;

    key.seal_in_place_append_tag(make_le_nonce(1), Aad::empty(), &mut var_plain)
        .map_err(|_| anyhow!("seal var failed"))?;

    let mut wire = Vec::with_capacity(salt.len() + fixed.len() + var_plain.len());
    wire.extend_from_slice(&salt);
    wire.extend_from_slice(&fixed);
    wire.extend_from_slice(&var_plain);
    Ok((wire, salt, key, 2))
}

/// Reads and decrypts the Shadowsocks 2022 server response header + initial payload (used in tests).
pub async fn read_ss2022_server_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: Ss2022Cipher,
    psk: &[u8],
    expected_client_salt: &[u8],
) -> Result<Vec<u8>> {
    let key_len = cipher.key_len();
    let mut server_salt = vec![0u8; key_len];
    reader.read_exact(&mut server_salt).await?;
    let key = derive_ss2022_subkey(cipher, psk, &server_salt);

    let mut hdr = vec![0u8; 1 + 8 + key_len + 2 + SS2022_TAG_LEN];
    reader.read_exact(&mut hdr).await?;
    let hdr_pt = key
        .open_in_place(make_le_nonce(0), Aad::empty(), &mut hdr)
        .map_err(|_| anyhow!("server response header auth failed"))?;
    if hdr_pt[0] != SS2022_TYPE_SERVER {
        bail!("unexpected server response type");
    }
    if &hdr_pt[9..9 + key_len] != expected_client_salt {
        bail!("server echoed wrong request salt");
    }
    let init_len = u16::from_be_bytes([hdr_pt[9 + key_len], hdr_pt[10 + key_len]]) as usize;
    let mut payload = vec![0u8; init_len + SS2022_TAG_LEN];
    reader.read_exact(&mut payload).await?;
    let pt = key
        .open_in_place(make_le_nonce(1), Aad::empty(), &mut payload)
        .map_err(|_| anyhow!("server initial payload auth failed"))?;
    Ok(pt.to_vec())
}
