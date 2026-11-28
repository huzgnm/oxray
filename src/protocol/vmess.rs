//! VMess AEAD (`alterId == 0`) inbound protocol compatible with Xray-core / v2fly clients.
//! Implements:
//! - AuthID (AES-128-ECB + CRC32 + ±120s timestamp + anti-replay cache)
//! - Nested HMAC-SHA256 `VMessAEADKDF` header key/nonce derivation
//! - AES-128-GCM AEAD encrypted request & response headers + FNV1a-32 checksum
//! - AES-128-GCM, ChaCha20-Poly1305, and None chunk streams with optional SHAKE128 length masking
//! - Dynamic user management (`add_user` / `remove_user_by_email`), sniffing, and traffic stats

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use anyhow::{anyhow, bail, Context, Result};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update as ShakeUpdate, XofReader};
use sha3::Shake128;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::config::{SniffingConfig, VmessInboundSettings};
use crate::net::access_log::AccessLogger;
use crate::net::addr::{Address, Destination};
use crate::net::dns::DnsResolver;
use crate::net::idle::{
    copy_bidirectional_idle, ActivityTimer, CONN_IDLE_TIMEOUT, HANDSHAKE_TIMEOUT,
};
use crate::net::sniff::sniff_bytes;
use crate::router::Router;
use crate::stats::{CountingStream, StatsRegistry, TrafficCounter};
use crate::transport::ConnectionMeta;

const VMESS_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_SALT_BASE: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HDR_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HDR_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HDR_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";

const VMESS_VERSION: u8 = 0x01;
const VMESS_CMD_TCP: u8 = 0x01;
const VMESS_CMD_UDP: u8 = 0x02;
const VMESS_CMD_MUX: u8 = 0x03;
const VMESS_OPT_AUTH_LENGTH: u8 = 0x10;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const VMESS_OPT_CHUNK_STREAM: u8 = 0x01;
const VMESS_OPT_CHUNK_MASKING: u8 = 0x04;
const VMESS_OPT_GLOBAL_PADDING: u8 = 0x08;

const SEC_AES_128_GCM: u8 = 0x03;
const SEC_CHACHA20_POLY1305: u8 = 0x04;
const SEC_NONE: u8 = 0x05;

const ADDR_IPV4: u8 = 0x01;
const ADDR_DOMAIN: u8 = 0x02;
const ADDR_IPV6: u8 = 0x03;

const MAX_TIME_SKEW_SECS: u64 = 120;
const AUTH_ID_CACHE_LIMIT: usize = 16384;
const MAX_CHUNK_PAYLOAD: usize = 16384;

#[derive(Debug, Clone)]
pub struct VmessClient {
    pub uuid: Uuid,
    pub email: String,
    pub level: u32,
    pub cmd_key: [u8; 16],
    pub auth_id_key: [u8; 16],
}

impl VmessClient {
    pub fn new(uuid: Uuid, email: String, level: u32) -> Self {
        let cmd_key = compute_vmess_cmd_key(&uuid);
        let auth_id_key = vmess_kdf16(&cmd_key, &[KDF_SALT_AUTH_ID]);
        Self {
            uuid,
            email,
            level,
            cmd_key,
            auth_id_key,
        }
    }
}

pub struct VmessHandler {
    pub tag: String,
    clients: RwLock<HashMap<Uuid, VmessClient>>,
    sniffing: SniffingConfig,
    seen_auth_ids: Mutex<HashSet<[u8; 16]>>,
}

impl VmessHandler {
    pub fn from_settings(
        tag: String,
        settings: VmessInboundSettings,
        sniffing: SniffingConfig,
    ) -> Result<Self> {
        let mut clients = HashMap::with_capacity(settings.clients.len());
        for c in settings.clients {
            let uuid = Uuid::parse_str(&c.id)
                .with_context(|| format!("{tag}: invalid VMess client UUID '{}'", c.id))?;
            let email = c.email.unwrap_or_else(|| uuid.to_string());
            clients.insert(uuid, VmessClient::new(uuid, email, c.level));
        }
        Ok(Self {
            tag,
            clients: RwLock::new(clients),
            sniffing,
            seen_auth_ids: Mutex::new(HashSet::new()),
        })
    }

    pub fn add_user(&self, uuid: Uuid, email: String, level: u32) -> Result<()> {
        let mut guard = self
            .clients
            .write()
            .map_err(|_| anyhow!("VMess client lock poisoned"))?;
        guard.insert(uuid, VmessClient::new(uuid, email, level));
        Ok(())
    }

    pub fn remove_user_by_email(&self, email: &str) -> bool {
        if let Ok(mut guard) = self.clients.write() {
            let before = guard.len();
            guard.retain(|_, c| c.email != email);
            return guard.len() < before;
        }
        false
    }

    pub fn list_user_emails(&self) -> Vec<String> {
        self.clients
            .read()
            .map(|g| g.values().map(|c| c.email.clone()).collect())
            .unwrap_or_default()
    }

    fn match_auth_id(&self, auth_id: &[u8; 16]) -> Result<VmessClient> {
        {
            let mut seen = self
                .seen_auth_ids
                .lock()
                .map_err(|_| anyhow!("auth_id cache lock poisoned"))?;
            if seen.contains(auth_id) {
                bail!("replayed VMess AEAD AuthID rejected");
            }
            if seen.len() >= AUTH_ID_CACHE_LIMIT {
                seen.clear();
            }
            seen.insert(*auth_id);
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let guard = self
            .clients
            .read()
            .map_err(|_| anyhow!("VMess client lock poisoned"))?;
        for client in guard.values() {
            let dec = Aes128::new_from_slice(&client.auth_id_key).unwrap();
            let mut block = *auth_id;
            dec.decrypt_block((&mut block).into());
            let expected_crc = crc32fast::hash(&block[0..12]);
            let got_crc = u32::from_be_bytes(block[12..16].try_into().unwrap());
            if expected_crc == got_crc {
                let ts = u64::from_be_bytes(block[0..8].try_into().unwrap());
                if now.abs_diff(ts) <= MAX_TIME_SKEW_SECS {
                    return Ok(client.clone());
                }
            }
        }
        bail!("unauthorized VMess AEAD AuthID")
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_connection<S>(
        &self,
        mut stream: S,
        meta: ConnectionMeta,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
        dns: Option<Arc<DnsResolver>>,
        access_log: Option<AccessLogger>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // 1. Read AuthID(16) + EncLen(18) + Nonce(8) + EncHeader within HANDSHAKE_TIMEOUT
        let parsed = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut auth_id = [0u8; 16];
            stream.read_exact(&mut auth_id).await?;
            let client = self.match_auth_id(&auth_id)?;

            let mut enc_len = [0u8; 18];
            stream.read_exact(&mut enc_len).await?;
            let mut conn_nonce = [0u8; 8];
            stream.read_exact(&mut conn_nonce).await?;

            let len_key = vmess_kdf16(
                &client.cmd_key,
                &[KDF_SALT_HDR_LEN_KEY, &auth_id, &conn_nonce],
            );
            let len_nonce_full = vmess_kdf(
                &client.cmd_key,
                &[KDF_SALT_HDR_LEN_NONCE, &auth_id, &conn_nonce],
            );
            let len_nonce: [u8; 12] = len_nonce_full[..12].try_into().unwrap();
            let len_aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &len_key).unwrap());
            let len_pt = len_aead
                .open_in_place(
                    Nonce::assume_unique_for_key(len_nonce),
                    Aad::from(&auth_id[..]),
                    &mut enc_len,
                )
                .map_err(|_| anyhow!("VMess AEAD header length auth failed"))?;
            let hdr_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if !(38..=2048).contains(&hdr_len) {
                bail!("invalid VMess header length: {hdr_len}");
            }

            let mut enc_hdr = vec![0u8; hdr_len + 16];
            stream.read_exact(&mut enc_hdr).await?;
            let hdr_key = vmess_kdf16(&client.cmd_key, &[KDF_SALT_HDR_KEY, &auth_id, &conn_nonce]);
            let hdr_nonce_full = vmess_kdf(
                &client.cmd_key,
                &[KDF_SALT_HDR_NONCE, &auth_id, &conn_nonce],
            );
            let hdr_nonce: [u8; 12] = hdr_nonce_full[..12].try_into().unwrap();
            let hdr_aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &hdr_key).unwrap());
            let hdr_pt = hdr_aead
                .open_in_place(
                    Nonce::assume_unique_for_key(hdr_nonce),
                    Aad::from(&auth_id[..]),
                    &mut enc_hdr,
                )
                .map_err(|_| anyhow!("VMess AEAD header payload auth failed"))?;

            let req = parse_vmess_header_plaintext(hdr_pt)?;
            Ok::<_, anyhow::Error>((client, req))
        })
        .await;

        let Ok(parsed) = parsed else {
            bail!(
                "VMess AEAD header not received within {}s",
                HANDSHAKE_TIMEOUT.as_secs()
            );
        };
        let (client, req) = parsed?;
        tracing::debug!(
            user = %client.email,
            security = req.security,
            opt = format!("{:#04x}", req.opt),
            cmd = req.cmd,
            "VMess request options"
        );
        let _online = match &stats {
            Some(s) => {
                s.try_track_online_with_ip(&client.email, client.level, meta.peer_addr.ip())?
            }
            None => None,
        };

        if req.opt & VMESS_OPT_AUTH_LENGTH != 0 {
            bail!("VMess AuthenticatedLength option is not supported yet");
        }

        let resp_body_key: [u8; 16] = Sha256::digest(req.body_key)[..16].try_into().unwrap();
        let resp_body_iv: [u8; 16] = Sha256::digest(req.body_iv)[..16].try_into().unwrap();
        let resp_hdr_wire =
            encode_vmess_aead_response_header(req.resp_auth_v, &resp_body_key, &resp_body_iv)?;
        let mut reader_state =
            VmessChunkReader::new(req.security, &req.body_key, &req.body_iv, req.opt)?;
        let mut writer_state =
            VmessChunkWriter::new(req.security, &resp_body_key, &resp_body_iv, req.opt)?;
        let (mut client_read, mut client_write) = tokio::io::split(stream);

        match req.cmd {
            VMESS_CMD_MUX => {
                tracing::info!(inbound = %self.tag, user = %client.email, peer = %meta.peer_addr, "accepted VMess Mux");
                client_write.write_all(&resp_hdr_wire).await?;
                let app = bridge_body(client_read, client_write, reader_state, writer_state);
                crate::protocol::mux::serve_mux(
                    app,
                    self.tag.clone(),
                    client.email.clone(),
                    router,
                    stats,
                    true,
                )
                .await
            }
            VMESS_CMD_UDP => {
                let dest = req.dest.clone();
                let outbound = router.route(&self.tag, &dest);
                if let Some(ref alog) = access_log {
                    alog.log_accepted(
                        meta.peer_addr,
                        &dest,
                        &self.tag,
                        outbound.tag(),
                        &client.email,
                    );
                }
                tracing::info!(inbound = %self.tag, user = %client.email, peer = %meta.peer_addr, dest = %dest, outbound = %outbound.tag(), "accepted VMess UDP");
                let (sock, _) = outbound.dial_udp(&dest).await?;
                let counter = TrafficCounter::for_connection(
                    stats.as_ref(),
                    &self.tag,
                    Some(&client.email),
                    outbound.tag(),
                );
                client_write.write_all(&resp_hdr_wire).await?;
                client_write.flush().await?;
                let activity = ActivityTimer::new();
                // Each body chunk is one datagram, in both directions.
                let uplink = async {
                    while let Some(pkt) = reader_state.read_chunk(&mut client_read).await? {
                        activity.touch();
                        if !counter.pace_up(pkt.len()).await {
                            return Ok(());
                        }
                        sock.send(&pkt).await?;
                    }
                    Ok::<(), anyhow::Error>(())
                };
                let downlink = async {
                    let mut buf = vec![0u8; 65535];
                    loop {
                        let n = match sock.recv(&mut buf).await {
                            Ok(n) => n,
                            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                            Err(e) => return Err::<(), anyhow::Error>(e.into()),
                        };
                        activity.touch();
                        if !counter.pace_down(n).await {
                            return Ok(());
                        }
                        writer_state
                            .write_chunk(&mut client_write, &buf[..n])
                            .await?;
                    }
                };
                tokio::select! {
                    r = uplink => r,
                    r = downlink => r,
                    _ = activity.wait_idle(UDP_IDLE_TIMEOUT) => Ok(()),
                }
            }
            VMESS_CMD_TCP => {
                // Sniff the first chunk if enabled.
                let mut initial_chunk = Vec::new();
                let sniffed = if self.sniffing.enabled {
                    if let Ok(Ok(Some(first))) = tokio::time::timeout(
                        Duration::from_millis(200),
                        reader_state.read_chunk(&mut client_read),
                    )
                    .await
                    {
                        let s = sniff_bytes(&first, &self.sniffing.dest_override);
                        initial_chunk = first;
                        s
                    } else {
                        None
                    }
                } else {
                    None
                };

                let mut route_dest = req.dest.clone();
                let mut dial_dest = req.dest.clone();
                let sniffed_proto = sniffed.as_ref().map(|s| s.protocol.as_str());
                if let Some(ref s) = sniffed {
                    if !s.domain.is_empty() {
                        route_dest.address = Address::Domain(s.domain.clone());
                        if !self.sniffing.route_only {
                            dial_dest.address = Address::Domain(s.domain.clone());
                        }
                    }
                }
                let outbound = router
                    .route_async(&self.tag, &route_dest, sniffed_proto, dns.as_deref())
                    .await;
                if let Some(ref alog) = access_log {
                    alog.log_accepted(
                        meta.peer_addr,
                        &dial_dest,
                        &self.tag,
                        outbound.tag(),
                        &client.email,
                    );
                }
                tracing::info!(
                    inbound = %self.tag,
                    user = %client.email,
                    peer = %meta.peer_addr,
                    dest = %dial_dest,
                    outbound = %outbound.tag(),
                    "accepted VMess AEAD TCP"
                );

                let counter = TrafficCounter::for_connection(
                    stats.as_ref(),
                    &self.tag,
                    Some(&client.email),
                    outbound.tag(),
                );
                let mut remote = CountingStream::new(outbound.dial_tcp(&dial_dest).await?, counter);
                if !initial_chunk.is_empty() {
                    remote.write_all(&initial_chunk).await?;
                }
                client_write.write_all(&resp_hdr_wire).await?;
                client_write.flush().await?;
                let mut app = bridge_body(client_read, client_write, reader_state, writer_state);
                copy_bidirectional_idle(&mut app, &mut remote, CONN_IDLE_TIMEOUT).await?;
                Ok(())
            }
            other => bail!("unsupported VMess command 0x{other:02x}"),
        }
    }
}

/// Turns the VMess chunk stream into a plain byte stream (for TCP relays and Mux).
fn bridge_body<R, W>(
    mut client_read: R,
    mut client_write: W,
    mut reader: VmessChunkReader,
    mut writer: VmessChunkWriter,
) -> tokio::io::DuplexStream
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge);
    tokio::spawn(async move {
        while let Ok(Some(chunk)) = reader.read_chunk(&mut client_read).await {
            if bridge_write.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = bridge_write.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_CHUNK_PAYLOAD];
        loop {
            match bridge_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = writer.write_eof(&mut client_write).await;
                    let _ = client_write.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if writer
                        .write_chunk(&mut client_write, &buf[..n])
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    app
}

#[derive(Debug)]
struct VmessRequest {
    body_iv: [u8; 16],
    body_key: [u8; 16],
    resp_auth_v: u8,
    opt: u8,
    security: u8,
    cmd: u8,
    dest: Destination,
}

fn parse_vmess_header_plaintext(pt: &[u8]) -> Result<VmessRequest> {
    if pt.len() < 42 {
        bail!("VMess header plaintext too short");
    }
    if pt[0] != VMESS_VERSION {
        bail!("unsupported VMess version 0x{:02x}", pt[0]);
    }
    let body_iv: [u8; 16] = pt[1..17].try_into().unwrap();
    let body_key: [u8; 16] = pt[17..33].try_into().unwrap();
    let resp_auth_v = pt[33];
    let opt = pt[34];
    let p_sec = pt[35];
    let pad_len = ((p_sec >> 4) & 0x0f) as usize;
    let security = p_sec & 0x0f;
    // pt[36] = reserved
    let cmd = pt[37];
    if cmd == VMESS_CMD_MUX {
        // Mux requests carry no address (Xray writes none for RequestCommandMux).
        let pos = 38 + pad_len;
        if pos + 4 > pt.len() {
            bail!("missing VMess FNV1a checksum");
        }
        if fnv1a_32(&pt[..pos]) != u32::from_be_bytes(pt[pos..pos + 4].try_into().unwrap()) {
            bail!("VMess header FNV1a checksum mismatch");
        }
        return Ok(VmessRequest {
            body_iv,
            body_key,
            resp_auth_v,
            opt,
            security,
            cmd,
            dest: Destination::tcp(Address::Domain("v1.mux.cool".into()), 666),
        });
    }
    let port = u16::from_be_bytes([pt[38], pt[39]]);
    let atyp = pt[40];

    let (addr, mut pos) = match atyp {
        ADDR_IPV4 => {
            if pt.len() < 45 {
                bail!("truncated VMess IPv4");
            }
            let ip: [u8; 4] = pt[41..45].try_into().unwrap();
            (Address::Ipv4(Ipv4Addr::from(ip)), 45)
        }
        ADDR_DOMAIN => {
            if pt.len() < 42 {
                bail!("truncated VMess domain len");
            }
            let dlen = pt[41] as usize;
            if pt.len() < 42 + dlen {
                bail!("truncated VMess domain");
            }
            let dom = std::str::from_utf8(&pt[42..42 + dlen])?.to_string();
            (Address::Domain(dom), 42 + dlen)
        }
        ADDR_IPV6 => {
            if pt.len() < 57 {
                bail!("truncated VMess IPv6");
            }
            let ip: [u8; 16] = pt[41..57].try_into().unwrap();
            let v6 = Ipv6Addr::from(ip);
            let addr = match v6.to_ipv4_mapped() {
                Some(v4) => Address::Ipv4(v4),
                None => Address::Ipv6(v6),
            };
            (addr, 57)
        }
        other => bail!("unsupported VMess address type 0x{other:02x}"),
    };

    pos += pad_len;
    if pos + 4 > pt.len() {
        bail!("missing VMess FNV1a checksum");
    }
    let expected_fnv = fnv1a_32(&pt[..pos]);
    let got_fnv = u32::from_be_bytes(pt[pos..pos + 4].try_into().unwrap());
    if expected_fnv != got_fnv {
        bail!("VMess header FNV1a checksum mismatch");
    }

    Ok(VmessRequest {
        body_iv,
        body_key,
        resp_auth_v,
        opt,
        security,
        cmd,
        dest: if cmd == VMESS_CMD_UDP {
            Destination::udp(addr, port)
        } else {
            Destination::tcp(addr, port)
        },
    })
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

// ---------- VMess AEAD Nested HMAC-SHA256 KDF ----------

pub fn compute_vmess_cmd_key(uuid: &Uuid) -> [u8; 16] {
    let mut hasher = Md5::new();
    Md5Digest::update(&mut hasher, uuid.as_bytes());
    Md5Digest::update(&mut hasher, VMESS_MAGIC);
    hasher.finalize().into()
}

/// Recursive HMAC-SHA256 construction matching `v2fly/v2ray-core/proxy/vmess/aead/kdf.go`.
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    // Evaluate nested HMAC where base hash is SHA256 and each path item wraps a new HMAC key
    fn hmac_eval(outer_key: &[u8], inner_keys: &[&[u8]], msg: &[u8]) -> [u8; 32] {
        // Compute HMAC with key = `outer_key` using `hash_fn(x) = nested(inner_keys, x)`
        // Block size of SHA-256 = 64 bytes
        let mut k_block = [0u8; 64];
        if outer_key.len() > 64 {
            let h = eval_chain(inner_keys, outer_key);
            k_block[..32].copy_from_slice(&h);
        } else {
            k_block[..outer_key.len()].copy_from_slice(outer_key);
        }

        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k_block[i];
            opad[i] ^= k_block[i];
        }

        let mut inner_input = Vec::with_capacity(64 + msg.len());
        inner_input.extend_from_slice(&ipad);
        inner_input.extend_from_slice(msg);
        let inner_hash = eval_chain(inner_keys, &inner_input);

        let mut outer_input = Vec::with_capacity(64 + 32);
        outer_input.extend_from_slice(&opad);
        outer_input.extend_from_slice(&inner_hash);
        eval_chain(inner_keys, &outer_input)
    }

    fn eval_chain(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
        if let Some((&last, rest)) = keys.split_last() {
            hmac_eval(last, rest, data)
        } else {
            sha2::Sha256::digest(data).into()
        }
    }

    let mut chain = Vec::with_capacity(1 + path.len());
    chain.push(KDF_SALT_BASE);
    chain.extend_from_slice(path);
    eval_chain(&chain, key)
}

pub fn vmess_kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    vmess_kdf(key, path)[..16].try_into().unwrap()
}

fn encode_vmess_aead_response_header(
    resp_auth_v: u8,
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
) -> Result<Vec<u8>> {
    let resp_plain = [resp_auth_v, 0x00, 0x00, 0x00];

    let len_key = vmess_kdf16(resp_body_key, &[KDF_SALT_RESP_LEN_KEY]);
    let len_iv: [u8; 12] = vmess_kdf(resp_body_iv, &[KDF_SALT_RESP_LEN_IV])[..12]
        .try_into()
        .unwrap();
    let len_aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &len_key).unwrap());
    let mut enc_len = (resp_plain.len() as u16).to_be_bytes().to_vec();
    len_aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(len_iv),
            Aad::empty(),
            &mut enc_len,
        )
        .map_err(|_| anyhow!("VMess response len seal failed"))?;

    let hdr_key = vmess_kdf16(resp_body_key, &[KDF_SALT_RESP_KEY]);
    let hdr_iv: [u8; 12] = vmess_kdf(resp_body_iv, &[KDF_SALT_RESP_IV])[..12]
        .try_into()
        .unwrap();
    let hdr_aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &hdr_key).unwrap());
    let mut enc_hdr = resp_plain.to_vec();
    hdr_aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(hdr_iv),
            Aad::empty(),
            &mut enc_hdr,
        )
        .map_err(|_| anyhow!("VMess response hdr seal failed"))?;

    let mut out = Vec::with_capacity(enc_len.len() + enc_hdr.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_hdr);
    Ok(out)
}

// ---------- VMess Chunk Stream Reader / Writer ----------

fn expand_chacha20_key(key16: &[u8; 16]) -> [u8; 32] {
    let first: [u8; 16] = Md5::digest(key16).into();
    let second: [u8; 16] = Md5::digest(first).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn build_body_aead(security: u8, key16: &[u8; 16]) -> Result<Option<LessSafeKey>> {
    match security {
        SEC_AES_128_GCM => Ok(Some(LessSafeKey::new(
            UnboundKey::new(&AES_128_GCM, key16).map_err(|_| anyhow!("bad AES-128 key"))?,
        ))),
        SEC_CHACHA20_POLY1305 => {
            let k32 = expand_chacha20_key(key16);
            Ok(Some(LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &k32)
                    .map_err(|_| anyhow!("bad ChaCha20 key"))?,
            )))
        }
        SEC_NONE => Ok(None),
        other => bail!("unsupported VMess body security: 0x{other:02x}"),
    }
}

fn vmess_body_nonce(count: u16, iv: &[u8; 16]) -> Nonce {
    let mut n = [0u8; 12];
    n[0..2].copy_from_slice(&count.to_be_bytes());
    n[2..12].copy_from_slice(&iv[2..12]);
    Nonce::assume_unique_for_key(n)
}

struct VmessChunkReader {
    /// No ChunkStream option: the body is a plain byte stream.
    raw: bool,
    aead: Option<LessSafeKey>,
    iv: [u8; 16],
    count: u16,
    masker: Option<sha3::Shake128Reader>,
    global_padding: bool,
}

impl VmessChunkReader {
    fn new(security: u8, key: &[u8; 16], iv: &[u8; 16], opt: u8) -> Result<Self> {
        let aead = build_body_aead(security, key)?;
        let masker = if (opt & VMESS_OPT_CHUNK_MASKING) != 0 {
            let mut sh = Shake128::default();
            ShakeUpdate::update(&mut sh, iv);
            Some(sh.finalize_xof())
        } else {
            None
        };
        Ok(Self {
            raw: (opt & VMESS_OPT_CHUNK_STREAM) == 0,
            aead,
            iv: *iv,
            count: 0,
            masker,
            // Xray pads only AEAD chunks (AuthenticationReader); `none` uses a plain
            // ChunkStreamReader even when the client sets GlobalPadding.
            global_padding: (opt & VMESS_OPT_GLOBAL_PADDING) != 0
                && matches!(security, SEC_AES_128_GCM | SEC_CHACHA20_POLY1305),
        })
    }

    fn next_mask(&mut self) -> u16 {
        if let Some(ref mut r) = self.masker {
            let mut b = [0u8; 2];
            r.read(&mut b);
            u16::from_be_bytes(b)
        } else {
            0
        }
    }

    async fn read_chunk<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Vec<u8>>> {
        if self.raw {
            let mut buf = vec![0u8; MAX_CHUNK_PAYLOAD];
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.truncate(n);
            return Ok(Some(buf));
        }
        let mut len_buf = [0u8; 2];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let pad_len = if self.global_padding && self.masker.is_some() {
            (self.next_mask() % 64) as usize
        } else {
            0
        };
        let mask = self.next_mask();
        let raw_len = (u16::from_be_bytes(len_buf) ^ mask) as usize;
        if raw_len < pad_len {
            bail!("invalid VMess chunk length {raw_len} < padding {pad_len}");
        }
        let data_len = raw_len - pad_len;

        let overhead = if self.aead.is_some() { 16 } else { 0 };
        if data_len == overhead {
            // End of stream: an empty sealed chunk (plus any padding).
            if raw_len > 0 {
                let mut eof_buf = vec![0u8; raw_len];
                let _ = reader.read_exact(&mut eof_buf).await;
            }
            return Ok(None);
        }
        if data_len < overhead {
            bail!("VMess AEAD chunk shorter than tag");
        }

        let mut chunk_buf = vec![0u8; raw_len];
        reader.read_exact(&mut chunk_buf).await?;
        let ct = &mut chunk_buf[..data_len];

        if let Some(ref aead) = self.aead {
            let nonce = vmess_body_nonce(self.count, &self.iv);
            self.count = self.count.wrapping_add(1);
            let pt = aead
                .open_in_place(nonce, Aad::empty(), ct)
                .map_err(|_| anyhow!("VMess AEAD body chunk authentication failed"))?;
            Ok(Some(pt.to_vec()))
        } else {
            Ok(Some(ct.to_vec()))
        }
    }
}

struct VmessChunkWriter {
    raw: bool,
    aead: Option<LessSafeKey>,
    iv: [u8; 16],
    count: u16,
    masker: Option<sha3::Shake128Reader>,
    global_padding: bool,
}

impl VmessChunkWriter {
    fn new(security: u8, key: &[u8; 16], iv: &[u8; 16], opt: u8) -> Result<Self> {
        let aead = build_body_aead(security, key)?;
        let masker = if (opt & VMESS_OPT_CHUNK_MASKING) != 0 {
            let mut sh = Shake128::default();
            ShakeUpdate::update(&mut sh, iv);
            Some(sh.finalize_xof())
        } else {
            None
        };
        Ok(Self {
            raw: (opt & VMESS_OPT_CHUNK_STREAM) == 0,
            aead,
            iv: *iv,
            count: 0,
            masker,
            global_padding: (opt & VMESS_OPT_GLOBAL_PADDING) != 0
                && (opt & VMESS_OPT_CHUNK_MASKING) != 0
                && matches!(security, SEC_AES_128_GCM | SEC_CHACHA20_POLY1305),
        })
    }

    fn next_mask(&mut self) -> u16 {
        if let Some(ref mut r) = self.masker {
            let mut b = [0u8; 2];
            r.read(&mut b);
            u16::from_be_bytes(b)
        } else {
            0
        }
    }

    async fn write_chunk<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        data: &[u8],
    ) -> Result<()> {
        if self.raw {
            if !data.is_empty() {
                writer.write_all(data).await?;
                writer.flush().await?;
            }
            return Ok(());
        }
        let mut payload = data.to_vec();
        if let Some(ref aead) = self.aead {
            let nonce = vmess_body_nonce(self.count, &self.iv);
            self.count = self.count.wrapping_add(1);
            aead.seal_in_place_append_tag(nonce, Aad::empty(), &mut payload)
                .map_err(|_| anyhow!("VMess body seal failed"))?;
        }
        // Same order as Xray's AuthenticationWriter: padding length, then the size mask.
        let pad_len = if self.global_padding {
            (self.next_mask() % 64) as usize
        } else {
            0
        };
        let mask = self.next_mask();
        let enc_len = ((payload.len() + pad_len) as u16) ^ mask;
        let mut frame = Vec::with_capacity(2 + payload.len() + pad_len);
        frame.extend_from_slice(&enc_len.to_be_bytes());
        frame.extend_from_slice(&payload);
        if pad_len > 0 {
            let start = frame.len();
            frame.resize(start + pad_len, 0);
            rand::thread_rng().fill_bytes(&mut frame[start..]);
        }
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn write_eof<W: AsyncWrite + Unpin>(&mut self, writer: &mut W) -> Result<()> {
        self.write_chunk(writer, &[]).await
    }
}

// ---------- Client Helper for Integration Tests ----------

pub struct VmessTestClient {
    body_key: [u8; 16],
    body_iv: [u8; 16],
    resp_auth_v: u8,
    opt: u8,
    security: u8,
}

impl VmessTestClient {
    pub fn build_request(uuid: &Uuid, dest: &Destination, security: u8) -> Result<(Vec<u8>, Self)> {
        Self::build_request_with_opt(
            uuid,
            dest,
            security,
            VMESS_OPT_CHUNK_STREAM | VMESS_OPT_CHUNK_MASKING,
        )
    }

    /// Like `build_request` with explicit options; Xray clients send
    /// `0x0d` (ChunkStream | ChunkMasking | GlobalPadding).
    pub fn build_request_with_opt(
        uuid: &Uuid,
        dest: &Destination,
        security: u8,
        opt: u8,
    ) -> Result<(Vec<u8>, Self)> {
        let cmd_key = compute_vmess_cmd_key(uuid);
        let auth_id_key = vmess_kdf16(&cmd_key, &[KDF_SALT_AUTH_ID]);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut auth_plain = [0u8; 16];
        auth_plain[0..8].copy_from_slice(&now.to_be_bytes());
        rand::rngs::OsRng.fill_bytes(&mut auth_plain[8..12]);
        let crc = crc32fast::hash(&auth_plain[0..12]);
        auth_plain[12..16].copy_from_slice(&crc.to_be_bytes());

        let enc = Aes128::new_from_slice(&auth_id_key).unwrap();
        let mut auth_id = auth_plain;
        enc.encrypt_block((&mut auth_id).into());

        let mut body_iv = [0u8; 16];
        let mut body_key = [0u8; 16];
        let mut conn_nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut body_iv);
        rand::rngs::OsRng.fill_bytes(&mut body_key);
        rand::rngs::OsRng.fill_bytes(&mut conn_nonce);
        let resp_auth_v = 0x5au8;

        let mut hdr_plain = Vec::with_capacity(64);
        hdr_plain.push(VMESS_VERSION);
        hdr_plain.extend_from_slice(&body_iv);
        hdr_plain.extend_from_slice(&body_key);
        hdr_plain.push(resp_auth_v);
        hdr_plain.push(opt);
        hdr_plain.push(security); // p=0, sec=security
        hdr_plain.push(0x00); // reserved
        hdr_plain.push(VMESS_CMD_TCP);
        hdr_plain.extend_from_slice(&dest.port.to_be_bytes());
        match &dest.address {
            Address::Ipv4(ip) => {
                hdr_plain.push(ADDR_IPV4);
                hdr_plain.extend_from_slice(&ip.octets());
            }
            Address::Domain(d) => {
                hdr_plain.push(ADDR_DOMAIN);
                hdr_plain.push(d.len() as u8);
                hdr_plain.extend_from_slice(d.as_bytes());
            }
            Address::Ipv6(ip) => {
                hdr_plain.push(ADDR_IPV6);
                hdr_plain.extend_from_slice(&ip.octets());
            }
        }
        let fnv = fnv1a_32(&hdr_plain);
        hdr_plain.extend_from_slice(&fnv.to_be_bytes());

        let len_key = vmess_kdf16(&cmd_key, &[KDF_SALT_HDR_LEN_KEY, &auth_id, &conn_nonce]);
        let len_nonce: [u8; 12] =
            vmess_kdf(&cmd_key, &[KDF_SALT_HDR_LEN_NONCE, &auth_id, &conn_nonce])[..12]
                .try_into()
                .unwrap();
        let mut enc_len = (hdr_plain.len() as u16).to_be_bytes().to_vec();
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &len_key).unwrap())
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(len_nonce),
                Aad::from(&auth_id[..]),
                &mut enc_len,
            )
            .unwrap();

        let hdr_key = vmess_kdf16(&cmd_key, &[KDF_SALT_HDR_KEY, &auth_id, &conn_nonce]);
        let hdr_nonce: [u8; 12] = vmess_kdf(&cmd_key, &[KDF_SALT_HDR_NONCE, &auth_id, &conn_nonce])
            [..12]
            .try_into()
            .unwrap();
        let mut enc_hdr = hdr_plain;
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &hdr_key).unwrap())
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(hdr_nonce),
                Aad::from(&auth_id[..]),
                &mut enc_hdr,
            )
            .unwrap();

        let mut wire = Vec::new();
        wire.extend_from_slice(&auth_id);
        wire.extend_from_slice(&enc_len);
        wire.extend_from_slice(&conn_nonce);
        wire.extend_from_slice(&enc_hdr);

        Ok((
            wire,
            Self {
                body_key,
                body_iv,
                resp_auth_v,
                opt,
                security,
            },
        ))
    }

    pub async fn send_and_recv<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let mut writer =
            VmessChunkWriter::new(self.security, &self.body_key, &self.body_iv, self.opt)?;
        writer.write_chunk(stream, payload).await?;

        // Read & verify AEAD response header
        let resp_key: [u8; 16] = Sha256::digest(self.body_key)[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = Sha256::digest(self.body_iv)[..16].try_into().unwrap();

        let mut enc_len = [0u8; 18];
        stream.read_exact(&mut enc_len).await?;
        let len_key = vmess_kdf16(&resp_key, &[KDF_SALT_RESP_LEN_KEY]);
        let len_iv: [u8; 12] = vmess_kdf(&resp_iv, &[KDF_SALT_RESP_LEN_IV])[..12]
            .try_into()
            .unwrap();
        let len_pt = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &len_key).unwrap())
            .open_in_place(
                Nonce::assume_unique_for_key(len_iv),
                Aad::empty(),
                &mut enc_len,
            )
            .map_err(|_| anyhow!("VMess resp len auth failed"))?;
        let rlen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;

        let mut enc_hdr = vec![0u8; rlen + 16];
        stream.read_exact(&mut enc_hdr).await?;
        let hdr_key = vmess_kdf16(&resp_key, &[KDF_SALT_RESP_KEY]);
        let hdr_iv: [u8; 12] = vmess_kdf(&resp_iv, &[KDF_SALT_RESP_IV])[..12]
            .try_into()
            .unwrap();
        let hdr_pt = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &hdr_key).unwrap())
            .open_in_place(
                Nonce::assume_unique_for_key(hdr_iv),
                Aad::empty(),
                &mut enc_hdr,
            )
            .map_err(|_| anyhow!("VMess resp hdr auth failed"))?;
        if hdr_pt[0] != self.resp_auth_v {
            bail!("VMess resp_auth_v mismatch");
        }

        let mut reader = VmessChunkReader::new(self.security, &resp_key, &resp_iv, self.opt)?;
        let out = reader.read_chunk(stream).await?.unwrap_or_default();
        Ok(out)
    }
}

/// Bridges an already-connected transport stream into a bidirectional `DuplexStream`
/// speaking client-side VMess AEAD (`alterId == 0`) with chunk masking.
pub async fn spawn_vmess_client_bridge<S>(
    mut transport: S,
    uuid: &Uuid,
    dest: &Destination,
    security_name: Option<&str>,
) -> Result<tokio::io::DuplexStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let security = match security_name
        .unwrap_or("aes-128-gcm")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "chacha20-poly1305" => SEC_CHACHA20_POLY1305,
        "none" | "zero" => SEC_NONE,
        _ => SEC_AES_128_GCM,
    };

    let (hdr_wire, client) = VmessTestClient::build_request(uuid, dest, security)?;
    transport.write_all(&hdr_wire).await?;
    transport.flush().await?;

    let (app_stream, bridge_stream) = tokio::io::duplex(65536);

    tokio::spawn(async move {
        let (mut trans_r, mut trans_w) = tokio::io::split(transport);
        let (mut bridge_r, mut bridge_w) = tokio::io::split(bridge_stream);

        let body_key = client.body_key;
        let body_iv = client.body_iv;
        let opt = client.opt;
        let sec = client.security;
        let expected_v = client.resp_auth_v;

        let uplink = async {
            let Ok(mut writer) = VmessChunkWriter::new(sec, &body_key, &body_iv, opt) else {
                return;
            };
            let mut buf = vec![0u8; MAX_CHUNK_PAYLOAD];
            while let Ok(n) = bridge_r.read(&mut buf).await {
                if n == 0 {
                    let _ = writer.write_eof(&mut trans_w).await;
                    let _ = trans_w.shutdown().await;
                    break;
                }
                if writer.write_chunk(&mut trans_w, &buf[..n]).await.is_err() {
                    break;
                }
            }
        };

        let downlink = async {
            let resp_key: [u8; 16] = Sha256::digest(body_key)[..16].try_into().unwrap();
            let resp_iv: [u8; 16] = Sha256::digest(body_iv)[..16].try_into().unwrap();

            let mut enc_len = [0u8; 18];
            if trans_r.read_exact(&mut enc_len).await.is_err() {
                return;
            }
            let len_key = vmess_kdf16(&resp_key, &[KDF_SALT_RESP_LEN_KEY]);
            let len_iv: [u8; 12] = vmess_kdf(&resp_iv, &[KDF_SALT_RESP_LEN_IV])[..12]
                .try_into()
                .unwrap();
            let Ok(len_pt) = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &len_key).unwrap())
                .open_in_place(
                    Nonce::assume_unique_for_key(len_iv),
                    Aad::empty(),
                    &mut enc_len,
                )
            else {
                return;
            };
            let rlen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            let mut enc_hdr = vec![0u8; rlen + 16];
            if trans_r.read_exact(&mut enc_hdr).await.is_err() {
                return;
            }
            let hdr_key = vmess_kdf16(&resp_key, &[KDF_SALT_RESP_KEY]);
            let hdr_iv: [u8; 12] = vmess_kdf(&resp_iv, &[KDF_SALT_RESP_IV])[..12]
                .try_into()
                .unwrap();
            let Ok(hdr_pt) = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &hdr_key).unwrap())
                .open_in_place(
                    Nonce::assume_unique_for_key(hdr_iv),
                    Aad::empty(),
                    &mut enc_hdr,
                )
            else {
                return;
            };
            if hdr_pt.is_empty() || hdr_pt[0] != expected_v {
                return;
            }

            let Ok(mut reader) = VmessChunkReader::new(sec, &resp_key, &resp_iv, opt) else {
                return;
            };
            while let Ok(Some(chunk)) = reader.read_chunk(&mut trans_r).await {
                if bridge_w.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = bridge_w.flush().await;
            }
            let _ = bridge_w.shutdown().await;
        };

        tokio::join!(uplink, downlink);
    });

    Ok(app_stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmess_kdf_and_fnv1a_are_deterministic() {
        let uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let cmd_key = compute_vmess_cmd_key(&uuid);
        let k1 = vmess_kdf16(&cmd_key, &[KDF_SALT_AUTH_ID]);
        let k2 = vmess_kdf16(&cmd_key, &[KDF_SALT_AUTH_ID]);
        assert_eq!(k1, k2);
        assert_ne!(k1, [0u8; 16]);
        assert_eq!(fnv1a_32(b"foobar"), 0xbf9c_f968);
    }
}
