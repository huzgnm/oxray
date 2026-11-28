use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::config::{ShadowsocksInboundSettings, SniffingConfig};
use crate::net::access_log::AccessLogger;
use crate::net::addr::{Address, Destination};
use crate::net::dns::DnsResolver;
use crate::net::idle::{ActivityTimer, CONN_IDLE_TIMEOUT, HANDSHAKE_TIMEOUT};
use crate::net::sniff::sniff_bytes;
use crate::router::Router;
use crate::stats::StatsRegistry;
use crate::transport::ConnectionMeta;

const SS2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SS2022_IDENTITY_CONTEXT: &str = "shadowsocks 2022 identity subkey";
const SS2022_TYPE_CLIENT: u8 = 0x00;
const SS2022_TYPE_SERVER: u8 = 0x01;
const SS2022_TAG_LEN: usize = 16;
const SS2022_MAX_CHUNK_LEN: usize = 0x3fff;
const SS2022_MAX_TIME_DIFF_SECS: u64 = 30;
const SS2022_SALT_CACHE_LIMIT: usize = 16384;
const SS2022_UDP_IDLE: Duration = Duration::from_secs(60);

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Ss2022Cipher {
    pub fn parse(method: &str) -> Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => bail!(
                "unsupported Shadowsocks method '{other}' (supported: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305)"
            ),
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn aead_alg(&self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }

    pub fn supports_sip022_aes_udp(&self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }

    pub fn supports_eih(&self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }
}

pub fn generate_ss2022_psk(key_len: usize) -> String {
    let mut raw = vec![0u8; key_len];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    STANDARD.encode(raw)
}

pub fn compute_ss2022_psk_hash(psk: &[u8]) -> [u8; 16] {
    let digest = blake3::hash(psk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

fn derive_ss2022_identity_subkey(cipher: Ss2022Cipher, server_psk: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut material = Vec::with_capacity(server_psk.len() + salt.len());
    material.extend_from_slice(server_psk);
    material.extend_from_slice(salt);
    let derived = blake3::derive_key(SS2022_IDENTITY_CONTEXT, &material);
    derived[..cipher.key_len()].to_vec()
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
    if !settings.clients.is_empty() {
        if !cipher.supports_eih() {
            bail!(
                "method '{}' does not support Shadowsocks 2022 multi-user EIH (use 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm)",
                settings.method
            );
        }
        for c in &settings.clients {
            let upsk = STANDARD
                .decode(c.password.trim())
                .context("Shadowsocks 2022 client password must be standard base64")?;
            if upsk.len() != cipher.key_len() {
                bail!(
                    "Shadowsocks 2022 client '{}' requires a {}-byte base64 PSK, got {} bytes",
                    c.email.as_deref().unwrap_or("<unnamed>"),
                    cipher.key_len(),
                    upsk.len()
                );
            }
        }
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

fn aes_ecb_encrypt_block(cipher: Ss2022Cipher, psk: &[u8], block: &mut [u8; 16]) -> Result<()> {
    match cipher {
        Ss2022Cipher::Aes128Gcm => {
            let enc = Aes128::new_from_slice(psk).map_err(|_| anyhow!("invalid AES-128 key"))?;
            enc.encrypt_block(block.into());
            Ok(())
        }
        Ss2022Cipher::Aes256Gcm => {
            let enc = Aes256::new_from_slice(psk).map_err(|_| anyhow!("invalid AES-256 key"))?;
            enc.encrypt_block(block.into());
            Ok(())
        }
        Ss2022Cipher::ChaCha20Poly1305 => {
            bail!("SIP022 AES-ECB separate UDP header is only defined for AES-GCM ciphers")
        }
    }
}

fn aes_ecb_decrypt_block(cipher: Ss2022Cipher, psk: &[u8], block: &mut [u8; 16]) -> Result<()> {
    match cipher {
        Ss2022Cipher::Aes128Gcm => {
            let dec = Aes128::new_from_slice(psk).map_err(|_| anyhow!("invalid AES-128 key"))?;
            dec.decrypt_block(block.into());
            Ok(())
        }
        Ss2022Cipher::Aes256Gcm => {
            let dec = Aes256::new_from_slice(psk).map_err(|_| anyhow!("invalid AES-256 key"))?;
            dec.decrypt_block(block.into());
            Ok(())
        }
        Ss2022Cipher::ChaCha20Poly1305 => {
            bail!("SIP022 AES-ECB separate UDP header is only defined for AES-GCM ciphers")
        }
    }
}

#[derive(Debug, Clone)]
pub struct Ss2022Client {
    pub psk: Vec<u8>,
    pub psk_hash: [u8; 16],
    pub email: String,
    pub level: u32,
}

pub struct ShadowsocksHandler {
    pub tag: String,
    cipher: Ss2022Cipher,
    psk: Vec<u8>,
    email: String,
    level: u32,
    multi_user: bool,
    clients: RwLock<HashMap<[u8; 16], Ss2022Client>>,
    sniffing: SniffingConfig,
    udp_enabled: bool,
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
        let level = settings.level;
        let multi_user = !settings.clients.is_empty();
        let mut clients_map = HashMap::with_capacity(settings.clients.len());
        for (idx, c) in settings.clients.into_iter().enumerate() {
            let upsk = STANDARD.decode(c.password.trim())?;
            let psk_hash = compute_ss2022_psk_hash(&upsk);
            let c_email = c
                .email
                .unwrap_or_else(|| format!("ss2022-{tag}-user-{idx}"));
            clients_map.insert(
                psk_hash,
                Ss2022Client {
                    psk: upsk,
                    psk_hash,
                    email: c_email,
                    level: c.level,
                },
            );
        }
        let udp_enabled = settings
            .network
            .as_deref()
            .unwrap_or("tcp")
            .to_ascii_lowercase()
            .contains("udp")
            && cipher.supports_sip022_aes_udp();
        Ok(Self {
            tag,
            cipher,
            psk,
            email,
            level,
            multi_user,
            clients: RwLock::new(clients_map),
            sniffing,
            udp_enabled,
            seen_salts: Mutex::new(HashSet::new()),
        })
    }

    pub fn is_multi_user(&self) -> bool {
        self.multi_user
    }

    pub fn add_user(&self, password_b64: &str, email: String, level: u32) -> Result<()> {
        if !self.multi_user {
            bail!(
                "Shadowsocks inbound '{}' is not configured for multi-user EIH (define 'clients' in config)",
                self.tag
            );
        }
        let upsk = STANDARD
            .decode(password_b64.trim())
            .context("Shadowsocks 2022 user password must be standard base64")?;
        if upsk.len() != self.cipher.key_len() {
            bail!(
                "Shadowsocks 2022 user PSK must be {} bytes, got {}",
                self.cipher.key_len(),
                upsk.len()
            );
        }
        let psk_hash = compute_ss2022_psk_hash(&upsk);
        let mut guard = self
            .clients
            .write()
            .map_err(|_| anyhow!("Shadowsocks client lock poisoned"))?;
        guard.insert(
            psk_hash,
            Ss2022Client {
                psk: upsk,
                psk_hash,
                email,
                level,
            },
        );
        Ok(())
    }

    pub fn remove_user_by_email(&self, email: &str) -> bool {
        if !self.multi_user {
            return false;
        }
        let Ok(mut guard) = self.clients.write() else {
            return false;
        };
        let before = guard.len();
        guard.retain(|_, c| c.email != email);
        guard.len() < before
    }

    pub fn list_user_emails(&self) -> Vec<String> {
        if !self.multi_user {
            return vec![self.email.clone()];
        }
        let Ok(guard) = self.clients.read() else {
            return Vec::new();
        };
        let mut emails: Vec<String> = guard.values().map(|c| c.email.clone()).collect();
        emails.sort();
        emails
    }

    fn lookup_client(&self, hash: &[u8; 16]) -> Option<Ss2022Client> {
        self.clients.read().ok()?.get(hash).cloned()
    }

    pub fn udp_enabled(&self) -> bool {
        self.udp_enabled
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

    /// Runs a SIP022 AES-GCM UDP relay server on `udp_listener` until `shutdown_rx` signals.
    pub async fn serve_udp(
        self: Arc<Self>,
        udp_listener: Arc<UdpSocket>,
        router: Arc<Router>,
        stats: Option<Arc<StatsRegistry>>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        if !self.cipher.supports_sip022_aes_udp() {
            return;
        }

        struct UdpNatSession {
            outbound_sock: Arc<UdpSocket>,
            client_addr: SocketAddr,
            activity: ActivityTimer,
        }

        type UdpSessionMap = HashMap<([u8; 16], u64), UdpNatSession>;
        let sessions: Arc<tokio::sync::Mutex<UdpSessionMap>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));

        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = udp_listener.recv_from(&mut buf) => match res {
                    Ok(pair) => pair,
                    Err(_) => continue,
                }
            };

            let min_len = if self.multi_user { 59 } else { 43 };
            if n < min_len {
                continue;
            }

            let mut sep_hdr: [u8; 16] = buf[..16].try_into().unwrap();
            if aes_ecb_decrypt_block(self.cipher, &self.psk, &mut sep_hdr).is_err() {
                continue;
            }
            let client_session_id = u64::from_be_bytes(sep_hdr[0..8].try_into().unwrap());
            let nonce_bytes: [u8; 12] = sep_hdr[4..16].try_into().unwrap();

            let (user_psk, user_hash, user_email, body_offset) = if self.multi_user {
                let mut eih: [u8; 16] = buf[16..32].try_into().unwrap();
                if aes_ecb_decrypt_block(self.cipher, &self.psk, &mut eih).is_err() {
                    continue;
                }
                for (b, s) in eih.iter_mut().zip(sep_hdr.iter()) {
                    *b ^= *s;
                }
                let Some(client) = self.lookup_client(&eih) else {
                    continue;
                };
                (client.psk, client.psk_hash, client.email, 32usize)
            } else {
                (self.psk.clone(), [0u8; 16], self.email.clone(), 16usize)
            };

            let subkey = derive_ss2022_subkey(self.cipher, &user_psk, &sep_hdr[0..8]);

            let mut body = buf[body_offset..n].to_vec();
            let Ok(pt) = subkey.open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::empty(),
                &mut body,
            ) else {
                continue;
            };

            if pt.len() < 11 || pt[0] != SS2022_TYPE_CLIENT {
                continue;
            }
            let ts = u64::from_be_bytes(pt[1..9].try_into().unwrap());
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now.abs_diff(ts) > SS2022_MAX_TIME_DIFF_SECS {
                continue;
            }
            let pad_len = u16::from_be_bytes([pt[9], pt[10]]) as usize;
            let addr_start = 11 + pad_len;
            if addr_start >= pt.len() {
                continue;
            }
            let Ok((addr, port, consumed)) = parse_socks5_slice(&pt[addr_start..]) else {
                continue;
            };
            let payload = &pt[addr_start + consumed..];
            let dest = Destination::udp(addr, port);

            let outbound = router.route(&self.tag, &dest);
            if matches!(*outbound, crate::outbound::Outbound::Blackhole { .. }) {
                continue;
            }

            let target_sa = match dest.as_socket_addr() {
                Some(sa) => sa,
                None => match tokio::net::lookup_host(dest.to_connect_string()).await {
                    Ok(mut it) => match it.next() {
                        Some(sa) => sa,
                        None => continue,
                    },
                    Err(_) => continue,
                },
            };

            let sess_key = (user_hash, client_session_id);
            let out_sock = {
                let mut map = sessions.lock().await;
                if let Some(sess) = map.get_mut(&sess_key) {
                    sess.client_addr = peer;
                    sess.activity.touch();
                    Arc::clone(&sess.outbound_sock)
                } else {
                    let bind_ip = if target_sa.is_ipv4() {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                    } else {
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                    };
                    let Ok(sock) = UdpSocket::bind(bind_ip).await else {
                        continue;
                    };
                    let sock = Arc::new(sock);
                    let mut sid_bytes = [0u8; 8];
                    rand::rngs::OsRng.fill_bytes(&mut sid_bytes);
                    let server_session_id = u64::from_be_bytes(sid_bytes);
                    let next_pkt_id = Arc::new(AtomicU64::new(0));
                    let activity = ActivityTimer::new();

                    map.insert(
                        sess_key,
                        UdpNatSession {
                            outbound_sock: Arc::clone(&sock),
                            client_addr: peer,
                            activity: activity.clone(),
                        },
                    );

                    // Spawn downlink responder task for this NAT session
                    let sock_r = Arc::clone(&sock);
                    let listener_w = Arc::clone(&udp_listener);
                    let sessions_c = Arc::clone(&sessions);
                    let handler_c = Arc::clone(&self);
                    let stats_c = stats.clone();
                    let outbound_tag = outbound.tag().to_string();
                    let resp_psk = user_psk.clone();
                    let resp_email = user_email.clone();

                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        loop {
                            let recv_res = tokio::select! {
                                _ = activity.wait_idle(SS2022_UDP_IDLE) => break,
                                r = sock_r.recv_from(&mut rbuf) => r,
                            };
                            let Ok((rn, remote_src)) = recv_res else {
                                continue;
                            };
                            activity.touch();
                            let client_peer = {
                                let guard = sessions_c.lock().await;
                                guard.get(&sess_key).map(|s| s.client_addr)
                            };
                            let Some(client_peer) = client_peer else {
                                break;
                            };
                            let pkt_id = next_pkt_id.fetch_add(1, Ordering::Relaxed);
                            let src_dest = match remote_src.ip() {
                                IpAddr::V4(v4) => {
                                    Destination::udp(Address::Ipv4(v4), remote_src.port())
                                }
                                IpAddr::V6(v6) => {
                                    Destination::udp(Address::Ipv6(v6), remote_src.port())
                                }
                            };
                            if let Ok(encoded) = encode_ss2022_udp_packet(
                                handler_c.cipher,
                                &resp_psk,
                                SS2022_TYPE_SERVER,
                                server_session_id,
                                Some(client_session_id),
                                pkt_id,
                                &src_dest,
                                &rbuf[..rn],
                            ) {
                                let _ = listener_w.send_to(&encoded, client_peer).await;
                                if let Some(ref s) = stats_c {
                                    s.record_traffic(
                                        &handler_c.tag,
                                        Some(&resp_email),
                                        &outbound_tag,
                                        0,
                                        rn as u64,
                                    );
                                }
                            }
                        }
                        sessions_c.lock().await.remove(&sess_key);
                    });

                    sock
                }
            };

            if out_sock.send_to(payload, target_sa).await.is_ok() {
                if let Some(ref s) = stats {
                    s.record_traffic(
                        &self.tag,
                        Some(&user_email),
                        outbound.tag(),
                        payload.len() as u64,
                        0,
                    );
                }
            }
        }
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
        let key_len = self.cipher.key_len();

        let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut client_salt = vec![0u8; key_len];
            stream.read_exact(&mut client_salt).await?;
            self.record_salt(&client_salt)?;

            let (session_psk, session_email, session_level) = if self.multi_user {
                let mut eih = [0u8; 16];
                stream.read_exact(&mut eih).await?;
                let id_subkey = derive_ss2022_identity_subkey(self.cipher, &self.psk, &client_salt);
                aes_ecb_decrypt_block(self.cipher, &id_subkey, &mut eih)?;
                let client = self
                    .lookup_client(&eih)
                    .ok_or_else(|| anyhow!("Shadowsocks 2022 EIH user authentication failed"))?;
                (client.psk, client.email, client.level)
            } else {
                (self.psk.clone(), self.email.clone(), self.level)
            };

            let read_key = derive_ss2022_subkey(self.cipher, &session_psk, &client_salt);
            let mut read_nonce = 0u64;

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
                session_psk,
                session_email,
                session_level,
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
        let (
            client_salt,
            session_psk,
            session_email,
            session_level,
            read_key,
            mut read_nonce,
            orig_dest,
            initial_payload,
        ) = handshake?;
        let _online = match &stats {
            Some(s) => {
                s.try_track_online_with_ip(&session_email, session_level, meta.peer_addr.ip())?
            }
            None => None,
        };

        let sniffed = if self.sniffing.enabled && !initial_payload.is_empty() {
            sniff_bytes(&initial_payload, &self.sniffing.dest_override)
        } else {
            None
        };
        let mut route_dest = orig_dest.clone();
        let mut dial_dest = orig_dest;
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
                &session_email,
            );
        }
        tracing::info!(
            inbound = %self.tag,
            user = %session_email,
            peer = %meta.peer_addr,
            dest = %dial_dest,
            outbound = %outbound.tag(),
            "accepted Shadowsocks 2022 TCP"
        );

        let remote = outbound.dial_tcp(&dial_dest).await?;
        let (mut remote_read, mut remote_write) = tokio::io::split(remote);
        let (mut client_read, mut client_write) = tokio::io::split(stream);

        let controls = stats
            .as_ref()
            .map(|s| s.session_controls(&session_email, session_level))
            .unwrap_or_default();
        let live_stats = controls.is_active() && stats.is_some();
        let up_lim = controls.uplink_limiter.clone();
        let down_lim = controls.downlink_limiter.clone();
        let quota = controls.traffic_quota;

        let mut up_total = 0u64;
        if !initial_payload.is_empty() {
            if let Some(ref lim) = up_lim {
                lim.acquire(initial_payload.len()).await;
            }
            if live_stats {
                if let Some(ref s) = stats {
                    s.record_traffic(
                        &self.tag,
                        Some(&session_email),
                        outbound.tag(),
                        initial_payload.len() as u64,
                        0,
                    );
                    if let Some(limit) = quota {
                        if s.user_total_traffic(&session_email) > limit {
                            bail!("user '{session_email}' exceeded traffic quota ({limit} bytes)");
                        }
                    }
                }
            }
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
                if let Some(ref lim) = up_lim {
                    lim.acquire(pt.len()).await;
                }
                if live_stats {
                    if let Some(ref s) = stats {
                        s.record_traffic(
                            &self.tag,
                            Some(&session_email),
                            outbound.tag(),
                            pt.len() as u64,
                            0,
                        );
                        if let Some(limit) = quota {
                            if s.user_total_traffic(&session_email) > limit {
                                bail!(
                                    "user '{session_email}' exceeded traffic quota ({limit} bytes)"
                                );
                            }
                        }
                    }
                }
                remote_write.write_all(pt).await?;
                remote_write.flush().await?;
                transferred += pt.len() as u64;
            }
        };

        let cipher = self.cipher;
        let psk = session_psk;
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
                if let Some(ref lim) = down_lim {
                    lim.acquire(n).await;
                }
                if live_stats {
                    if let Some(ref s) = stats {
                        s.record_traffic(
                            &self.tag,
                            Some(&session_email),
                            outbound.tag(),
                            0,
                            n as u64,
                        );
                        if let Some(limit) = quota {
                            if s.user_total_traffic(&session_email) > limit {
                                bail!(
                                    "user '{session_email}' exceeded traffic quota ({limit} bytes)"
                                );
                            }
                        }
                    }
                }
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

        if !live_stats {
            if let Some(s) = &stats {
                s.record_traffic(&self.tag, Some(&session_email), outbound.tag(), up, down);
            }
        }
        Ok(())
    }
}

/// Encodes a SIP022 AES-128/256-GCM UDP packet (client or server).
#[allow(clippy::too_many_arguments)]
pub fn encode_ss2022_udp_packet(
    cipher: Ss2022Cipher,
    psk: &[u8],
    pkt_type: u8,
    session_id: u64,
    client_session_id: Option<u64>,
    packet_id: u64,
    addr: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut sep_hdr = [0u8; 16];
    sep_hdr[0..8].copy_from_slice(&session_id.to_be_bytes());
    sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());
    let nonce_bytes: [u8; 12] = sep_hdr[4..16].try_into().unwrap();
    let subkey = derive_ss2022_subkey(cipher, psk, &sep_hdr[0..8]);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut body = Vec::with_capacity(32 + payload.len() + SS2022_TAG_LEN);
    body.push(pkt_type);
    body.extend_from_slice(&now.to_be_bytes());
    if let Some(csid) = client_session_id {
        body.extend_from_slice(&csid.to_be_bytes());
    }
    body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
    body.extend_from_slice(&crate::protocol::trojan::encode_socks5_addr(addr));
    body.extend_from_slice(payload);

    subkey
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut body,
        )
        .map_err(|_| anyhow!("SS2022 UDP seal failed"))?;

    aes_ecb_encrypt_block(cipher, psk, &mut sep_hdr)?;
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&sep_hdr);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes a SIP022 AES-128/256-GCM server UDP response packet (used in tests).
pub fn decode_ss2022_udp_server_packet(
    cipher: Ss2022Cipher,
    psk: &[u8],
    expected_client_sid: u64,
    packet: &[u8],
) -> Result<(Destination, Vec<u8>)> {
    if packet.len() < 16 + 19 + SS2022_TAG_LEN {
        bail!("SS2022 UDP packet too short");
    }
    let mut sep_hdr: [u8; 16] = packet[..16].try_into().unwrap();
    aes_ecb_decrypt_block(cipher, psk, &mut sep_hdr)?;
    let nonce_bytes: [u8; 12] = sep_hdr[4..16].try_into().unwrap();
    let subkey = derive_ss2022_subkey(cipher, psk, &sep_hdr[0..8]);

    let mut body = packet[16..].to_vec();
    let pt = subkey
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut body,
        )
        .map_err(|_| anyhow!("SS2022 UDP response auth failed"))?;

    if pt[0] != SS2022_TYPE_SERVER {
        bail!("unexpected SS2022 UDP response type");
    }
    let csid = u64::from_be_bytes(pt[9..17].try_into().unwrap());
    if csid != expected_client_sid {
        bail!("SS2022 UDP response client_session_id mismatch");
    }
    let pad_len = u16::from_be_bytes([pt[17], pt[18]]) as usize;
    let addr_start = 19 + pad_len;
    let (addr, port, consumed) = parse_socks5_slice(&pt[addr_start..])?;
    Ok((
        Destination::udp(addr, port),
        pt[addr_start + consumed..].to_vec(),
    ))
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

/// Encodes a SIP022 multi-user EIH TCP client handshake (`salt || EIH || AEAD_uPSK(fixed) || AEAD_uPSK(var)`).
pub fn encode_ss2022_eih_client_handshake(
    cipher: Ss2022Cipher,
    server_psk: &[u8],
    user_psk: &[u8],
    dest: &Destination,
    initial_payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, LessSafeKey, u64)> {
    let key_len = cipher.key_len();
    let mut salt = vec![0u8; key_len];
    rand::rngs::OsRng.fill_bytes(&mut salt);

    let id_subkey = derive_ss2022_identity_subkey(cipher, server_psk, &salt);
    let mut eih = compute_ss2022_psk_hash(user_psk);
    aes_ecb_encrypt_block(cipher, &id_subkey, &mut eih)?;

    let key = derive_ss2022_subkey(cipher, user_psk, &salt);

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

    let mut wire = Vec::with_capacity(salt.len() + 16 + fixed.len() + var_plain.len());
    wire.extend_from_slice(&salt);
    wire.extend_from_slice(&eih);
    wire.extend_from_slice(&fixed);
    wire.extend_from_slice(&var_plain);
    Ok((wire, salt, key, 2))
}

/// Encodes a SIP022 multi-user EIH AES-GCM client UDP packet.
#[allow(clippy::too_many_arguments)]
pub fn encode_ss2022_eih_udp_packet(
    cipher: Ss2022Cipher,
    server_psk: &[u8],
    user_psk: &[u8],
    session_id: u64,
    packet_id: u64,
    addr: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut sep_hdr = [0u8; 16];
    sep_hdr[0..8].copy_from_slice(&session_id.to_be_bytes());
    sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());
    let nonce_bytes: [u8; 12] = sep_hdr[4..16].try_into().unwrap();

    let mut eih = compute_ss2022_psk_hash(user_psk);
    for (b, s) in eih.iter_mut().zip(sep_hdr.iter()) {
        *b ^= *s;
    }
    aes_ecb_encrypt_block(cipher, server_psk, &mut eih)?;

    let subkey = derive_ss2022_subkey(cipher, user_psk, &sep_hdr[0..8]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut body = Vec::with_capacity(32 + payload.len() + SS2022_TAG_LEN);
    body.push(SS2022_TYPE_CLIENT);
    body.extend_from_slice(&now.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&crate::protocol::trojan::encode_socks5_addr(addr));
    body.extend_from_slice(payload);

    subkey
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut body,
        )
        .map_err(|_| anyhow!("SS2022 EIH UDP seal failed"))?;

    aes_ecb_encrypt_block(cipher, server_psk, &mut sep_hdr)?;
    let mut out = Vec::with_capacity(32 + body.len());
    out.extend_from_slice(&sep_hdr);
    out.extend_from_slice(&eih);
    out.extend_from_slice(&body);
    Ok(out)
}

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

/// Bridges a connected TCP stream into a bidirectional `DuplexStream` speaking client-side
/// Shadowsocks 2022 (single-user or multi-user EIH if `server_psk` is `Some`).
pub async fn spawn_ss2022_client_bridge<S>(
    mut transport: S,
    cipher: Ss2022Cipher,
    server_psk: Option<Vec<u8>>,
    user_psk: Vec<u8>,
    dest: &Destination,
) -> Result<tokio::io::DuplexStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (hdr_wire, client_salt, write_key, mut write_nonce) = match server_psk {
        Some(ref spsk) => encode_ss2022_eih_client_handshake(cipher, spsk, &user_psk, dest, &[])?,
        None => encode_ss2022_client_handshake(cipher, &user_psk, dest, &[])?,
    };
    transport.write_all(&hdr_wire).await?;
    transport.flush().await?;

    let (app_stream, bridge_stream) = tokio::io::duplex(65536);

    tokio::spawn(async move {
        let (mut trans_r, mut trans_w) = tokio::io::split(transport);
        let (mut bridge_r, mut bridge_w) = tokio::io::split(bridge_stream);

        let uplink = async move {
            let mut plain = vec![0u8; SS2022_MAX_CHUNK_LEN];
            while let Ok(n) = bridge_r.read(&mut plain).await {
                if n == 0 {
                    let _ = trans_w.shutdown().await;
                    break;
                }
                let mut len_buf = Vec::with_capacity(2 + SS2022_TAG_LEN);
                len_buf.extend_from_slice(&(n as u16).to_be_bytes());
                if write_key
                    .seal_in_place_append_tag(
                        make_le_nonce(write_nonce),
                        Aad::empty(),
                        &mut len_buf,
                    )
                    .is_err()
                {
                    break;
                }
                write_nonce += 1;

                let mut payload = Vec::with_capacity(n + SS2022_TAG_LEN);
                payload.extend_from_slice(&plain[..n]);
                if write_key
                    .seal_in_place_append_tag(
                        make_le_nonce(write_nonce),
                        Aad::empty(),
                        &mut payload,
                    )
                    .is_err()
                {
                    break;
                }
                write_nonce += 1;

                if trans_w.write_all(&len_buf).await.is_err()
                    || trans_w.write_all(&payload).await.is_err()
                    || trans_w.flush().await.is_err()
                {
                    break;
                }
            }
        };

        let downlink = async move {
            let key_len = cipher.key_len();
            let mut server_salt = vec![0u8; key_len];
            if trans_r.read_exact(&mut server_salt).await.is_err() {
                return;
            }
            let read_key = derive_ss2022_subkey(cipher, &user_psk, &server_salt);
            let mut read_nonce = 0u64;

            let mut hdr = vec![0u8; 1 + 8 + key_len + 2 + SS2022_TAG_LEN];
            if trans_r.read_exact(&mut hdr).await.is_err() {
                return;
            }
            let Ok(hdr_pt) =
                read_key.open_in_place(make_le_nonce(read_nonce), Aad::empty(), &mut hdr)
            else {
                return;
            };
            read_nonce += 1;
            if hdr_pt[0] != SS2022_TYPE_SERVER || &hdr_pt[9..9 + key_len] != client_salt.as_slice()
            {
                return;
            }
            let init_len = u16::from_be_bytes([hdr_pt[9 + key_len], hdr_pt[10 + key_len]]) as usize;
            let mut init_ct = vec![0u8; init_len + SS2022_TAG_LEN];
            if trans_r.read_exact(&mut init_ct).await.is_err() {
                return;
            }
            let Ok(init_pt) =
                read_key.open_in_place(make_le_nonce(read_nonce), Aad::empty(), &mut init_ct)
            else {
                return;
            };
            read_nonce += 1;
            if !init_pt.is_empty()
                && (bridge_w.write_all(init_pt).await.is_err() || bridge_w.flush().await.is_err())
            {
                return;
            }

            let mut len_ct = [0u8; 2 + SS2022_TAG_LEN];
            let mut chunk_ct = vec![0u8; SS2022_MAX_CHUNK_LEN + SS2022_TAG_LEN];
            while trans_r.read_exact(&mut len_ct).await.is_ok() {
                let Ok(len_pt) =
                    read_key.open_in_place(make_le_nonce(read_nonce), Aad::empty(), &mut len_ct)
                else {
                    break;
                };
                read_nonce += 1;
                let chunk_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                if chunk_len > SS2022_MAX_CHUNK_LEN {
                    break;
                }
                let slice = &mut chunk_ct[..chunk_len + SS2022_TAG_LEN];
                if trans_r.read_exact(slice).await.is_err() {
                    break;
                }
                let Ok(pt) = read_key.open_in_place(make_le_nonce(read_nonce), Aad::empty(), slice)
                else {
                    break;
                };
                read_nonce += 1;
                if bridge_w.write_all(pt).await.is_err() || bridge_w.flush().await.is_err() {
                    break;
                }
            }
            let _ = bridge_w.shutdown().await;
        };

        tokio::join!(uplink, downlink);
    });

    Ok(app_stream)
}
