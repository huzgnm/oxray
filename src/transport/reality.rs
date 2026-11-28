use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::digest::{self, SHA256};
use ring::hkdf::{KeyType, Prk, Salt, HKDF_SHA256};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::RealitySettings;
use crate::transport::prefixed::PrefixedStream;
use crate::transport::tls::ensure_crypto_provider;
use crate::transport::ConnectionMeta;

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_KEY_SHARE: u16 = 0x0033;
const TLS_GROUP_X25519: u16 = 0x001d;
const MAX_TLS_RECORD_LEN: usize = 16384;

/// Generates a new X25519 keypair encoded in URL-safe Base64 without padding (identical to `xray x25519`).
pub fn generate_x25519_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    // Clamp scalar per RFC 7748 (matches Xray-core's `xray x25519`)
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;

    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.as_bytes()),
    )
}

/// Derives the X25519 public key from a base64-encoded private key (matching `xray x25519 -i <key>`).
pub fn derive_x25519_keypair(priv_b64: &str) -> Result<(String, String)> {
    let trimmed = priv_b64.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| STANDARD.decode(trimmed))
        .context("invalid base64 private key")?;
    if bytes.len() != 32 {
        bail!("X25519 private key must be 32 bytes, got {}", bytes.len());
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    Ok((
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.as_bytes()),
    ))
}

#[derive(Debug, Clone)]
pub struct RealityAcceptor {
    dest: String,
    xver: u8,
    server_names: Vec<String>,
    private_key: [u8; 32],
    short_ids: Vec<[u8; 8]>,
    max_time_diff_ms: u64,
    min_client_ver: Option<(u8, u8, u8)>,
    max_client_ver: Option<(u8, u8, u8)>,
}

pub enum RealityAcceptOutcome {
    Authenticated {
        stream: Box<TlsStream<PrefixedStream<TcpStream>>>,
        meta: ConnectionMeta,
        client_version: (u8, u8, u8),
    },
    /// Unauthenticated connection was transparently mirrored to the camouflage `dest`.
    MirroredToDest,
}

impl RealityAcceptor {
    pub fn from_settings(settings: &RealitySettings) -> Result<Self> {
        ensure_crypto_provider();
        let dest = settings
            .dest
            .as_ref()
            .ok_or_else(|| anyhow!("realitySettings.dest is required"))?
            .to_socket_target();
        let private_key = settings.decode_private_key()?;
        let short_ids = settings.decode_short_ids()?;
        let min_client_ver = parse_client_ver(&settings.min_client_ver)?;
        let max_client_ver = parse_client_ver(&settings.max_client_ver)?;

        Ok(Self {
            dest,
            xver: settings.xver,
            server_names: settings.server_names.clone(),
            private_key,
            short_ids,
            max_time_diff_ms: settings.max_time_diff,
            min_client_ver,
            max_client_ver,
        })
    }

    /// Inspects the incoming TLS `ClientHello`, authenticates REALITY clients, and either:
    /// - completes a TLS 1.3 handshake with an ephemeral HMAC-SHA512-signed Ed25519 cert, OR
    /// - transparently mirrors the raw connection to `realitySettings.dest`.
    pub async fn accept(
        &self,
        mut tcp: TcpStream,
        peer_addr: std::net::SocketAddr,
        local_addr: std::net::SocketAddr,
    ) -> Result<RealityAcceptOutcome> {
        let mut raw_bytes = Vec::with_capacity(1024);

        // Read 5-byte TLS record header
        let mut rec_hdr = [0u8; 5];
        match tcp.read_exact(&mut rec_hdr).await {
            Ok(_) => raw_bytes.extend_from_slice(&rec_hdr),
            Err(e) => {
                if !raw_bytes.is_empty() {
                    let _ = self
                        .mirror_to_dest(tcp, &raw_bytes, peer_addr, local_addr)
                        .await;
                    return Ok(RealityAcceptOutcome::MirroredToDest);
                }
                return Err(e.into());
            }
        }

        let content_type = rec_hdr[0];
        let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        if content_type != TLS_RECORD_HANDSHAKE || rec_len == 0 || rec_len > MAX_TLS_RECORD_LEN {
            tracing::debug!(%peer_addr, content_type, rec_len, "REALITY: non-TLS-handshake traffic, mirroring to dest");
            self.mirror_to_dest(tcp, &raw_bytes, peer_addr, local_addr)
                .await?;
            return Ok(RealityAcceptOutcome::MirroredToDest);
        }

        let mut body = vec![0u8; rec_len];
        tcp.read_exact(&mut body).await?;
        raw_bytes.extend_from_slice(&body);

        // Parse ClientHello and authenticate REALITY session_id
        let auth = match self.verify_client_hello(&body) {
            Ok(a) => a,
            Err(reason) => {
                tracing::debug!(%peer_addr, dest = %self.dest, %reason, "REALITY: auth failed, mirroring to dest");
                self.mirror_to_dest(tcp, &raw_bytes, peer_addr, local_addr)
                    .await?;
                return Ok(RealityAcceptOutcome::MirroredToDest);
            }
        };

        // Build ephemeral TLS 1.3 ServerConfig with HMAC-SHA512-signed Ed25519 certificate
        let tls_acceptor = build_reality_tls_acceptor(&auth.auth_key)?;
        let prefixed = PrefixedStream::new(raw_bytes, tcp);
        let tls_stream = tls_acceptor
            .accept(prefixed)
            .await
            .context("REALITY TLS 1.3 handshake failed after client auth")?;

        let (_, conn) = tls_stream.get_ref();
        let sni = conn.server_name().map(|s| s.to_string()).or(auth.sni);
        let alpn = conn
            .alpn_protocol()
            .map(|b| String::from_utf8_lossy(b).into_owned());

        Ok(RealityAcceptOutcome::Authenticated {
            stream: Box::new(tls_stream),
            meta: ConnectionMeta {
                peer_addr,
                local_addr,
                sni,
                alpn,
                is_tls_or_reality: true,
            },
            client_version: auth.client_version,
        })
    }

    fn verify_client_hello(&self, handshake_raw: &[u8]) -> Result<AuthenticatedClientHello> {
        let parsed = parse_client_hello(handshake_raw)?;

        // 1. Validate SNI against configured serverNames
        if !self.server_names.is_empty() {
            let sni = parsed
                .sni
                .as_deref()
                .ok_or_else(|| anyhow!("missing SNI"))?;
            if !self
                .server_names
                .iter()
                .any(|allowed| sni_matches(allowed, sni))
            {
                bail!("SNI '{sni}' not in realitySettings.serverNames");
            }
        }

        // 2. Require X25519 key_share and 32-byte legacy_session_id
        let client_pub_bytes = parsed
            .x25519_key_share
            .ok_or_else(|| anyhow!("missing X25519 key_share"))?;
        if parsed.session_id.len() != 32 {
            bail!(
                "unexpected ClientHello session_id length: {}",
                parsed.session_id.len()
            );
        }

        // 3. ECDH + HKDF-SHA256 -> 32-byte auth_key
        let auth_key =
            derive_reality_auth_key(&self.private_key, &client_pub_bytes, &parsed.random[..20])?;

        // 4. Construct AAD = ClientHello raw handshake message with session_id (bytes 39..71) zeroed
        let hello_len = parsed.handshake_total_len;
        if handshake_raw.len() < hello_len || parsed.session_id_offset + 32 > hello_len {
            bail!("truncated ClientHello handshake buffer");
        }
        let mut aad_buf = handshake_raw[..hello_len].to_vec();
        aad_buf[parsed.session_id_offset..parsed.session_id_offset + 32].fill(0);

        let nonce_bytes: [u8; 12] = parsed.random[20..32]
            .try_into()
            .map_err(|_| anyhow!("invalid nonce slice"))?;

        // 5. Decrypt 32-byte session_id (16-byte plaintext + 16-byte AEAD tag)
        let plaintext =
            decrypt_reality_session_id(&auth_key, &nonce_bytes, &aad_buf, parsed.session_id)?;
        if plaintext.len() != 16 {
            bail!("unexpected decrypted REALITY payload length");
        }

        let client_version = (plaintext[0], plaintext[1], plaintext[2]);
        let client_ts =
            u32::from_be_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]);
        let mut short_id = [0u8; 8];
        short_id.copy_from_slice(&plaintext[8..16]);

        // 6. Validate client version bounds
        if let Some(min_v) = self.min_client_ver {
            if client_version < min_v {
                bail!("client version {client_version:?} < minClientVer {min_v:?}");
            }
        }
        if let Some(max_v) = self.max_client_ver {
            if client_version > max_v {
                bail!("client version {client_version:?} > maxClientVer {max_v:?}");
            }
        }

        // 7. Validate timestamp skew
        if self.max_time_diff_ms > 0 {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let diff_ms = now_secs.abs_diff(client_ts as u64).saturating_mul(1000);
            if diff_ms > self.max_time_diff_ms {
                bail!(
                    "timestamp skew {diff_ms}ms exceeds maxTimeDiff {}ms",
                    self.max_time_diff_ms
                );
            }
        }

        // 8. Validate shortId
        if !self.short_ids.contains(&short_id) {
            bail!("unknown REALITY shortId {}", hex::encode(short_id));
        }

        Ok(AuthenticatedClientHello {
            auth_key,
            sni: parsed.sni,
            client_version,
        })
    }

    async fn mirror_to_dest(
        &self,
        mut client: TcpStream,
        raw_bytes: &[u8],
        peer_addr: std::net::SocketAddr,
        local_addr: std::net::SocketAddr,
    ) -> Result<()> {
        let mut backend = TcpStream::connect(&self.dest).await.with_context(|| {
            format!(
                "REALITY: failed to connect to camouflage dest '{}'",
                self.dest
            )
        })?;
        let _ = backend.set_nodelay(true);

        if self.xver == 1 || self.xver == 2 {
            let header = crate::transport::proxy_proto::encode_proxy_protocol(
                self.xver, peer_addr, local_addr,
            );
            backend.write_all(&header).await?;
        }
        if !raw_bytes.is_empty() {
            backend.write_all(raw_bytes).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut backend).await;
        Ok(())
    }
}

struct AuthenticatedClientHello {
    auth_key: [u8; 32],
    sni: Option<String>,
    client_version: (u8, u8, u8),
}

struct ParsedClientHello<'a> {
    random: &'a [u8],
    session_id: &'a [u8],
    session_id_offset: usize,
    sni: Option<String>,
    x25519_key_share: Option<[u8; 32]>,
    handshake_total_len: usize,
}

fn parse_client_hello(buf: &[u8]) -> Result<ParsedClientHello<'_>> {
    if buf.len() < 4 || buf[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        bail!("not a TLS ClientHello handshake message");
    }
    let hs_body_len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
    let handshake_total_len = 4 + hs_body_len;
    if buf.len() < handshake_total_len {
        bail!("ClientHello spans beyond single TLS record or is truncated");
    }
    let hello = &buf[..handshake_total_len];

    let mut pos = 4;
    if pos + 2 + 32 + 1 > hello.len() {
        bail!("ClientHello too short for version/random/session_id_len");
    }
    pos += 2; // legacy_version

    let random = &hello[pos..pos + 32];
    pos += 32;

    let session_id_len = hello[pos] as usize;
    pos += 1;
    let session_id_offset = pos;
    if pos + session_id_len > hello.len() {
        bail!("truncated session_id");
    }
    let session_id = &hello[pos..pos + session_id_len];
    pos += session_id_len;

    // cipher_suites
    if pos + 2 > hello.len() {
        bail!("truncated cipher_suites length");
    }
    let cs_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2 + cs_len;

    // compression_methods
    if pos + 1 > hello.len() {
        bail!("truncated compression_methods length");
    }
    let cm_len = hello[pos] as usize;
    pos += 1 + cm_len;

    // extensions
    let mut sni = None;
    let mut x25519_key_share = None;
    if pos + 2 <= hello.len() {
        let ext_total = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(hello.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
            let ext_len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let ext_data = &hello[pos..pos + ext_len];
            match ext_type {
                TLS_EXT_SERVER_NAME => {
                    sni = parse_sni_extension(ext_data);
                }
                TLS_EXT_KEY_SHARE => {
                    x25519_key_share = parse_x25519_key_share(ext_data);
                }
                _ => {}
            }
            pos += ext_len;
        }
    }

    Ok(ParsedClientHello {
        random,
        session_id,
        session_id_offset,
        sni,
        x25519_key_share,
        handshake_total_len,
    })
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 5 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut pos = 2;
    let end = (2 + list_len).min(data.len());
    while pos + 3 <= end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            break;
        }
        if name_type == 0 {
            return std::str::from_utf8(&data[pos..pos + name_len])
                .ok()
                .map(|s| s.to_string());
        }
        pos += name_len;
    }
    None
}

fn parse_x25519_key_share(data: &[u8]) -> Option<[u8; 32]> {
    if data.len() < 2 {
        return None;
    }
    let shares_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut pos = 2;
    let end = (2 + shares_len).min(data.len());
    while pos + 4 <= end {
        let group = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let key_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + key_len > end {
            break;
        }
        if group == TLS_GROUP_X25519 && key_len == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&data[pos..pos + 32]);
            return Some(key);
        }
        pos += key_len;
    }
    None
}

struct RealityKeyLen;
impl KeyType for RealityKeyLen {
    fn len(&self) -> usize {
        32
    }
}

/// Derives the 32-byte REALITY `authKey` using X25519 ECDH + HKDF-SHA256(salt=random[..20], info="REALITY").
pub fn derive_reality_auth_key(
    private_key: &[u8; 32],
    peer_public_key: &[u8; 32],
    salt_20: &[u8],
) -> Result<[u8; 32]> {
    let secret = StaticSecret::from(*private_key);
    let peer = PublicKey::from(*peer_public_key);
    let shared = secret.diffie_hellman(&peer);

    let salt = Salt::new(HKDF_SHA256, salt_20);
    let prk: Prk = salt.extract(shared.as_bytes());
    let okm = prk
        .expand(&[b"REALITY"], RealityKeyLen)
        .map_err(|_| anyhow!("HKDF expand failed"))?;
    let mut auth_key = [0u8; 32];
    okm.fill(&mut auth_key)
        .map_err(|_| anyhow!("HKDF fill failed"))?;
    Ok(auth_key)
}

fn decrypt_reality_session_id(
    auth_key: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    // Try AES-256-GCM first (standard REALITY on AES-NI / ARMv8 crypto CPUs)
    if let Ok(unbound) = UnboundKey::new(&AES_256_GCM, auth_key) {
        let key = LessSafeKey::new(unbound);
        let mut buf = ciphertext.to_vec();
        if let Ok(pt) = key.open_in_place(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut buf,
        ) {
            return Ok(pt.to_vec());
        }
    }

    // Fallback to ChaCha20-Poly1305 (for clients without AES-GCM preference)
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, auth_key)
        .map_err(|_| anyhow!("failed to init ChaCha20-Poly1305 key"))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = ciphertext.to_vec();
    let pt = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| anyhow!("REALITY session_id AEAD authentication failed"))?;
    Ok(pt.to_vec())
}

/// Computes the 64-byte REALITY HMAC-SHA512 certificate signature over an Ed25519 public key.
pub fn compute_reality_cert_hmac(auth_key: &[u8; 32], ed25519_pub: &[u8]) -> [u8; 64] {
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let tag = hmac::sign(&key, ed25519_pub);
    let mut out = [0u8; 64];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Builds a per-connection TLS 1.3 `TlsAcceptor` carrying an ephemeral Ed25519 certificate whose
/// X.509 signature is `HMAC-SHA512(authKey, ed25519PubKey)`, verifiable by REALITY clients.
fn build_reality_tls_acceptor(auth_key: &[u8; 32]) -> Result<TlsAcceptor> {
    let rng = SystemRandom::new();
    let pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("failed to generate ephemeral Ed25519 keypair"))?;
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8_doc.as_ref())
        .map_err(|_| anyhow!("failed to parse generated Ed25519 PKCS#8"))?;

    let pub_key = keypair.public_key().as_ref();
    let hmac_sig = compute_reality_cert_hmac(auth_key, pub_key);
    let cert_der = build_ed25519_x509_der(pub_key, &hmac_sig);

    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_doc.as_ref().to_vec()));

    let mut cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .context("failed to build ephemeral REALITY rustls ServerConfig")?;

    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Encodes a minimal RFC 5280 / RFC 8410 Ed25519 X.509 v3 certificate in DER format
/// with `signature_64` embedded directly as the X.509 `signatureValue`.
pub fn build_ed25519_x509_der(ed25519_pub_32: &[u8], signature_64: &[u8; 64]) -> Vec<u8> {
    // AlgorithmIdentifier for Ed25519 (OID 1.3.101.112, no params)
    let alg_ed25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

    // version: [0] EXPLICIT INTEGER 2 (v3)
    let version = der_wrap(0xa0, &[0x02, 0x01, 0x02]);

    // serialNumber: positive random 8-byte INTEGER
    let mut serial = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    let serial_der = der_wrap(0x02, &serial);

    // Name: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String "oxray" } } }
    let cn_oid: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_wrap(0x0c, b"oxray");
    let mut atv_body = Vec::new();
    atv_body.extend_from_slice(cn_oid);
    atv_body.extend_from_slice(&cn_val);
    let rdn = der_wrap(0x31, &der_wrap(0x30, &atv_body));
    let name = der_wrap(0x30, &rdn);

    // Validity: 2024-01-01 to 2035-01-01 (UTCTime)
    let mut validity_body = Vec::new();
    validity_body.extend_from_slice(&der_wrap(0x17, b"240101000000Z"));
    validity_body.extend_from_slice(&der_wrap(0x17, b"350101000000Z"));
    let validity = der_wrap(0x30, &validity_body);

    // SubjectPublicKeyInfo: SEQUENCE { alg_ed25519, BIT STRING (0x00 || pub32) }
    let mut pub_bitstr_body = Vec::with_capacity(33);
    pub_bitstr_body.push(0x00);
    pub_bitstr_body.extend_from_slice(ed25519_pub_32);
    let pub_bitstr = der_wrap(0x03, &pub_bitstr_body);
    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(alg_ed25519);
    spki_body.extend_from_slice(&pub_bitstr);
    let spki = der_wrap(0x30, &spki_body);

    // TBSCertificate
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial_der);
    tbs_body.extend_from_slice(alg_ed25519);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&spki);
    let tbs = der_wrap(0x30, &tbs_body);

    // signatureValue: BIT STRING (0x00 || signature_64)
    let mut sig_bitstr_body = Vec::with_capacity(65);
    sig_bitstr_body.push(0x00);
    sig_bitstr_body.extend_from_slice(signature_64);
    let sig_bitstr = der_wrap(0x03, &sig_bitstr_body);

    // Certificate ::= SEQUENCE { tbs, alg_ed25519, sig_bitstr }
    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(alg_ed25519);
    cert_body.extend_from_slice(&sig_bitstr);
    der_wrap(0x30, &cert_body)
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Extracts the 32-byte Ed25519 public key and 64-byte signature from a DER certificate
/// generated by `build_ed25519_x509_der` (used by test client verifier).
pub fn extract_ed25519_pub_and_sig_from_der(cert_der: &[u8]) -> Option<([u8; 32], [u8; 64])> {
    // Find Ed25519 SPKI marker: 30 05 06 03 2b 65 70 03 21 00 <32-byte pub>
    let spki_marker: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let pub_idx = cert_der
        .windows(spki_marker.len())
        .position(|w| w == spki_marker)?;
    let pub_start = pub_idx + spki_marker.len();
    if pub_start + 32 > cert_der.len() {
        return None;
    }
    let mut pub_key = [0u8; 32];
    pub_key.copy_from_slice(&cert_der[pub_start..pub_start + 32]);

    // Signature is the trailing BIT STRING: 03 41 00 <64-byte sig>
    if cert_der.len() < 67 {
        return None;
    }
    let sig_hdr_start = cert_der.len() - 67;
    if cert_der[sig_hdr_start..sig_hdr_start + 3] != [0x03, 0x41, 0x00] {
        return None;
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&cert_der[cert_der.len() - 64..]);
    Some((pub_key, sig))
}

/// Seals a REALITY `ClientHello` handshake buffer in place (replaces bytes `39..71` with the
/// encrypted 32-byte REALITY session_id token). Useful for integration tests & future client mode.
pub fn seal_reality_client_hello(
    hello_raw: &mut [u8],
    server_public_key: &[u8; 32],
    client_ephemeral_priv: &[u8; 32],
    client_version: (u8, u8, u8),
    timestamp_secs: u32,
    short_id: &[u8; 8],
) -> Result<[u8; 32]> {
    if hello_raw.len() < 71 || hello_raw[0] != TLS_HANDSHAKE_CLIENT_HELLO || hello_raw[38] != 32 {
        bail!("invalid ClientHello buffer for REALITY sealing");
    }
    let random: [u8; 32] = hello_raw[6..38].try_into().unwrap();
    let auth_key =
        derive_reality_auth_key(client_ephemeral_priv, server_public_key, &random[..20])?;

    // Zero session_id while computing AAD
    hello_raw[39..71].fill(0);
    let aad = hello_raw.to_vec();

    let mut plaintext = [0u8; 16];
    plaintext[0] = client_version.0;
    plaintext[1] = client_version.1;
    plaintext[2] = client_version.2;
    plaintext[3] = 0x00;
    plaintext[4..8].copy_from_slice(&timestamp_secs.to_be_bytes());
    plaintext[8..16].copy_from_slice(short_id);

    let nonce_bytes: [u8; 12] = random[20..32].try_into().unwrap();
    let unbound = UnboundKey::new(&AES_256_GCM, &auth_key)
        .map_err(|_| anyhow!("failed to init AES-256-GCM"))?;
    let key = LessSafeKey::new(unbound);

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(&aad),
        &mut in_out,
    )
    .map_err(|_| anyhow!("AES-256-GCM seal failed"))?;

    hello_raw[39..71].copy_from_slice(&in_out);
    Ok(auth_key)
}

// ---------- Client-Side REALITY Outbound Connector (RFC 8446 TLS 1.3 + REALITY Auth) ----------

#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub server_public_key: [u8; 32],
    pub short_id: [u8; 8],
}

impl RealityClientConfig {
    pub fn from_settings(default_sni: &str, settings: &RealitySettings) -> Result<Self> {
        let server_name = settings
            .server_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| settings.server_names.first().map(|s| s.as_str()))
            .unwrap_or(default_sni)
            .to_string();
        let pub_b64 = settings
            .public_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("REALITY outbound requires realitySettings.publicKey"))?;
        let pub_bytes = URL_SAFE_NO_PAD
            .decode(pub_b64)
            .or_else(|_| STANDARD.decode(pub_b64))
            .context("invalid base64 in realitySettings.publicKey")?;
        if pub_bytes.len() != 32 {
            bail!(
                "realitySettings.publicKey must decode to 32 bytes, got {}",
                pub_bytes.len()
            );
        }
        let mut server_public_key = [0u8; 32];
        server_public_key.copy_from_slice(&pub_bytes);

        let mut short_id = [0u8; 8];
        if let Some(sid_hex) = settings.short_id.as_deref().map(str::trim) {
            if !sid_hex.is_empty() {
                if sid_hex.len() > 16 || sid_hex.len() % 2 != 0 {
                    bail!("invalid realitySettings.shortId '{sid_hex}'");
                }
                let raw = hex::decode(sid_hex).with_context(|| {
                    format!("invalid hex in realitySettings.shortId '{sid_hex}'")
                })?;
                short_id[..raw.len()].copy_from_slice(&raw);
            }
        } else if let Some(first_sid) = settings.short_ids.first() {
            let trimmed = first_sid.trim();
            if !trimmed.is_empty() {
                let raw = hex::decode(trimmed)?;
                let n = raw.len().min(8);
                short_id[..n].copy_from_slice(&raw[..n]);
            }
        }

        Ok(Self {
            server_name,
            server_public_key,
            short_id,
        })
    }
}

/// Completes a genuine RFC 8446 TLS 1.3 + REALITY client handshake over `tcp`,
/// verifying the server's ephemeral HMAC-SHA512 Ed25519 certificate and `CertificateVerify`,
/// and returns a bidirectional `DuplexStream` encrypted with TLS 1.3 `TLS_AES_128_GCM_SHA256`.
pub async fn connect_reality(
    mut tcp: TcpStream,
    cfg: &RealityClientConfig,
) -> Result<tokio::io::DuplexStream> {
    let mut raw_priv = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw_priv);
    let client_secret = StaticSecret::from(raw_priv);
    let client_pub = PublicKey::from(&client_secret);

    let mut ch_raw = build_tls13_client_hello(&cfg.server_name, client_pub.as_bytes());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let auth_key = seal_reality_client_hello(
        &mut ch_raw,
        &cfg.server_public_key,
        &client_secret.to_bytes(),
        (1, 8, 24),
        now,
        &cfg.short_id,
    )?;

    let mut ch_rec = Vec::with_capacity(5 + ch_raw.len());
    ch_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    ch_rec.extend_from_slice(&(ch_raw.len() as u16).to_be_bytes());
    ch_rec.extend_from_slice(&ch_raw);
    tcp.write_all(&ch_rec).await?;
    tcp.flush().await?;

    // Read ServerHello record
    let mut sh_hdr = [0u8; 5];
    tcp.read_exact(&mut sh_hdr).await?;
    if sh_hdr[0] != 0x16 {
        bail!(
            "REALITY server did not return TLS Handshake record (got 0x{:02x})",
            sh_hdr[0]
        );
    }
    let sh_len = u16::from_be_bytes([sh_hdr[3], sh_hdr[4]]) as usize;
    if sh_len == 0 || sh_len > MAX_TLS_RECORD_LEN {
        bail!("invalid REALITY ServerHello length {sh_len}");
    }
    let mut sh_raw = vec![0u8; sh_len];
    tcp.read_exact(&mut sh_raw).await?;

    let server_ephemeral_pub = extract_server_hello_x25519(&sh_raw)?;
    let ecdhe_shared = client_secret.diffie_hellman(&PublicKey::from(server_ephemeral_pub));

    // TLS 1.3 handshake key schedule
    let empty_hash = digest::digest(&SHA256, b"");
    let early_secret = tls13_hkdf_extract(&[0u8; 32], &[0u8; 32]);
    let derived = tls13_hkdf_expand_label(&early_secret, b"derived", empty_hash.as_ref(), 32);
    let hs_secret = tls13_hkdf_extract(&derived, ecdhe_shared.as_bytes());

    let mut transcript = Vec::with_capacity(ch_raw.len() + sh_raw.len() + 1024);
    transcript.extend_from_slice(&ch_raw);
    transcript.extend_from_slice(&sh_raw);
    let ch_sh_hash = digest::digest(&SHA256, &transcript);

    let c_hs_secret = tls13_hkdf_expand_label(&hs_secret, b"c hs traffic", ch_sh_hash.as_ref(), 32);
    let s_hs_secret = tls13_hkdf_expand_label(&hs_secret, b"s hs traffic", ch_sh_hash.as_ref(), 32);
    let c_hs_key = tls13_hkdf_expand_label(&c_hs_secret, b"key", b"", 16);
    let c_hs_iv = tls13_hkdf_expand_label(&c_hs_secret, b"iv", b"", 12);
    let s_hs_key = tls13_hkdf_expand_label(&s_hs_secret, b"key", b"", 16);
    let s_hs_iv = tls13_hkdf_expand_label(&s_hs_secret, b"iv", b"", 12);

    let mut s_hs_seq = 0u64;
    let mut hs_stream = Vec::new();
    let mut saw_cert_verified = false;
    let mut saw_server_finished = false;
    let mut cert_ed25519_pub = [0u8; 32];

    while !saw_server_finished {
        let mut rec_hdr = [0u8; 5];
        tcp.read_exact(&mut rec_hdr).await?;
        let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        if rec_len > MAX_TLS_RECORD_LEN + 256 {
            bail!("oversized REALITY handshake record: {rec_len}");
        }
        let mut rec_body = vec![0u8; rec_len];
        tcp.read_exact(&mut rec_body).await?;

        if rec_hdr[0] == 0x14 {
            continue; // ChangeCipherSpec
        }
        if rec_hdr[0] != 0x17 {
            bail!(
                "unexpected TLS record type 0x{:02x} during REALITY handshake",
                rec_hdr[0]
            );
        }
        let (inner_type, plain) =
            tls13_decrypt_record(&s_hs_key, &s_hs_iv, s_hs_seq, &rec_hdr, &rec_body)?;
        s_hs_seq += 1;
        if inner_type != 0x16 {
            bail!("unexpected inner content type 0x{inner_type:02x} during REALITY handshake");
        }
        hs_stream.extend_from_slice(&plain);

        let mut cursor = 0;
        while cursor + 4 <= hs_stream.len() {
            let mtype = hs_stream[cursor];
            let mlen = ((hs_stream[cursor + 1] as usize) << 16)
                | ((hs_stream[cursor + 2] as usize) << 8)
                | (hs_stream[cursor + 3] as usize);
            if cursor + 4 + mlen > hs_stream.len() {
                break;
            }
            let msg = &hs_stream[cursor..cursor + 4 + mlen];
            match mtype {
                0x0b => {
                    if msg.len() < 11 {
                        bail!("truncated REALITY Certificate message");
                    }
                    let ctx_len = msg[4] as usize;
                    let list_off = 5 + ctx_len;
                    if list_off + 6 > msg.len() {
                        bail!("truncated REALITY Certificate list");
                    }
                    let cert_len = ((msg[list_off + 3] as usize) << 16)
                        | ((msg[list_off + 4] as usize) << 8)
                        | (msg[list_off + 5] as usize);
                    if list_off + 6 + cert_len > msg.len() {
                        bail!("truncated REALITY Certificate DER");
                    }
                    let cert_der = &msg[list_off + 6..list_off + 6 + cert_len];
                    let (pub_k, cert_sig) = extract_ed25519_pub_and_sig_from_der(cert_der)
                        .ok_or_else(|| {
                            anyhow!("REALITY server certificate is not valid Ed25519")
                        })?;
                    let expected_hmac = compute_reality_cert_hmac(&auth_key, &pub_k);
                    if cert_sig != expected_hmac {
                        bail!("REALITY server certificate HMAC-SHA512 verification failed");
                    }
                    cert_ed25519_pub = pub_k;
                    saw_cert_verified = true;
                    transcript.extend_from_slice(msg);
                }
                0x0f => {
                    let pre_cv_hash = digest::digest(&SHA256, &transcript);
                    let mut verify_content = vec![0x20u8; 64];
                    verify_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                    verify_content.extend_from_slice(pre_cv_hash.as_ref());
                    if msg.len() < 8 {
                        bail!("truncated CertificateVerify");
                    }
                    let scheme = u16::from_be_bytes([msg[4], msg[5]]);
                    if scheme != 0x0807 {
                        bail!("unexpected REALITY CertificateVerify scheme 0x{scheme:04x}");
                    }
                    let sig_len = u16::from_be_bytes([msg[6], msg[7]]) as usize;
                    if 8 + sig_len > msg.len() {
                        bail!("truncated CertificateVerify signature");
                    }
                    let verifier = ring::signature::UnparsedPublicKey::new(
                        &ring::signature::ED25519,
                        &cert_ed25519_pub,
                    );
                    verifier
                        .verify(&verify_content, &msg[8..8 + sig_len])
                        .map_err(|_| {
                            anyhow!("REALITY CertificateVerify Ed25519 signature invalid")
                        })?;
                    transcript.extend_from_slice(msg);
                }
                0x14 => {
                    let pre_fin_hash = digest::digest(&SHA256, &transcript);
                    let fin_key = tls13_hkdf_expand_label(&s_hs_secret, b"finished", b"", 32);
                    let expected_fin = hmac::sign(
                        &hmac::Key::new(hmac::HMAC_SHA256, &fin_key),
                        pre_fin_hash.as_ref(),
                    );
                    if &msg[4..] != expected_fin.as_ref() {
                        bail!("REALITY ServerFinished MAC mismatch");
                    }
                    transcript.extend_from_slice(msg);
                    saw_server_finished = true;
                }
                _ => {
                    transcript.extend_from_slice(msg);
                }
            }
            cursor += 4 + mlen;
        }
        hs_stream.drain(..cursor);
    }

    if !saw_cert_verified {
        bail!("REALITY server did not present a verified ephemeral certificate");
    }

    // Derive TLS 1.3 Application Data keys & send ClientFinished
    let sf_hash = digest::digest(&SHA256, &transcript);
    let derived_hs = tls13_hkdf_expand_label(&hs_secret, b"derived", empty_hash.as_ref(), 32);
    let master_secret = tls13_hkdf_extract(&derived_hs, &[0u8; 32]);
    let c_app_secret =
        tls13_hkdf_expand_label(&master_secret, b"c ap traffic", sf_hash.as_ref(), 32);
    let s_app_secret =
        tls13_hkdf_expand_label(&master_secret, b"s ap traffic", sf_hash.as_ref(), 32);
    let c_app_key = tls13_hkdf_expand_label(&c_app_secret, b"key", b"", 16);
    let c_app_iv = tls13_hkdf_expand_label(&c_app_secret, b"iv", b"", 12);
    let s_app_key = tls13_hkdf_expand_label(&s_app_secret, b"key", b"", 16);
    let s_app_iv = tls13_hkdf_expand_label(&s_app_secret, b"iv", b"", 12);

    let c_fin_key = tls13_hkdf_expand_label(&c_hs_secret, b"finished", b"", 32);
    let c_fin_mac = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, &c_fin_key),
        sf_hash.as_ref(),
    );
    let mut c_fin_msg = vec![0x14, 0x00, 0x00, 32];
    c_fin_msg.extend_from_slice(c_fin_mac.as_ref());
    let c_fin_rec = tls13_encrypt_record(&c_hs_key, &c_hs_iv, 0, 0x16, &c_fin_msg)?;
    tcp.write_all(&c_fin_rec).await?;
    tcp.flush().await?;

    let (app_stream, bridge_stream) = tokio::io::duplex(65536);

    tokio::spawn(async move {
        let (mut tcp_r, mut tcp_w) = tokio::io::split(tcp);
        let (mut br_r, mut br_w) = tokio::io::split(bridge_stream);

        let uplink = async move {
            let mut seq = 0u64;
            let mut buf = vec![0u8; 16000];
            while let Ok(n) = br_r.read(&mut buf).await {
                if n == 0 {
                    // Send TLS close_notify alert (warning=1, close_notify=0)
                    if let Ok(rec) = tls13_encrypt_record(&c_app_key, &c_app_iv, seq, 0x15, &[1, 0])
                    {
                        let _ = tcp_w.write_all(&rec).await;
                    }
                    let _ = tcp_w.shutdown().await;
                    break;
                }
                let Ok(rec) = tls13_encrypt_record(&c_app_key, &c_app_iv, seq, 0x17, &buf[..n])
                else {
                    break;
                };
                seq += 1;
                if tcp_w.write_all(&rec).await.is_err() || tcp_w.flush().await.is_err() {
                    break;
                }
            }
        };

        let downlink = async move {
            let mut seq = 0u64;
            let mut hdr = [0u8; 5];
            while tcp_r.read_exact(&mut hdr).await.is_ok() {
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if len > MAX_TLS_RECORD_LEN + 256 {
                    break;
                }
                let mut body = vec![0u8; len];
                if tcp_r.read_exact(&mut body).await.is_err() {
                    break;
                }
                if hdr[0] == 0x14 {
                    continue;
                }
                if hdr[0] != 0x17 {
                    break;
                }
                let Ok((inner_type, plain)) =
                    tls13_decrypt_record(&s_app_key, &s_app_iv, seq, &hdr, &body)
                else {
                    break;
                };
                seq += 1;
                match inner_type {
                    0x17 => {
                        if br_w.write_all(&plain).await.is_err() || br_w.flush().await.is_err() {
                            break;
                        }
                    }
                    0x16 => {
                        // Post-handshake NewSessionTicket — ignore
                    }
                    0x15 => break, // TLS alert (e.g. close_notify)
                    _ => break,
                }
            }
            let _ = br_w.shutdown().await;
        };

        tokio::join!(uplink, downlink);
    });

    Ok(app_stream)
}

fn tls13_hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn tls13_hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"tls13 ");
    full_label.extend_from_slice(label);

    let mut info = Vec::with_capacity(4 + full_label.len() + context.len() + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    info.push(0x01);

    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, &info);
    tag.as_ref()[..out_len].to_vec()
}

fn tls13_make_nonce(iv: &[u8], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(iv);
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

fn tls13_encrypt_record(
    key: &[u8],
    iv: &[u8],
    seq: u64,
    content_type: u8,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut inner = Vec::with_capacity(payload.len() + 1 + 16);
    inner.extend_from_slice(payload);
    inner.push(content_type);
    let enc_len = (inner.len() + 16) as u16;
    let aad = [
        0x17,
        0x03,
        0x03,
        (enc_len >> 8) as u8,
        (enc_len & 0xff) as u8,
    ];
    let unbound = UnboundKey::new(&AES_128_GCM, key)
        .map_err(|_| anyhow!("failed to init TLS 1.3 AES-128-GCM key"))?;
    let aead_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(tls13_make_nonce(iv, seq));
    aead_key
        .seal_in_place_append_tag(nonce, Aad::from(&aad), &mut inner)
        .map_err(|_| anyhow!("TLS 1.3 record encryption failed"))?;
    let mut rec = Vec::with_capacity(5 + inner.len());
    rec.extend_from_slice(&aad);
    rec.extend_from_slice(&inner);
    Ok(rec)
}

fn tls13_decrypt_record(
    key: &[u8],
    iv: &[u8],
    seq: u64,
    hdr: &[u8; 5],
    ciphertext: &[u8],
) -> Result<(u8, Vec<u8>)> {
    let unbound = UnboundKey::new(&AES_128_GCM, key)
        .map_err(|_| anyhow!("failed to init TLS 1.3 AES-128-GCM key"))?;
    let aead_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(tls13_make_nonce(iv, seq));
    let mut buf = ciphertext.to_vec();
    let plain = aead_key
        .open_in_place(nonce, Aad::from(hdr), &mut buf)
        .map_err(|_| anyhow!("TLS 1.3 record decryption failed"))?;
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        bail!("empty TLS 1.3 inner plaintext");
    }
    Ok((plain[end - 1], plain[..end - 1].to_vec()))
}

fn build_tls13_client_hello(sni: &str, client_pub: &[u8; 32]) -> Vec<u8> {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);

    let mut exts = Vec::new();
    let sni_bytes = sni.as_bytes();
    let sni_list_len = (3 + sni_bytes.len()) as u16;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(2 + sni_list_len).to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions: TLS 1.3
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]); // supported_groups: X25519
    exts.extend_from_slice(&[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x08, 0x07, 0x04, 0x03]); // sig_algs
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]); // key_share
    exts.extend_from_slice(client_pub);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn extract_server_hello_x25519(sh_raw: &[u8]) -> Result<[u8; 32]> {
    if sh_raw.len() < 42 || sh_raw[0] != 0x02 {
        bail!("invalid TLS ServerHello");
    }
    let mut pos = 4 + 2 + 32;
    let sid_len = sh_raw[pos] as usize;
    pos += 1 + sid_len + 2 + 1;
    if pos + 2 > sh_raw.len() {
        bail!("truncated ServerHello extensions");
    }
    let ext_len = u16::from_be_bytes([sh_raw[pos], sh_raw[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + ext_len).min(sh_raw.len());
    while pos + 4 <= end {
        let et = u16::from_be_bytes([sh_raw[pos], sh_raw[pos + 1]]);
        let el = u16::from_be_bytes([sh_raw[pos + 2], sh_raw[pos + 3]]) as usize;
        pos += 4;
        if et == 0x0033 && el == 36 && pos + 36 <= end {
            let group = u16::from_be_bytes([sh_raw[pos], sh_raw[pos + 1]]);
            if group != 0x001d {
                bail!("unexpected ServerHello key_share group 0x{group:04x}");
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&sh_raw[pos + 4..pos + 36]);
            return Ok(key);
        }
        pos += el;
    }
    bail!("ServerHello missing X25519 key_share")
}

fn sni_matches(pattern: &str, sni: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let s = sni.trim().to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        s.ends_with(suffix)
            && s.len() > suffix.len()
            && s.as_bytes()[s.len() - suffix.len() - 1] == b'.'
    } else {
        p == s
    }
}

fn parse_client_ver(raw: &str) -> Result<Option<(u8, u8, u8)>> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = t.split('.').collect();
    if parts.len() != 3 {
        bail!("invalid version string '{t}' (expected x.y.z)");
    }
    Ok(Some((
        parts[0].parse()?,
        parts[1].parse()?,
        parts[2].parse()?,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_keypair_derive_roundtrip() {
        let (priv_b64, pub_b64) = generate_x25519_keypair();
        let (priv2, pub2) = derive_x25519_keypair(&priv_b64).unwrap();
        assert_eq!(priv_b64, priv2);
        assert_eq!(pub_b64, pub2);
    }

    #[test]
    fn reality_x509_der_roundtrip_hmac_signature() {
        let auth_key = [0x42u8; 32];
        let pub_key = [0x11u8; 32];
        let hmac_sig = compute_reality_cert_hmac(&auth_key, &pub_key);
        let der = build_ed25519_x509_der(&pub_key, &hmac_sig);
        let (extracted_pub, extracted_sig) = extract_ed25519_pub_and_sig_from_der(&der).unwrap();
        assert_eq!(extracted_pub, pub_key);
        assert_eq!(extracted_sig, hmac_sig);
    }
}
