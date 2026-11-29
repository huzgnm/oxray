//! REALITY client (outbound side).
//!
//! Sends a ClientHello shaped like Chrome 155, the same profile Xray's `chrome` fingerprint uses
//! through uTLS (GREASE, shuffled extensions, GREASE ECH,
//! X25519MLKEM768 + X25519 key shares, the same cipher suites and extensions), with the REALITY
//! token sealed into the session ID. Current REALITY servers refuse any ClientHello without an
//! X25519MLKEM768 share, and they answer with whatever cipher suite and group the camouflage
//! (`dest`) site picked, so all three TLS 1.3 suites and both groups are handled here.
//!
//! The server must prove knowledge of the REALITY key: its certificate is an ephemeral Ed25519
//! key signed with HMAC-SHA512 under the shared auth key, followed by a CertificateVerify from
//! that key and a valid Finished. A real site (unauthenticated answer) fails these checks and the
//! connection is refused.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ml_kem::{Decapsulate, KeyExport};
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest;
use ring::hmac;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::RealitySettings;
use crate::net::idle::HANDSHAKE_TIMEOUT;
use crate::transport::reality::{
    compute_reality_cert_hmac, extract_ed25519_pub_and_sig_from_der, seal_reality_client_hello,
};

/// Version sent inside the REALITY token. Servers may bound it with `minClientVer` /
/// `maxClientVer`, so it tracks the Xray release oxray is tested against.
pub const REALITY_CLIENT_VERSION: (u8, u8, u8) = (26, 11, 9);

const MAX_RECORD: usize = 16384;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub server_public_key: [u8; 32],
    pub short_id: [u8; 8],
}

impl RealityClientConfig {
    pub fn from_settings(default_sni: &str, settings: &RealitySettings) -> Result<Self> {
        if let Some(fp) = settings.fingerprint.as_deref() {
            let fp = fp.trim().to_ascii_lowercase();
            if !matches!(fp.as_str(), "" | "chrome") {
                bail!(
                    "REALITY fingerprint '{fp}' is not implemented; oxray always sends a Chrome ClientHello (use \"chrome\")"
                );
            }
        }
        if settings
            .mldsa65_verify
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            bail!("REALITY mldsa65Verify is not supported");
        }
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
        let server_public_key: [u8; 32] = pub_bytes.as_slice().try_into().map_err(|_| {
            anyhow!(
                "realitySettings.publicKey must decode to 32 bytes, got {}",
                pub_bytes.len()
            )
        })?;

        let sid_hex = settings
            .short_id
            .as_deref()
            .or_else(|| settings.short_ids.first().map(String::as_str))
            .unwrap_or("")
            .trim();
        let mut short_id = [0u8; 8];
        if !sid_hex.is_empty() {
            if sid_hex.len() > 16 || !sid_hex.len().is_multiple_of(2) {
                bail!(
                    "invalid realitySettings.shortId '{sid_hex}': even-length hex, up to 16 chars"
                );
            }
            let raw = hex::decode(sid_hex)
                .with_context(|| format!("invalid hex in realitySettings.shortId '{sid_hex}'"))?;
            short_id[..raw.len()].copy_from_slice(&raw);
        }

        Ok(Self {
            server_name,
            server_public_key,
            short_id,
        })
    }
}

/// A TLS 1.3 cipher suite.
#[derive(Clone, Copy)]
struct Suite {
    hash: &'static digest::Algorithm,
    hmac: hmac::Algorithm,
    aead: &'static aead::Algorithm,
}

impl Suite {
    fn by_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self {
                hash: &digest::SHA256,
                hmac: hmac::HMAC_SHA256,
                aead: &aead::AES_128_GCM,
            }),
            0x1302 => Some(Self {
                hash: &digest::SHA384,
                hmac: hmac::HMAC_SHA384,
                aead: &aead::AES_256_GCM,
            }),
            0x1303 => Some(Self {
                hash: &digest::SHA256,
                hmac: hmac::HMAC_SHA256,
                aead: &aead::CHACHA20_POLY1305,
            }),
            _ => None,
        }
    }

    fn hash_len(&self) -> usize {
        self.hash.output_len()
    }

    fn transcript_hash(&self, transcript: &[u8]) -> Vec<u8> {
        digest::digest(self.hash, transcript).as_ref().to_vec()
    }

    fn extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac, salt), ikm)
            .as_ref()
            .to_vec()
    }

    /// HKDF-Expand-Label (RFC 8446 7.1); every output here fits in one hash block.
    fn expand_label(&self, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        debug_assert!(len <= self.hash_len());
        let mut info = Vec::with_capacity(10 + label.len() + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        info.push(0x01);
        let out = hmac::sign(&hmac::Key::new(self.hmac, secret), &info);
        out.as_ref()[..len].to_vec()
    }

    fn traffic_keys(&self, secret: &[u8]) -> Result<RecordKey> {
        let key = self.expand_label(secret, b"key", b"", self.aead.key_len());
        let iv = self.expand_label(secret, b"iv", b"", 12);
        RecordKey::new(*self, secret.to_vec(), &key, &iv)
    }
}

/// One direction of TLS 1.3 record protection.
struct RecordKey {
    suite: Suite,
    secret: Vec<u8>,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl RecordKey {
    fn new(suite: Suite, secret: Vec<u8>, key: &[u8], iv: &[u8]) -> Result<Self> {
        let unbound = UnboundKey::new(suite.aead, key).map_err(|_| anyhow!("bad AEAD key"))?;
        Ok(Self {
            suite,
            secret,
            key: LessSafeKey::new(unbound),
            iv: iv.try_into().map_err(|_| anyhow!("bad IV length"))?,
            seq: 0,
        })
    }

    fn nonce(&mut self) -> Result<Nonce> {
        let mut n = self.iv;
        for (b, s) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *b ^= s;
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("TLS record sequence exhausted"))?;
        Ok(Nonce::assume_unique_for_key(n))
    }

    fn seal(&mut self, content_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let mut inner = Vec::with_capacity(payload.len() + 1 + 16);
        inner.extend_from_slice(payload);
        inner.push(content_type);
        let len = (inner.len() + self.suite.aead.tag_len()) as u16;
        let hdr = [0x17, 0x03, 0x03, (len >> 8) as u8, len as u8];
        let nonce = self.nonce()?;
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(&hdr), &mut inner)
            .map_err(|_| anyhow!("TLS record encryption failed"))?;
        let mut rec = Vec::with_capacity(5 + inner.len());
        rec.extend_from_slice(&hdr);
        rec.extend_from_slice(&inner);
        Ok(rec)
    }

    fn open(&mut self, hdr: &[u8; 5], body: &mut [u8]) -> Result<(u8, Vec<u8>)> {
        let nonce = self.nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(hdr), body)
            .map_err(|_| anyhow!("TLS record decryption failed"))?;
        let end = plain
            .iter()
            .rposition(|&b| b != 0)
            .ok_or_else(|| anyhow!("TLS record has no content type"))?;
        Ok((plain[end], plain[..end].to_vec()))
    }

    /// Moves to the next traffic secret after a KeyUpdate.
    fn update(&mut self) -> Result<()> {
        let next =
            self.suite
                .expand_label(&self.secret, b"traffic upd", b"", self.suite.hash_len());
        *self = self.suite.traffic_keys(&next)?;
        Ok(())
    }
}

fn grease(rng: &mut impl Rng) -> u16 {
    let n = rng.gen_range(0..16u16);
    (n << 12) | 0x0a00 | (n << 4) | 0x0a
}

fn push_ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn u16_list(values: &[u16]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + values.len() * 2);
    v.extend_from_slice(&((values.len() * 2) as u16).to_be_bytes());
    for x in values {
        v.extend_from_slice(&x.to_be_bytes());
    }
    v
}

/// Trust anchor IDs Chrome 155 advertises (fixed per release).
fn trust_anchors() -> Vec<u8> {
    const IDS: &[&[u8]] = &[
        &[0x82, 0xdf, 0x13, 0x02, 0x01],
        &[0x82, 0xdf, 0x13, 0x02, 0x06],
        &[0x82, 0xdf, 0x13, 0x02, 0x0d],
        &[0x82, 0xdf, 0x13, 0x02, 0x0e],
        &[0x82, 0xdf, 0x13, 0x02, 0x0f],
        &[0x82, 0xdf, 0x13, 0x02, 0x12],
        &[0x82, 0xdf, 0x13, 0x02, 0x13],
        &[0x82, 0xdf, 0x13, 0x02, 0x14],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
        &[0xd6, 0x79, 0x09, 0x01],
        &[0xd6, 0x79, 0x09, 0x04],
        &[0xd6, 0x79, 0x09, 0x05],
        &[0xd6, 0x79, 0x09, 0x06],
        &[0xd6, 0x79, 0x09, 0x07],
        &[0xd6, 0x79, 0x09, 0x08],
        &[0xd6, 0x79, 0x09, 0x0a],
        &[0xd6, 0x79, 0x09, 0x0b],
        &[0xd6, 0x79, 0x09, 0x0c],
        &[0xd6, 0x79, 0x09, 0x0d],
        &[0xd6, 0x79, 0x09, 0x0f],
    ];
    let mut list = Vec::with_capacity(200);
    for id in IDS {
        list.push(id.len() as u8);
        list.extend_from_slice(id);
    }
    let mut out = (list.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&list);
    out
}

/// Builds a Chrome-shaped ClientHello handshake message (type + length + body) with an all-zero
/// 32-byte session ID at offset 39 for [`seal_reality_client_hello`] to fill.
fn build_client_hello(sni: &str, x25519_pub: &[u8; 32], hybrid_share: &[u8]) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let g_cipher = grease(&mut rng);
    let g_ext1 = grease(&mut rng);
    let mut g_ext2 = grease(&mut rng);
    while g_ext2 == g_ext1 {
        g_ext2 = grease(&mut rng);
    }
    let g_group = grease(&mut rng);
    let g_version = grease(&mut rng);
    let g_sig = grease(&mut rng);

    // Extensions Chrome shuffles on every connection (everything but the GREASE ones).
    let mut shuffled: Vec<Vec<u8>> = Vec::new();
    let mut ext = |ty: u16, body: &[u8]| {
        let mut e = Vec::with_capacity(4 + body.len());
        push_ext(&mut e, ty, body);
        shuffled.push(e);
    };

    let host = sni.as_bytes();
    let mut sni_body = Vec::with_capacity(5 + host.len());
    sni_body.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(host);
    if !host.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
        ext(0x0000, &sni_body);
    }
    ext(0x0017, &[]); // extended_master_secret
    ext(0xff01, &[0x00]); // renegotiation_info
    ext(
        0x000a,
        &u16_list(&[g_group, GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018]),
    );
    ext(0x000b, &[0x01, 0x00]); // ec_point_formats
    ext(0x0023, &[]); // session_ticket
    ext(
        0x0010,
        &[
            0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    );
    ext(0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]); // status_request
    ext(
        0x000d,
        &u16_list(&[
            g_sig, 0x0904, 0x0905, 0x0906, // GREASE, ML-DSA-44/65/87
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]),
    );
    ext(0x0012, &[]); // signed_certificate_timestamp

    let mut shares = Vec::with_capacity(2 + 5 + 4 + hybrid_share.len() + 4 + 32);
    let shares_len = 5 + 4 + hybrid_share.len() + 4 + 32;
    shares.extend_from_slice(&(shares_len as u16).to_be_bytes());
    shares.extend_from_slice(&g_group.to_be_bytes());
    shares.extend_from_slice(&[0x00, 0x01, 0x00]);
    shares.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    shares.extend_from_slice(&(hybrid_share.len() as u16).to_be_bytes());
    shares.extend_from_slice(hybrid_share);
    shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
    shares.extend_from_slice(&[0x00, 0x20]);
    shares.extend_from_slice(x25519_pub);
    ext(0x0033, &shares);

    ext(0x002d, &[0x01, 0x01]); // psk_key_exchange_modes: psk_dhe_ke
    let mut versions = vec![0x06];
    versions.extend_from_slice(&g_version.to_be_bytes());
    versions.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
    ext(0x002b, &versions);
    ext(0x001b, &[0x02, 0x00, 0x02]); // compress_certificate: brotli
    ext(0x44cd, &[0x00, 0x03, 0x02, b'h', b'2']); // application_settings (h2)
    ext(0xca34, &trust_anchors()); // trust_anchors (Chrome 155)

    // GREASE ECH, as Chrome sends when the site has no ECH config.
    let payload_len = [144usize, 176, 208, 240][rng.gen_range(0..4)];
    let mut ech = Vec::with_capacity(10 + 32 + payload_len);
    ech.push(0x00); // outer
    ech.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // HKDF-SHA256, AES-128-GCM
    ech.push(rng.gen());
    ech.extend_from_slice(&[0x00, 0x20]);
    let mut enc = [0u8; 32];
    rng.fill_bytes(&mut enc);
    ech.extend_from_slice(&enc);
    ech.extend_from_slice(&(payload_len as u16).to_be_bytes());
    let start = ech.len();
    ech.resize(start + payload_len, 0);
    rng.fill_bytes(&mut ech[start..]);
    ext(0xfe0d, &ech);

    shuffled.shuffle(&mut rng);

    let mut exts = Vec::with_capacity(2048);
    push_ext(&mut exts, g_ext1, &[]);
    for e in &shuffled {
        exts.extend_from_slice(e);
    }
    push_ext(&mut exts, g_ext2, &[0x00]);

    let mut body = Vec::with_capacity(80 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);
    let suites = u16_list(&[
        g_cipher, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ]);
    body.extend_from_slice(&suites);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    hs
}

struct ServerHello {
    suite_id: u16,
    group: u16,
    share: Vec<u8>,
}

fn parse_server_hello(msg: &[u8]) -> Result<ServerHello> {
    let fail = || anyhow!("malformed ServerHello");
    if msg.len() < 4 + 38 || msg[0] != 0x02 {
        bail!(
            "expected ServerHello, got handshake type 0x{:02x}",
            msg.first().copied().unwrap_or(0)
        );
    }
    let body = &msg[4..];
    if body[2..34] == HRR_RANDOM {
        bail!("server sent HelloRetryRequest; the REALITY dest site accepts none of the offered key shares");
    }
    let mut p = 34;
    let sid_len = *body.get(p).ok_or_else(fail)? as usize;
    p += 1 + sid_len;
    let suite_id = u16::from_be_bytes([
        *body.get(p).ok_or_else(fail)?,
        *body.get(p + 1).ok_or_else(fail)?,
    ]);
    p += 3; // suite + compression
    let ext_len = u16::from_be_bytes([
        *body.get(p).ok_or_else(fail)?,
        *body.get(p + 1).ok_or_else(fail)?,
    ]) as usize;
    p += 2;
    let exts = body.get(p..p + ext_len).ok_or_else(fail)?;

    let mut version = None;
    let mut share = None;
    let mut q = 0;
    while q + 4 <= exts.len() {
        let ty = u16::from_be_bytes([exts[q], exts[q + 1]]);
        let len = u16::from_be_bytes([exts[q + 2], exts[q + 3]]) as usize;
        let data = exts.get(q + 4..q + 4 + len).ok_or_else(fail)?;
        match ty {
            0x002b if len == 2 => version = Some(u16::from_be_bytes([data[0], data[1]])),
            0x0033 if len >= 4 => {
                let group = u16::from_be_bytes([data[0], data[1]]);
                let klen = u16::from_be_bytes([data[2], data[3]]) as usize;
                let key = data.get(4..4 + klen).ok_or_else(fail)?;
                share = Some((group, key.to_vec()));
            }
            _ => {}
        }
        q += 4 + len;
    }
    if version != Some(0x0304) {
        bail!("server did not negotiate TLS 1.3");
    }
    let (group, share) = share.ok_or_else(|| anyhow!("ServerHello has no key_share"))?;
    Ok(ServerHello {
        suite_id,
        group,
        share,
    })
}

async fn read_record(tcp: &mut TcpStream) -> Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    tcp.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len == 0 || len > MAX_RECORD + 256 {
        bail!("invalid TLS record length {len}");
    }
    let mut body = vec![0u8; len];
    tcp.read_exact(&mut body).await?;
    Ok((hdr, body))
}

/// Ephemeral keys for one handshake.
struct ClientKeys {
    /// Standalone X25519 share; the REALITY auth key is derived from it.
    x25519: StaticSecret,
    /// X25519 half of the hybrid share (Chrome uses an independent key for it).
    hybrid_x25519: StaticSecret,
    mlkem: ml_kem::ml_kem_768::DecapsulationKey,
}

impl ClientKeys {
    fn generate() -> Self {
        let mut rng = rand::rngs::OsRng;
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed);
        let mlkem = ml_kem::ml_kem_768::DecapsulationKey::from_seed(seed.into());
        Self {
            x25519: StaticSecret::random_from_rng(rng),
            hybrid_x25519: StaticSecret::random_from_rng(rng),
            mlkem,
        }
    }

    fn hybrid_share(&self) -> Vec<u8> {
        let mut share = Vec::with_capacity(MLKEM768_EK_LEN + 32);
        share.extend_from_slice(&self.mlkem.encapsulation_key().to_bytes());
        share.extend_from_slice(PublicKey::from(&self.hybrid_x25519).as_bytes());
        share
    }

    /// The (EC)DHE shared secret for the group the server picked.
    fn shared_secret(&self, group: u16, share: &[u8]) -> Result<Vec<u8>> {
        match group {
            GROUP_X25519 => {
                let peer: [u8; 32] = share
                    .try_into()
                    .map_err(|_| anyhow!("bad X25519 server share length {}", share.len()))?;
                Ok(self
                    .x25519
                    .diffie_hellman(&PublicKey::from(peer))
                    .as_bytes()
                    .to_vec())
            }
            GROUP_X25519_MLKEM768 => {
                if share.len() != MLKEM768_CT_LEN + 32 {
                    bail!("bad X25519MLKEM768 server share length {}", share.len());
                }
                let ss = self
                    .mlkem
                    .decapsulate_slice(&share[..MLKEM768_CT_LEN])
                    .map_err(|_| anyhow!("bad ML-KEM ciphertext"))?;
                let peer: [u8; 32] = share[MLKEM768_CT_LEN..].try_into().unwrap();
                let ecdh = self.hybrid_x25519.diffie_hellman(&PublicKey::from(peer));
                let mut out = ss.to_vec();
                out.extend_from_slice(ecdh.as_bytes());
                Ok(out)
            }
            other => bail!("server picked unsupported key exchange group 0x{other:04x}"),
        }
    }
}

/// Runs a REALITY handshake over `tcp` and returns the decrypted stream.
pub async fn connect_reality(
    tcp: TcpStream,
    cfg: &RealityClientConfig,
) -> Result<tokio::io::DuplexStream> {
    let (tcp, read_key, write_key) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(tcp, cfg))
        .await
        .map_err(|_| anyhow!("REALITY handshake timed out"))??;
    Ok(spawn_record_pump(tcp, read_key, write_key))
}

async fn handshake(
    mut tcp: TcpStream,
    cfg: &RealityClientConfig,
) -> Result<(TcpStream, RecordKey, RecordKey)> {
    let keys = ClientKeys::generate();
    let x_pub = PublicKey::from(&keys.x25519);
    let mut ch = build_client_hello(&cfg.server_name, x_pub.as_bytes(), &keys.hybrid_share());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let auth_key = seal_reality_client_hello(
        &mut ch,
        &cfg.server_public_key,
        &keys.x25519.to_bytes(),
        REALITY_CLIENT_VERSION,
        now,
        &cfg.short_id,
    )?;

    let mut rec = Vec::with_capacity(5 + ch.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
    rec.extend_from_slice(&ch);
    tcp.write_all(&rec).await?;

    // ServerHello (may span records in theory; in practice it is one record).
    let mut plain_hs = Vec::new();
    let sh_msg = loop {
        let (hdr, body) = read_record(&mut tcp).await?;
        match hdr[0] {
            0x16 => plain_hs.extend_from_slice(&body),
            0x15 => bail!(
                "REALITY server sent an alert instead of ServerHello (authentication refused?)"
            ),
            other => bail!("unexpected record type 0x{other:02x} before ServerHello"),
        }
        if plain_hs.len() >= 4 {
            let len = u32::from_be_bytes([0, plain_hs[1], plain_hs[2], plain_hs[3]]) as usize;
            if plain_hs.len() >= 4 + len {
                let msg = plain_hs[..4 + len].to_vec();
                if plain_hs.len() > 4 + len {
                    bail!("unexpected data after ServerHello");
                }
                break msg;
            }
        }
    };
    let sh = parse_server_hello(&sh_msg)?;
    let suite = Suite::by_id(sh.suite_id).ok_or_else(|| {
        anyhow!(
            "server picked unsupported cipher suite 0x{:04x}",
            sh.suite_id
        )
    })?;
    let shared = keys.shared_secret(sh.group, &sh.share)?;

    let hl = suite.hash_len();
    let zeros = vec![0u8; hl];
    let empty_hash = suite.transcript_hash(b"");
    let early = suite.extract(&zeros, &zeros);
    let derived = suite.expand_label(&early, b"derived", &empty_hash, hl);
    let hs_secret = suite.extract(&derived, &shared);

    let mut transcript = Vec::with_capacity(ch.len() + sh_msg.len() + 2048);
    transcript.extend_from_slice(&ch);
    transcript.extend_from_slice(&sh_msg);
    let th = suite.transcript_hash(&transcript);
    let c_hs = suite.expand_label(&hs_secret, b"c hs traffic", &th, hl);
    let s_hs = suite.expand_label(&hs_secret, b"s hs traffic", &th, hl);
    let mut s_hs_key = suite.traffic_keys(&s_hs)?;
    let mut c_hs_key = suite.traffic_keys(&c_hs)?;

    // Encrypted flight: EncryptedExtensions, Certificate, CertificateVerify, Finished, in order.
    #[derive(PartialEq, PartialOrd)]
    enum Stage {
        EncryptedExtensions,
        Certificate,
        CertificateVerify,
        Finished,
        Done,
    }
    let mut stage = Stage::EncryptedExtensions;
    let mut cert_key = [0u8; 32];
    let mut buf: Vec<u8> = Vec::new();
    while stage != Stage::Done {
        let (hdr, mut body) = read_record(&mut tcp).await?;
        match hdr[0] {
            0x14 => continue, // middlebox-compat ChangeCipherSpec
            0x17 => {}
            0x15 => bail!("REALITY server sent a plaintext alert during the handshake"),
            other => bail!("unexpected record type 0x{other:02x} during REALITY handshake"),
        }
        let (ty, plain) = s_hs_key.open(&hdr, &mut body).context(
            "REALITY handshake record did not decrypt (not a REALITY server, or wrong publicKey)",
        )?;
        if ty != 0x16 {
            bail!("unexpected content type 0x{ty:02x} in REALITY handshake");
        }
        buf.extend_from_slice(&plain);

        while buf.len() >= 4 {
            let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
            if buf.len() < 4 + len {
                break;
            }
            let msg: Vec<u8> = buf.drain(..4 + len).collect();
            match (msg[0], &stage) {
                (0x08, Stage::EncryptedExtensions) => stage = Stage::Certificate,
                (0x0d, _) => bail!("REALITY server requested a client certificate"),
                (0x0b, Stage::Certificate) => {
                    cert_key = verify_reality_certificate(&msg, &auth_key)?;
                    stage = Stage::CertificateVerify;
                }
                (0x0f, Stage::CertificateVerify) => {
                    verify_certificate_verify(
                        &msg,
                        &cert_key,
                        &suite.transcript_hash(&transcript),
                    )?;
                    stage = Stage::Finished;
                }
                (0x14, Stage::Finished) => {
                    let fin_key = suite.expand_label(&s_hs, b"finished", b"", hl);
                    let th = suite.transcript_hash(&transcript);
                    hmac::verify(&hmac::Key::new(suite.hmac, &fin_key), &th, &msg[4..])
                        .map_err(|_| anyhow!("REALITY server Finished is invalid"))?;
                    stage = Stage::Done;
                }
                (t, _) => bail!("unexpected handshake message type {t} in REALITY handshake"),
            }
            transcript.extend_from_slice(&msg);
            if stage == Stage::Done && !buf.is_empty() {
                bail!("unexpected handshake data after server Finished");
            }
        }
    }

    let th_sf = suite.transcript_hash(&transcript);
    let derived = suite.expand_label(&hs_secret, b"derived", &empty_hash, hl);
    let master = suite.extract(&derived, &zeros);
    let c_ap = suite.expand_label(&master, b"c ap traffic", &th_sf, hl);
    let s_ap = suite.expand_label(&master, b"s ap traffic", &th_sf, hl);

    let c_fin_key = suite.expand_label(&c_hs, b"finished", b"", hl);
    let verify_data = hmac::sign(&hmac::Key::new(suite.hmac, &c_fin_key), &th_sf);
    let mut fin = vec![0x14, 0x00, 0x00, verify_data.as_ref().len() as u8];
    fin.extend_from_slice(verify_data.as_ref());
    let mut out = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01]; // ChangeCipherSpec, as Chrome sends
    out.extend_from_slice(&c_hs_key.seal(0x16, &fin)?);
    tcp.write_all(&out).await?;

    Ok((tcp, suite.traffic_keys(&s_ap)?, suite.traffic_keys(&c_ap)?))
}

/// Checks the REALITY certificate (Ed25519 key, HMAC-SHA512 "signature") and returns its key.
fn verify_reality_certificate(msg: &[u8], auth_key: &[u8; 32]) -> Result<[u8; 32]> {
    let fail = || anyhow!("truncated REALITY Certificate message");
    let ctx_len = *msg.get(4).ok_or_else(fail)? as usize;
    let list = 5 + ctx_len;
    let b = |i: usize| msg.get(i).copied().ok_or_else(fail);
    let cert_len = u32::from_be_bytes([0, b(list + 3)?, b(list + 4)?, b(list + 5)?]) as usize;
    let der = msg.get(list + 6..list + 6 + cert_len).ok_or_else(fail)?;
    let (pub_key, sig) = extract_ed25519_pub_and_sig_from_der(der).ok_or_else(|| {
        anyhow!("server certificate is not a REALITY certificate (not a REALITY server, wrong publicKey or shortId)")
    })?;
    let expected = compute_reality_cert_hmac(auth_key, &pub_key);
    let diff = expected
        .iter()
        .zip(sig.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        bail!("REALITY certificate does not match the auth key (wrong publicKey or shortId)");
    }
    Ok(pub_key)
}

fn verify_certificate_verify(
    msg: &[u8],
    cert_key: &[u8; 32],
    transcript_hash: &[u8],
) -> Result<()> {
    if msg.len() < 8 {
        bail!("truncated CertificateVerify");
    }
    let scheme = u16::from_be_bytes([msg[4], msg[5]]);
    if scheme != 0x0807 {
        bail!("unexpected REALITY CertificateVerify scheme 0x{scheme:04x}");
    }
    let sig_len = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let sig = msg
        .get(8..8 + sig_len)
        .ok_or_else(|| anyhow!("truncated CertificateVerify signature"))?;
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    content.extend_from_slice(transcript_hash);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, cert_key)
        .verify(&content, sig)
        .map_err(|_| anyhow!("REALITY CertificateVerify signature is invalid"))
}

struct Writer {
    tcp: tokio::io::WriteHalf<TcpStream>,
    key: RecordKey,
}

/// Bridges the TLS records on `tcp` to a plain in-memory stream.
fn spawn_record_pump(
    tcp: TcpStream,
    mut read_key: RecordKey,
    write_key: RecordKey,
) -> tokio::io::DuplexStream {
    let (app, bridge) = tokio::io::duplex(65536);
    let (mut tcp_r, tcp_w) = tokio::io::split(tcp);
    let (mut br_r, mut br_w) = tokio::io::split(bridge);
    let writer = std::sync::Arc::new(Mutex::new(Writer {
        tcp: tcp_w,
        key: write_key,
    }));

    let up_writer = writer.clone();
    let uplink = async move {
        let mut buf = vec![0u8; MAX_RECORD];
        loop {
            let n: usize = br_r.read(&mut buf).await.unwrap_or_default();
            let mut w = up_writer.lock().await;
            if n == 0 {
                if let Ok(rec) = w.key.seal(0x15, &[0x01, 0x00]) {
                    let _ = w.tcp.write_all(&rec).await;
                }
                let _ = w.tcp.shutdown().await;
                return;
            }
            let Ok(rec) = w.key.seal(0x17, &buf[..n]) else {
                return;
            };
            if w.tcp.write_all(&rec).await.is_err() {
                return;
            }
        }
    };

    let downlink = async move {
        let mut hs_buf: Vec<u8> = Vec::new();
        'records: loop {
            let mut hdr = [0u8; 5];
            if tcp_r.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if len > MAX_RECORD + 256 {
                break;
            }
            let mut body = vec![0u8; len];
            if tcp_r.read_exact(&mut body).await.is_err() {
                break;
            }
            match hdr[0] {
                0x17 => {}
                0x14 => continue,
                _ => break,
            }
            let Ok((ty, plain)) = read_key.open(&hdr, &mut body) else {
                tracing::debug!("REALITY record failed to decrypt; closing");
                break;
            };
            match ty {
                0x17 => {
                    if br_w.write_all(&plain).await.is_err() {
                        break;
                    }
                }
                0x16 => {
                    hs_buf.extend_from_slice(&plain);
                    while hs_buf.len() >= 4 {
                        let mlen =
                            u32::from_be_bytes([0, hs_buf[1], hs_buf[2], hs_buf[3]]) as usize;
                        if hs_buf.len() < 4 + mlen {
                            break;
                        }
                        let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
                        match msg[0] {
                            0x04 => {} // NewSessionTicket: no resumption
                            0x18 => {
                                // KeyUpdate: rotate our read key; answer if asked.
                                if read_key.update().is_err() {
                                    break 'records;
                                }
                                if msg.get(4) == Some(&1) {
                                    let mut w = writer.lock().await;
                                    let Ok(rec) = w.key.seal(0x16, &[0x18, 0, 0, 1, 0]) else {
                                        break 'records;
                                    };
                                    if w.tcp.write_all(&rec).await.is_err()
                                        || w.key.update().is_err()
                                    {
                                        break 'records;
                                    }
                                }
                            }
                            _ => break 'records,
                        }
                    }
                }
                _ => break, // alert (close_notify or error)
            }
        }
        let _ = br_w.shutdown().await;
    };

    tokio::spawn(async move {
        tokio::join!(uplink, downlink);
    });
    app
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_extensions(ch: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let body = &ch[4..];
        let mut p = 2 + 32;
        p += 1 + body[p] as usize;
        let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2 + cs_len;
        p += 1 + body[p] as usize;
        let ext_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2;
        let exts = &body[p..p + ext_len];
        assert_eq!(p + ext_len, body.len());
        let mut out = Vec::new();
        let mut q = 0;
        while q < exts.len() {
            let ty = u16::from_be_bytes([exts[q], exts[q + 1]]);
            let len = u16::from_be_bytes([exts[q + 2], exts[q + 3]]) as usize;
            out.push((ty, exts[q + 4..q + 4 + len].to_vec()));
            q += 4 + len;
        }
        out
    }

    #[test]
    fn client_hello_has_hybrid_share_before_x25519() {
        let keys = ClientKeys::generate();
        let x_pub = PublicKey::from(&keys.x25519);
        let ch = build_client_hello("www.example.com", x_pub.as_bytes(), &keys.hybrid_share());
        assert_eq!(ch[0], 0x01);
        assert_eq!(ch[38], 32, "32-byte session id for the REALITY token");
        let exts = parse_extensions(&ch);
        let is_grease = |t: u16| t & 0x0f0f == 0x0a0a;
        assert!(is_grease(exts[0].0) && is_grease(exts.last().unwrap().0));

        let ks = &exts.iter().find(|(t, _)| *t == 0x0033).unwrap().1;
        let mut groups = Vec::new();
        let mut p = 2;
        while p < ks.len() {
            let g = u16::from_be_bytes([ks[p], ks[p + 1]]);
            let l = u16::from_be_bytes([ks[p + 2], ks[p + 3]]) as usize;
            groups.push((g, l));
            p += 4 + l;
        }
        assert!(is_grease(groups[0].0));
        assert_eq!(groups[1], (GROUP_X25519_MLKEM768, MLKEM768_EK_LEN + 32));
        assert_eq!(groups[2], (GROUP_X25519, 32));
        assert_eq!(&ks[ks.len() - 32..], x_pub.as_bytes());

        let sni = &exts.iter().find(|(t, _)| *t == 0x0000).unwrap().1;
        assert!(sni.ends_with(b"www.example.com"));
        for t in [
            0x0017, 0x002b, 0x000d, 0x0010, 0x001b, 0x44cd, 0xca34, 0xfe0d, 0x0023,
        ] {
            assert!(
                exts.iter().any(|(e, _)| *e == t),
                "missing extension {t:04x}"
            );
        }
    }

    #[test]
    fn hybrid_shared_secret_matches_encapsulation() {
        let keys = ClientKeys::generate();
        let share = keys.hybrid_share();
        let ek =
            ml_kem::ml_kem_768::EncapsulationKey::new(share[..MLKEM768_EK_LEN].try_into().unwrap())
                .unwrap();
        let (ct, ss) = ek.encapsulate_deterministic(&[9u8; 32].into());
        let server_x = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let client_hybrid_pub: [u8; 32] = share[MLKEM768_EK_LEN..].try_into().unwrap();
        let ecdh = server_x.diffie_hellman(&PublicKey::from(client_hybrid_pub));
        let mut server_share = ct.to_vec();
        server_share.extend_from_slice(PublicKey::from(&server_x).as_bytes());

        let got = keys
            .shared_secret(GROUP_X25519_MLKEM768, &server_share)
            .unwrap();
        let mut want = ss.to_vec();
        want.extend_from_slice(ecdh.as_bytes());
        assert_eq!(got, want);
    }

    /// Full handshake + data in both directions against oxray's REALITY server, once per
    /// TLS 1.3 suite (the server side copies whatever the dest site picks, so all must work).
    #[tokio::test]
    async fn handshake_and_data_with_every_tls13_suite() {
        use crate::config::{FallbackDest, RealitySettings};
        use crate::transport::reality::{
            generate_x25519_keypair, RealityAcceptOutcome, RealityAcceptor,
        };
        use rustls::crypto::ring::cipher_suite as cs;

        for suite in [
            cs::TLS13_AES_128_GCM_SHA256,
            cs::TLS13_AES_256_GCM_SHA384,
            cs::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let (priv_b64, pub_b64) = generate_x25519_keypair();
            let settings = RealitySettings {
                dest: Some(FallbackDest::Port(9)),
                server_names: vec!["r.example".into()],
                private_key: priv_b64,
                short_ids: vec!["ab12".into()],
                max_time_diff: 60_000,
                ..Default::default()
            };
            let acceptor = RealityAcceptor::from_settings(&settings)
                .unwrap()
                .with_cipher_suite(suite);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (tcp, peer) = listener.accept().await.unwrap();
                match acceptor.accept(tcp, peer, addr).await.unwrap() {
                    RealityAcceptOutcome::Authenticated { mut stream, .. } => {
                        let mut buf = vec![0u8; 32768];
                        loop {
                            let n = stream.read(&mut buf).await.unwrap_or(0);
                            if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                    RealityAcceptOutcome::MirroredToDest => panic!("client was not authenticated"),
                }
            });

            let client_settings = RealitySettings {
                server_name: Some("r.example".into()),
                public_key: Some(pub_b64),
                short_id: Some("ab12".into()),
                ..Default::default()
            };
            let cfg = RealityClientConfig::from_settings("unused", &client_settings).unwrap();
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut stream = connect_reality(tcp, &cfg)
                .await
                .unwrap_or_else(|e| panic!("{:?}: {e:#}", suite.suite()));
            let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
            let (mut r, mut w) = tokio::io::split(&mut stream);
            let send = async {
                w.write_all(&payload).await.unwrap();
            };
            let mut echoed = vec![0u8; payload.len()];
            let recv = async {
                r.read_exact(&mut echoed).await.unwrap();
            };
            tokio::join!(send, recv);
            assert_eq!(echoed, payload, "{:?}", suite.suite());
        }
    }
}
