use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Cursor};
use std::sync::{Arc, RwLock};

use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, SupportedProtocolVersion};
use tokio_rustls::TlsAcceptor;

use crate::config::{TlsCertificateConfig, TlsSettings};

/// Hot-reloadable wrapper around `TlsAcceptor` so `SIGHUP` (or programmatic reload)
/// refreshes certificate/key files from disk without closing listeners or dropping active sessions.
#[derive(Clone)]
pub struct ReloadableTlsAcceptor {
    settings: TlsSettings,
    current: Arc<RwLock<TlsAcceptor>>,
}

impl ReloadableTlsAcceptor {
    pub fn new(settings: TlsSettings) -> Result<Self> {
        let acceptor = build_tls_acceptor(&settings)?;
        Ok(Self {
            settings,
            current: Arc::new(RwLock::new(acceptor)),
        })
    }

    pub fn current(&self) -> TlsAcceptor {
        self.current.read().expect("TLS acceptor lock").clone()
    }

    pub fn reload(&self) -> Result<()> {
        let fresh = build_tls_acceptor(&self.settings)?;
        let mut guard = self
            .current
            .write()
            .map_err(|_| anyhow!("TLS acceptor write lock poisoned"))?;
        *guard = fresh;
        Ok(())
    }
}

/// Installs the `ring` crypto provider for rustls once per process.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Builds a `tokio_rustls::TlsAcceptor` from Xray-compatible `tlsSettings`.
/// Supports single-certificate configs as well as multi-certificate SNI selection (exact & wildcard).
pub fn build_tls_acceptor(settings: &TlsSettings) -> Result<TlsAcceptor> {
    ensure_crypto_provider();

    if settings.certificates.is_empty() {
        bail!("tlsSettings.certificates must contain at least one certificate");
    }

    let versions = resolve_protocol_versions(
        settings.min_version.as_deref(),
        settings.max_version.as_deref(),
    )?;

    let encipherment_cfgs: Vec<&TlsCertificateConfig> = settings
        .certificates
        .iter()
        .filter(|c| {
            c.usage
                .as_deref()
                .map(|u| u.eq_ignore_ascii_case("encipherment"))
                .unwrap_or(true)
        })
        .collect();

    let selected_list = if encipherment_cfgs.is_empty() {
        vec![&settings.certificates[0]]
    } else {
        encipherment_cfgs
    };

    let mut server_config = if selected_list.len() == 1 {
        let (certs, key) = load_cert_and_key(selected_list[0])?;
        ServerConfig::builder_with_protocol_versions(&versions)
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("failed to initialize rustls ServerConfig with certificate/key")?
    } else {
        let resolver = build_sni_resolver(&selected_list)?;
        ServerConfig::builder_with_protocol_versions(&versions)
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver))
    };

    if !settings.alpn.is_empty() {
        server_config.alpn_protocols = settings
            .alpn
            .iter()
            .map(|proto| proto.as_bytes().to_vec())
            .collect();
    }

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

#[derive(Debug)]
struct MultiCertSniResolver {
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: Vec<(String, Arc<CertifiedKey>)>,
    default: Arc<CertifiedKey>,
}

impl ResolvesServerCert for MultiCertSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let lower = sni.to_ascii_lowercase();
            if let Some(ck) = self.exact.get(&lower) {
                return Some(Arc::clone(ck));
            }
            for (suffix, ck) in &self.wildcards {
                if let Some(prefix) = lower.strip_suffix(suffix) {
                    if !prefix.is_empty() && !prefix.contains('.') {
                        return Some(Arc::clone(ck));
                    }
                }
            }
        }
        Some(Arc::clone(&self.default))
    }
}

fn build_sni_resolver(cfgs: &[&TlsCertificateConfig]) -> Result<MultiCertSniResolver> {
    let mut exact = HashMap::new();
    let mut wildcards = Vec::new();
    let mut default: Option<Arc<CertifiedKey>> = None;

    for cfg in cfgs {
        let (certs, key) = load_cert_and_key(cfg)?;
        let leaf_der = certs[0].as_ref().to_vec();
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|_| anyhow!("unsupported TLS private key type"))?;
        let ck = Arc::new(CertifiedKey::new(certs, signing_key));
        if default.is_none() {
            default = Some(Arc::clone(&ck));
        }
        for name in extract_dns_names_from_x509_der(&leaf_der) {
            let lower = name.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix('*') {
                wildcards.push((rest.to_string(), Arc::clone(&ck)));
            } else {
                exact.insert(lower, Arc::clone(&ck));
            }
        }
    }

    Ok(MultiCertSniResolver {
        exact,
        wildcards,
        default: default.ok_or_else(|| anyhow!("no valid TLS certificates loaded"))?,
    })
}

/// Scans an X.509 leaf DER certificate for DNS SAN entries (`2.5.29.17` -> `dNSName` tag `0x82`)
/// without requiring an external X.509 parser crate.
pub fn extract_dns_names_from_x509_der(der: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    // OID 2.5.29.17 (subjectAltName) encoded in DER: 06 03 55 1d 11
    let san_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
    if let Some(idx) = der.windows(san_oid.len()).position(|w| w == san_oid) {
        let mut pos = idx + san_oid.len();
        // Optional BOOLEAN critical flag (0x01 0x01 0xff)
        if pos + 3 <= der.len() && der[pos] == 0x01 && der[pos + 1] == 0x01 {
            pos += 3;
        }
        // OCTET STRING wrapping GeneralNames SEQUENCE
        if let Some((octet_content, _)) = read_der_tlv(der, pos, 0x04) {
            if let Some((seq_content, _)) = read_der_tlv(octet_content, 0, 0x30) {
                let mut sp = 0;
                while sp < seq_content.len() {
                    let tag = seq_content[sp];
                    if let Some((val, next)) = read_der_tlv(seq_content, sp, tag) {
                        if tag == 0x82 {
                            // dNSName [2] IMPLICIT IA5String
                            if let Ok(s) = std::str::from_utf8(val) {
                                names.push(s.to_string());
                            }
                        }
                        sp = next;
                    } else {
                        break;
                    }
                }
            }
        }
    }
    names
}

fn read_der_tlv(buf: &[u8], pos: usize, expected_tag: u8) -> Option<(&[u8], usize)> {
    if pos + 2 > buf.len() || buf[pos] != expected_tag {
        return None;
    }
    let first = buf[pos + 1];
    let (len, hdr_len) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let nbytes = (first & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 || pos + 2 + nbytes > buf.len() {
            return None;
        }
        let mut len = 0usize;
        for i in 0..nbytes {
            len = (len << 8) | (buf[pos + 2 + i] as usize);
        }
        (len, 2 + nbytes)
    };
    let start = pos + hdr_len;
    let end = start.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((&buf[start..end], end))
}

fn load_cert_and_key(
    cfg: &TlsCertificateConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs: Vec<CertificateDer<'static>> = if let Some(path) = &cfg.certificate_file {
        let file = File::open(path)
            .with_context(|| format!("failed to open TLS certificateFile '{path}'"))?;
        let mut reader = BufReader::new(file);
        rustls_pemfile::certs(&mut reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("failed to parse PEM certificates from '{path}'"))?
    } else if let Some(lines) = &cfg.certificate {
        let joined = lines.join("\n");
        let mut reader = Cursor::new(joined.as_bytes());
        rustls_pemfile::certs(&mut reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("failed to parse inline PEM certificates")?
    } else {
        bail!(
            "TLS certificate entry must specify either 'certificateFile' or inline 'certificate'"
        );
    };

    if certs.is_empty() {
        bail!("no PEM certificates found in TLS configuration");
    }

    let key: PrivateKeyDer<'static> = if let Some(path) = &cfg.key_file {
        let file =
            File::open(path).with_context(|| format!("failed to open TLS keyFile '{path}'"))?;
        let mut reader = BufReader::new(file);
        rustls_pemfile::private_key(&mut reader)
            .with_context(|| format!("failed to parse private key from '{path}'"))?
            .ok_or_else(|| anyhow!("no private key found in '{path}'"))?
    } else if let Some(lines) = &cfg.key {
        let joined = lines.join("\n");
        let mut reader = Cursor::new(joined.as_bytes());
        rustls_pemfile::private_key(&mut reader)
            .context("failed to parse inline private key")?
            .ok_or_else(|| anyhow!("no private key found in inline 'key' field"))?
    } else {
        bail!("TLS certificate entry must specify either 'keyFile' or inline 'key'");
    };

    Ok((certs, key))
}

fn resolve_protocol_versions(
    min_version: Option<&str>,
    max_version: Option<&str>,
) -> Result<Vec<&'static SupportedProtocolVersion>> {
    let min = parse_tls_version(min_version.unwrap_or("1.2"))?;
    let max = parse_tls_version(max_version.unwrap_or("1.3"))?;

    if min > max {
        bail!("invalid TLS version bounds: minVersion ({min}) > maxVersion ({max})");
    }

    let mut versions = Vec::new();
    if min <= 13 && max >= 13 {
        versions.push(&rustls::version::TLS13);
    }
    if min <= 12 && max >= 12 {
        versions.push(&rustls::version::TLS12);
    }

    if versions.is_empty() {
        bail!("no supported TLS protocol versions enabled (supported: 1.2, 1.3)");
    }

    Ok(versions)
}

fn parse_tls_version(v: &str) -> Result<u8> {
    match v.trim() {
        "1.2" | "TLS1.2" | "tls1.2" => Ok(12),
        "1.3" | "TLS1.3" | "tls1.3" => Ok(13),
        other => bail!("unsupported TLS version '{other}' (supported: 1.2, 1.3)"),
    }
}
