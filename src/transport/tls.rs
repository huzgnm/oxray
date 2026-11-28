use std::fs::File;
use std::io::{BufReader, Cursor};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, SupportedProtocolVersion};
use tokio_rustls::TlsAcceptor;

use crate::config::{TlsCertificateConfig, TlsSettings};

/// Installs the `ring` crypto provider for rustls once per process.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Builds a `tokio_rustls::TlsAcceptor` from Xray-compatible `tlsSettings`.
pub fn build_tls_acceptor(settings: &TlsSettings) -> Result<TlsAcceptor> {
    ensure_crypto_provider();

    let cert_cfg = select_certificate(settings)?;
    let (certs, key) = load_cert_and_key(cert_cfg)?;

    let versions = resolve_protocol_versions(
        settings.min_version.as_deref(),
        settings.max_version.as_deref(),
    )?;

    let mut server_config = ServerConfig::builder_with_protocol_versions(&versions)
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to initialize rustls ServerConfig with certificate/key")?;

    if !settings.alpn.is_empty() {
        server_config.alpn_protocols = settings
            .alpn
            .iter()
            .map(|proto| proto.as_bytes().to_vec())
            .collect();
    }

    if settings.certificates.len() > 1 {
        tracing::warn!(
            count = settings.certificates.len(),
            "multiple TLS certificates configured; currently using the primary encipherment certificate"
        );
    }

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

fn select_certificate(settings: &TlsSettings) -> Result<&TlsCertificateConfig> {
    if settings.certificates.is_empty() {
        bail!("tlsSettings.certificates must contain at least one certificate");
    }

    // Prefer a certificate whose usage is "encipherment" (or unspecified, which defaults to encipherment in Xray)
    let selected = settings
        .certificates
        .iter()
        .find(|c| {
            c.usage
                .as_deref()
                .map(|u| u.eq_ignore_ascii_case("encipherment"))
                .unwrap_or(true)
        })
        .unwrap_or(&settings.certificates[0]);

    Ok(selected)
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
