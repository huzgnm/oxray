//! Built-in Xray-compatible DNS resolver supporting static `hosts`, domain-scoped split-DNS,
//! UDP DNS (RFC 1035), DNS-over-TLS (DoT RFC 7858), DNS-over-HTTPS (DoH RFC 8484), and TTL cache.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::Rng;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

use crate::config::{DnsConfig, DnsServerSpec, HostSpec};
use crate::transport::tls::ensure_crypto_provider;

const DNS_UDP_TIMEOUT: Duration = Duration::from_secs(3);
const MIN_CACHE_TTL: Duration = Duration::from_secs(10);
const MAX_CACHE_TTL: Duration = Duration::from_secs(3600);

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsQueryStrategy {
    UseIp,
    UseIpV4,
    UseIpV6,
}

#[derive(Debug, Clone)]
enum UpstreamTransport {
    Localhost,
    Udp(SocketAddr),
    Dot {
        host: String,
        port: u16,
    },
    Doh {
        host: String,
        port: u16,
        path: String,
    },
}

#[derive(Debug, Clone)]
enum DnsDomainFilter {
    Full(String),
    Suffix(String),
    Keyword(String),
}

impl DnsDomainFilter {
    fn parse(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("full:") {
            Self::Full(rest.to_string())
        } else if let Some(rest) = lower.strip_prefix("domain:") {
            Self::Suffix(rest.to_string())
        } else if let Some(rest) = lower.strip_prefix("keyword:") {
            Self::Keyword(rest.to_string())
        } else {
            Self::Suffix(lower)
        }
    }

    fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Full(d) => domain == d,
            Self::Suffix(d) => {
                domain == d
                    || (domain.ends_with(d)
                        && domain.as_bytes().get(domain.len() - d.len() - 1) == Some(&b'.'))
            }
            Self::Keyword(k) => domain.contains(k),
        }
    }
}

#[derive(Debug, Clone)]
struct UpstreamDns {
    transport: UpstreamTransport,
    domains: Vec<DnsDomainFilter>,
}

impl UpstreamDns {
    fn matches_domain(&self, lower_domain: &str) -> bool {
        self.domains.is_empty() || self.domains.iter().any(|f| f.matches(lower_domain))
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

pub struct DnsResolver {
    hosts: HashMap<String, Vec<IpAddr>>,
    upstreams: Vec<UpstreamDns>,
    strategy: DnsQueryStrategy,
    cache: RwLock<HashMap<(String, u16), CacheEntry>>,
    tls_connector: TlsConnector,
}

impl DnsResolver {
    pub fn from_config(cfg: &DnsConfig) -> Result<Self> {
        ensure_crypto_provider();
        let mut hosts = HashMap::new();
        for (domain, spec) in &cfg.hosts {
            let ips = match spec {
                HostSpec::Single(s) => vec![s.parse::<IpAddr>()?],
                HostSpec::Multiple(list) => list
                    .iter()
                    .map(|s| s.parse::<IpAddr>())
                    .collect::<std::result::Result<Vec<_>, _>>()?,
            };
            hosts.insert(domain.trim().to_ascii_lowercase(), ips);
        }

        let mut upstreams = Vec::new();
        for srv in &cfg.servers {
            let (addr_str, port_override, raw_domains) = match srv {
                DnsServerSpec::Address(s) => (s.trim(), None, &[][..]),
                DnsServerSpec::Object {
                    address,
                    port,
                    domains,
                } => (address.trim(), *port, domains.as_slice()),
            };
            let domains: Vec<DnsDomainFilter> = raw_domains
                .iter()
                .map(|d| DnsDomainFilter::parse(d))
                .collect();

            let transport = if addr_str.eq_ignore_ascii_case("localhost") {
                UpstreamTransport::Localhost
            } else if let Some(rest) = addr_str
                .strip_prefix("https://")
                .or_else(|| addr_str.strip_prefix("https+local://"))
            {
                let (host_port, path) = match rest.split_once('/') {
                    Some((hp, p)) => (hp, format!("/{p}")),
                    None => (rest, "/dns-query".to_string()),
                };
                let (host, port) = match host_port.rsplit_once(':') {
                    Some((h, p)) if !h.contains(']') => (
                        h.to_string(),
                        port_override.unwrap_or(p.parse().unwrap_or(443)),
                    ),
                    _ => (host_port.to_string(), port_override.unwrap_or(443)),
                };
                UpstreamTransport::Doh { host, port, path }
            } else if let Some(rest) = addr_str
                .strip_prefix("tls://")
                .or_else(|| addr_str.strip_prefix("tls+local://"))
            {
                let (host, port) = match rest.rsplit_once(':') {
                    Some((h, p)) if !h.contains(']') => (
                        h.to_string(),
                        port_override.unwrap_or(p.parse().unwrap_or(853)),
                    ),
                    _ => (rest.to_string(), port_override.unwrap_or(853)),
                };
                UpstreamTransport::Dot { host, port }
            } else if let Ok(sa) = addr_str.parse::<SocketAddr>() {
                UpstreamTransport::Udp(sa)
            } else if let Ok(ip) = addr_str.parse::<IpAddr>() {
                UpstreamTransport::Udp(SocketAddr::new(ip, port_override.unwrap_or(53)))
            } else {
                bail!("unsupported DNS server address '{addr_str}'");
            };
            upstreams.push(UpstreamDns { transport, domains });
        }

        if upstreams.is_empty() {
            upstreams.push(UpstreamDns {
                transport: UpstreamTransport::Localhost,
                domains: Vec::new(),
            });
        }

        let strategy = match cfg
            .query_strategy
            .as_deref()
            .unwrap_or("UseIP")
            .to_ascii_lowercase()
            .as_str()
        {
            "useipv4" => DnsQueryStrategy::UseIpV4,
            "useipv6" => DnsQueryStrategy::UseIpV6,
            _ => DnsQueryStrategy::UseIp,
        };

        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        Ok(Self {
            hosts,
            upstreams,
            strategy,
            cache: RwLock::new(HashMap::new()),
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
        })
    }

    /// Resolves `domain` into IP addresses using static `hosts`, TTL cache, and domain-scoped upstreams.
    pub async fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>> {
        let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = lower.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        if let Some(static_ips) = self.hosts.get(&lower) {
            return Ok(self.filter_strategy(static_ips.clone()));
        }

        let qtypes: &[u16] = match self.strategy {
            DnsQueryStrategy::UseIpV4 => &[QTYPE_A],
            DnsQueryStrategy::UseIpV6 => &[QTYPE_AAAA],
            DnsQueryStrategy::UseIp => &[QTYPE_A, QTYPE_AAAA],
        };

        // Prioritize domain-specific upstreams matching `lower`, then general fallback upstreams.
        let mut ordered: Vec<&UpstreamDns> = self
            .upstreams
            .iter()
            .filter(|u| !u.domains.is_empty() && u.matches_domain(&lower))
            .collect();
        ordered.extend(self.upstreams.iter().filter(|u| u.domains.is_empty()));

        let mut all_ips = Vec::new();
        for &qtype in qtypes {
            if let Some(cached) = self.get_cached(&lower, qtype) {
                all_ips.extend(cached);
                continue;
            }
            for upstream in &ordered {
                match self
                    .query_upstream(&upstream.transport, &lower, qtype)
                    .await
                {
                    Ok((ips, ttl)) if !ips.is_empty() => {
                        self.put_cached(lower.clone(), qtype, ips.clone(), ttl);
                        all_ips.extend(ips);
                        break;
                    }
                    _ => continue,
                }
            }
        }

        let filtered = self.filter_strategy(all_ips);
        if filtered.is_empty() {
            bail!("DNS resolution returned no records for '{domain}'");
        }
        Ok(filtered)
    }

    fn filter_strategy(&self, mut ips: Vec<IpAddr>) -> Vec<IpAddr> {
        match self.strategy {
            DnsQueryStrategy::UseIpV4 => ips.retain(|ip| ip.is_ipv4()),
            DnsQueryStrategy::UseIpV6 => ips.retain(|ip| ip.is_ipv6()),
            DnsQueryStrategy::UseIp => {}
        }
        ips
    }

    fn get_cached(&self, domain: &str, qtype: u16) -> Option<Vec<IpAddr>> {
        let now = Instant::now();
        let guard = self.cache.read().ok()?;
        let entry = guard.get(&(domain.to_string(), qtype))?;
        if entry.expires_at > now {
            Some(entry.ips.clone())
        } else {
            None
        }
    }

    fn put_cached(&self, domain: String, qtype: u16, ips: Vec<IpAddr>, ttl: Duration) {
        let clamped = ttl.clamp(MIN_CACHE_TTL, MAX_CACHE_TTL);
        if let Ok(mut guard) = self.cache.write() {
            if guard.len() > 8192 {
                let now = Instant::now();
                guard.retain(|_, v| v.expires_at > now);
            }
            guard.insert(
                (domain, qtype),
                CacheEntry {
                    ips,
                    expires_at: Instant::now() + clamped,
                },
            );
        }
    }

    async fn query_upstream(
        &self,
        upstream: &UpstreamTransport,
        domain: &str,
        qtype: u16,
    ) -> Result<(Vec<IpAddr>, Duration)> {
        match upstream {
            UpstreamTransport::Localhost => {
                let addrs = tokio::net::lookup_host((domain, 0)).await?;
                let ips: Vec<IpAddr> = addrs
                    .map(|sa| sa.ip())
                    .filter(|ip| {
                        (qtype == QTYPE_A && ip.is_ipv4()) || (qtype == QTYPE_AAAA && ip.is_ipv6())
                    })
                    .collect();
                Ok((ips, Duration::from_secs(60)))
            }
            UpstreamTransport::Udp(server) => {
                let tx_id: u16 = rand::thread_rng().gen();
                let query = encode_dns_query(tx_id, domain, qtype)?;
                let bind_addr = if server.is_ipv4() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                };
                let sock = UdpSocket::bind(bind_addr).await?;
                sock.connect(*server).await?;
                sock.send(&query).await?;

                let mut resp = [0u8; 4096];
                let n = tokio::time::timeout(DNS_UDP_TIMEOUT, sock.recv(&mut resp))
                    .await
                    .map_err(|_| anyhow!("DNS UDP timeout for {server}"))??;
                decode_dns_response(&resp[..n], tx_id)
            }
            UpstreamTransport::Dot { host, port } => {
                let tx_id: u16 = rand::thread_rng().gen();
                let query = encode_dns_query(tx_id, domain, qtype)?;
                let tcp = TcpStream::connect((host.as_str(), *port)).await?;
                let sni = ServerName::try_from(host.clone())
                    .map_err(|_| anyhow!("invalid DoT SNI '{host}'"))?;
                let mut tls = self.tls_connector.connect(sni, tcp).await?;

                let mut framed = Vec::with_capacity(2 + query.len());
                framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
                framed.extend_from_slice(&query);
                tls.write_all(&framed).await?;
                tls.flush().await?;

                let mut len_buf = [0u8; 2];
                tokio::time::timeout(DNS_UDP_TIMEOUT, tls.read_exact(&mut len_buf))
                    .await
                    .map_err(|_| anyhow!("DoT timeout for {host}:{port}"))??;
                let resp_len = u16::from_be_bytes(len_buf) as usize;
                let mut resp = vec![0u8; resp_len];
                tokio::time::timeout(DNS_UDP_TIMEOUT, tls.read_exact(&mut resp))
                    .await
                    .map_err(|_| anyhow!("DoT body timeout for {host}:{port}"))??;
                decode_dns_response(&resp, tx_id)
            }
            UpstreamTransport::Doh { host, port, path } => {
                let query = encode_dns_query(0, domain, qtype)?;
                let tcp = TcpStream::connect((host.as_str(), *port)).await?;
                let sni = ServerName::try_from(host.clone())
                    .map_err(|_| anyhow!("invalid DoH SNI '{host}'"))?;
                let tls = self.tls_connector.connect(sni, tcp).await?;

                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                        .await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });

                let req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("https://{host}{path}"))
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(Full::new(Bytes::from(query)))?;

                let resp = sender.send_request(req).await?;
                if !resp.status().is_success() {
                    bail!("DoH query failed with HTTP {}", resp.status());
                }
                let body = resp.into_body().collect().await?.to_bytes();
                decode_dns_response(&body, 0)
            }
        }
    }
}

/// Encodes an RFC 1035 standard recursive DNS query packet.
pub fn encode_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label '{label}'");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0x00);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(out)
}

/// Decodes A / AAAA answer records and minimum TTL from an RFC 1035 DNS response.
pub fn decode_dns_response(buf: &[u8], expected_tx_id: u16) -> Result<(Vec<IpAddr>, Duration)> {
    if buf.len() < 12 {
        bail!("truncated DNS header");
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    if expected_tx_id != 0 && tx_id != expected_tx_id {
        bail!("DNS transaction ID mismatch");
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        pos += 4; // QTYPE + QCLASS
        if pos > buf.len() {
            bail!("truncated DNS question");
        }
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        match (rtype, rdlen) {
            (QTYPE_A, 4) => {
                let ip: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
                ips.push(IpAddr::V4(Ipv4Addr::from(ip)));
                min_ttl = min_ttl.min(ttl);
            }
            (QTYPE_AAAA, 16) => {
                let ip: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                ips.push(IpAddr::V6(Ipv6Addr::from(ip)));
                min_ttl = min_ttl.min(ttl);
            }
            _ => {}
        }
        pos += rdlen;
    }

    let ttl_dur = if min_ttl == u32::MAX {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(min_ttl as u64)
    };
    Ok((ips, ttl_dur))
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumps = 0;
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 2 > buf.len() {
                bail!("truncated DNS compression pointer");
            }
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            bail!("DNS name label loop");
        }
    }
    bail!("unterminated DNS name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_decode_rfc1035_a_record() {
        let query = encode_dns_query(0x1234, "example.com", QTYPE_A).unwrap();
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1; // ANCOUNT=1
                     // Answer: pointer to offset 12 (0xc00c), type A, class IN, TTL 120, rdlen 4, 93.184.216.34
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 93, 184, 216,
            34,
        ]);

        let (ips, ttl) = decode_dns_response(&resp, 0x1234).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert_eq!(ttl, Duration::from_secs(120));
    }
}
