//! Zero-protoc reader (and test encoder) for standard V2Ray / Xray binary protobuf
//! `geoip.dat` (`GeoIPList`) and `geosite.dat` (`GeoSiteList`) asset files.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

/// A single domain rule entry loaded from `geosite.dat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoSiteDomain {
    Plain(String),
    Regex(String),
    Domain(String),
    Full(String),
}

/// Resolves an asset file path (`geoip.dat`, `geosite.dat`, or custom file) using
/// Xray's lookup order: explicit path -> `XRAY_LOCATION_ASSET` -> executable dir -> cwd.
pub fn resolve_asset_path(filename: &str) -> Option<PathBuf> {
    let direct = Path::new(filename);
    if direct.is_file() {
        return Some(direct.to_path_buf());
    }
    if let Ok(asset_dir) = std::env::var("XRAY_LOCATION_ASSET") {
        let p = Path::new(&asset_dir).join(filename);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(filename);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Loads all CIDRs matching `country_code` (case-insensitive) from a `geoip.dat` file.
pub fn load_geoip_cidrs(path: &Path, country_code: &str) -> Result<Vec<String>> {
    let data = fs::read(path)
        .with_context(|| format!("failed to read geoip file '{}'", path.display()))?;
    parse_geoip_list(&data, country_code)
}

/// Loads all domains matching `category` (and optional `@attr` filter) from a `geosite.dat` file.
pub fn load_geosite_domains(
    path: &Path,
    category: &str,
    required_attr: Option<&str>,
) -> Result<Vec<GeoSiteDomain>> {
    let data = fs::read(path)
        .with_context(|| format!("failed to read geosite file '{}'", path.display()))?;
    parse_geosite_list(&data, category, required_attr)
}

/// Parses a `GeoIPList` protobuf payload and extracts CIDRs for `target_code`.
pub fn parse_geoip_list(mut buf: &[u8], target_code: &str) -> Result<Vec<String>> {
    while !buf.is_empty() {
        let (field, wire, rest) = read_tag(buf)?;
        buf = rest;
        match wire {
            2 => {
                let (slice, rest) = read_bytes(buf)?;
                buf = rest;
                if field == 1 {
                    if let Some(cidrs) = parse_geoip_entry(slice, target_code)? {
                        return Ok(cidrs);
                    }
                }
            }
            _ => buf = skip_field(buf, wire)?,
        }
    }
    bail!("country code '{target_code}' not found in geoip.dat")
}

fn parse_geoip_entry(mut buf: &[u8], target_code: &str) -> Result<Option<Vec<String>>> {
    let mut code = String::new();
    let mut raw_cidrs = Vec::new();
    while !buf.is_empty() {
        let (field, wire, rest) = read_tag(buf)?;
        buf = rest;
        match (field, wire) {
            (1, 2) => {
                let (s, rest) = read_bytes(buf)?;
                buf = rest;
                code = String::from_utf8_lossy(s).into_owned();
            }
            (2, 2) => {
                let (s, rest) = read_bytes(buf)?;
                buf = rest;
                raw_cidrs.push(s);
            }
            (_, w) => buf = skip_field(buf, w)?,
        }
    }

    if !code.eq_ignore_ascii_case(target_code) {
        return Ok(None);
    }

    let mut cidrs = Vec::with_capacity(raw_cidrs.len());
    for cbuf in raw_cidrs {
        if let Some(cidr_str) = parse_cidr(cbuf)? {
            cidrs.push(cidr_str);
        }
    }
    Ok(Some(cidrs))
}

fn parse_cidr(mut buf: &[u8]) -> Result<Option<String>> {
    let mut ip_bytes: &[u8] = &[];
    let mut prefix: u32 = 0;
    while !buf.is_empty() {
        let (field, wire, rest) = read_tag(buf)?;
        buf = rest;
        match (field, wire) {
            (1, 2) => {
                let (s, rest) = read_bytes(buf)?;
                buf = rest;
                ip_bytes = s;
            }
            (2, 0) => {
                let (v, rest) = read_varint(buf)?;
                buf = rest;
                prefix = v as u32;
            }
            (_, w) => buf = skip_field(buf, w)?,
        }
    }
    let ip: IpAddr = match ip_bytes.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(ip_bytes).unwrap())),
        16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(ip_bytes).unwrap())),
        _ => return Ok(None),
    };
    Ok(Some(format!("{ip}/{prefix}")))
}

/// Parses a `GeoSiteList` protobuf payload and extracts domains for `target_code` (and optional `@attr`).
pub fn parse_geosite_list(
    mut buf: &[u8],
    target_code: &str,
    required_attr: Option<&str>,
) -> Result<Vec<GeoSiteDomain>> {
    while !buf.is_empty() {
        let (field, wire, rest) = read_tag(buf)?;
        buf = rest;
        match wire {
            2 => {
                let (slice, rest) = read_bytes(buf)?;
                buf = rest;
                if field == 1 {
                    if let Some(domains) = parse_geosite_entry(slice, target_code, required_attr)? {
                        return Ok(domains);
                    }
                }
            }
            _ => buf = skip_field(buf, wire)?,
        }
    }
    bail!("category '{target_code}' not found in geosite.dat")
}

fn parse_geosite_entry(
    mut buf: &[u8],
    target_code: &str,
    required_attr: Option<&str>,
) -> Result<Option<Vec<GeoSiteDomain>>> {
    let mut code = String::new();
    let mut raw_domains = Vec::new();
    while !buf.is_empty() {
        let (field, wire, rest) = read_tag(buf)?;
        buf = rest;
        match (field, wire) {
            (1, 2) => {
                let (s, rest) = read_bytes(buf)?;
                buf = rest;
                code = String::from_utf8_lossy(s).into_owned();
            }
            (2, 2) => {
                let (s, rest) = read_bytes(buf)?;
                buf = rest;
                raw_domains.push(s);
            }
            (_, w) => buf = skip_field(buf, w)?,
        }
    }

    if !code.eq_ignore_ascii_case(target_code) {
        return Ok(None);
    }

    let mut out = Vec::with_capacity(raw_domains.len());
    for dbuf in raw_domains {
        if let Some(dom) = parse_domain_msg(dbuf, required_attr)? {
            out.push(dom);
        }
    }
    Ok(Some(out))
}

fn parse_domain_msg(mut buf: &[u8], required_attr: Option<&str>) -> Result<Option<GeoSiteDomain>> {
    let mut dtype: u64 = 0; // Plain = 0, Regex = 1, Domain = 2, Full = 3
    let mut value = String::new();
    let mut attrs = Vec::new();

    while !buf.is_empty() {
        let (field, wire, rest) = read_tag(buf)?;
        buf = rest;
        match (field, wire) {
            (1, 0) => {
                let (v, rest) = read_varint(buf)?;
                buf = rest;
                dtype = v;
            }
            (2, 2) => {
                let (s, rest) = read_bytes(buf)?;
                buf = rest;
                value = String::from_utf8_lossy(s).into_owned();
            }
            (3, 2) => {
                let (s, rest) = read_bytes(buf)?;
                buf = rest;
                if let Some(k) = parse_attr_key(s)? {
                    attrs.push(k);
                }
            }
            (_, w) => buf = skip_field(buf, w)?,
        }
    }

    if let Some(req) = required_attr {
        if !attrs.iter().any(|a| a.eq_ignore_ascii_case(req)) {
            return Ok(None);
        }
    }
    if value.is_empty() {
        return Ok(None);
    }

    let domain = match dtype {
        0 => GeoSiteDomain::Plain(value),
        1 => GeoSiteDomain::Regex(value),
        2 => GeoSiteDomain::Domain(value),
        3 => GeoSiteDomain::Full(value),
        _ => return Ok(None),
    };
    Ok(Some(domain))
}

fn parse_attr_key(mut buf: &[u8]) -> Result<Option<String>> {
    let mut key = None;
    while !buf.is_empty() {
        let (field, wire, rest) = read_tag(buf)?;
        buf = rest;
        match (field, wire) {
            (1, 2) => {
                let (s, rest) = read_bytes(buf)?;
                buf = rest;
                key = Some(String::from_utf8_lossy(s).into_owned());
            }
            (_, w) => buf = skip_field(buf, w)?,
        }
    }
    Ok(key)
}

// --- Minimal protobuf wire helpers ---

fn read_tag(buf: &[u8]) -> Result<(u32, u8, &[u8])> {
    let (v, rest) = read_varint(buf)?;
    Ok(((v >> 3) as u32, (v & 0x07) as u8, rest))
}

fn read_varint(buf: &[u8]) -> Result<(u64, &[u8])> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok((val, &buf[idx + 1..]));
        }
        shift += 7;
        if shift >= 64 {
            bail!("protobuf varint overflow");
        }
    }
    Err(anyhow!("truncated protobuf varint"))
}

fn read_bytes(buf: &[u8]) -> Result<(&[u8], &[u8])> {
    let (len, rest) = read_varint(buf)?;
    let len = len as usize;
    if rest.len() < len {
        bail!("truncated protobuf length-delimited field");
    }
    Ok((&rest[..len], &rest[len..]))
}

fn skip_field(buf: &[u8], wire: u8) -> Result<&[u8]> {
    match wire {
        0 => Ok(read_varint(buf)?.1),
        1 => buf
            .get(8..)
            .ok_or_else(|| anyhow!("truncated 64-bit protobuf field")),
        2 => Ok(read_bytes(buf)?.1),
        5 => buf
            .get(4..)
            .ok_or_else(|| anyhow!("truncated 32-bit protobuf field")),
        other => bail!("unsupported protobuf wire type {other}"),
    }
}

// --- Protobuf encoders for unit & integration tests ---

pub fn encode_geoip_list_for_test(entries: &[(&str, &[(IpAddr, u32)])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, cidrs) in entries {
        let mut entry = Vec::new();
        pb_bytes(1, code.as_bytes(), &mut entry);
        for (ip, prefix) in *cidrs {
            let mut c = Vec::new();
            match ip {
                IpAddr::V4(v4) => pb_bytes(1, &v4.octets(), &mut c),
                IpAddr::V6(v6) => pb_bytes(1, &v6.octets(), &mut c),
            }
            pb_varint_field(2, *prefix as u64, &mut c);
            pb_bytes(2, &c, &mut entry);
        }
        pb_bytes(1, &entry, &mut out);
    }
    out
}

pub type GeoSiteTestEntry<'a> = (&'a str, &'a [(GeoSiteDomain, &'a [&'a str])]);

pub fn encode_geosite_list_for_test(entries: &[GeoSiteTestEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, domains) in entries {
        let mut entry = Vec::new();
        pb_bytes(1, code.as_bytes(), &mut entry);
        for (dom, attrs) in *domains {
            let mut d = Vec::new();
            let (dtype, val) = match dom {
                GeoSiteDomain::Plain(v) => (0u64, v.as_str()),
                GeoSiteDomain::Regex(v) => (1u64, v.as_str()),
                GeoSiteDomain::Domain(v) => (2u64, v.as_str()),
                GeoSiteDomain::Full(v) => (3u64, v.as_str()),
            };
            if dtype != 0 {
                pb_varint_field(1, dtype, &mut d);
            }
            pb_bytes(2, val.as_bytes(), &mut d);
            for a in *attrs {
                let mut attr_msg = Vec::new();
                pb_bytes(1, a.as_bytes(), &mut attr_msg);
                pb_varint_field(2, 1, &mut attr_msg);
                pb_bytes(3, &attr_msg, &mut d);
            }
            pb_bytes(2, &d, &mut entry);
        }
        pb_bytes(1, &entry, &mut out);
    }
    out
}

fn pb_bytes(field: u32, data: &[u8], out: &mut Vec<u8>) {
    pb_varint(((field as u64) << 3) | 2, out);
    pb_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn pb_varint_field(field: u32, val: u64, out: &mut Vec<u8>) {
    pb_varint((field as u64) << 3, out);
    pb_varint(val, out);
}

fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_geoip_and_geosite_protobuf_binary() {
        let geoip_bin = encode_geoip_list_for_test(&[(
            "VN",
            &[
                (IpAddr::V4(Ipv4Addr::new(14, 160, 0, 0)), 11),
                (IpAddr::V6("2402:800::".parse().unwrap()), 32),
            ],
        )]);
        let cidrs = parse_geoip_list(&geoip_bin, "vn").unwrap();
        assert_eq!(cidrs, vec!["14.160.0.0/11", "2402:800::/32"]);

        let geosite_bin = encode_geosite_list_for_test(&[(
            "OPENAI",
            &[
                (GeoSiteDomain::Domain("openai.com".into()), &["ai"]),
                (GeoSiteDomain::Full("chatgpt.com".into()), &[]),
            ],
        )]);
        let all = parse_geosite_list(&geosite_bin, "openai", None).unwrap();
        assert_eq!(all.len(), 2);
        let filtered = parse_geosite_list(&geosite_bin, "openai", Some("ai")).unwrap();
        assert_eq!(filtered, vec![GeoSiteDomain::Domain("openai.com".into())]);
    }
}
