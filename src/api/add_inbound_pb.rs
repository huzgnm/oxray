//! Decoding of Xray's gRPC `HandlerService/AddInbound` request.
//!
//! `xray api adi` (and panels talking gRPC) send the inbound as protobuf: a `core.InboundHandlerConfig`
//! whose receiver, proxy, transport and security settings are nested `TypedMessage`s. This module
//! turns that into the same JSON inbound config the REST API and config file use, so one code path
//! validates and starts it. Settings oxray cannot honour are rejected with an error rather than
//! dropped.

use std::net::IpAddr;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};

use crate::config::InboundConfig;

enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    /// Fixed32/fixed64; no field oxray reads uses them.
    Fixed,
}

/// Iterates over the top-level fields of one protobuf message.
struct Fields<'a> {
    buf: &'a [u8],
}

fn read_varint(buf: &[u8]) -> Result<(u64, usize)> {
    let mut v = 0u64;
    for (i, b) in buf.iter().enumerate().take(10) {
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok((v, i + 1));
        }
    }
    bail!("truncated varint")
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u64, Field<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        Some(self.step())
    }
}

impl<'a> Fields<'a> {
    fn step(&mut self) -> Result<(u64, Field<'a>)> {
        let (key, n) = read_varint(self.buf)?;
        self.buf = &self.buf[n..];
        let (num, wire) = (key >> 3, key & 7);
        let field = match wire {
            0 => {
                let (v, n) = read_varint(self.buf)?;
                self.buf = &self.buf[n..];
                Field::Varint(v)
            }
            1 | 5 => {
                let len = if wire == 1 { 8 } else { 4 };
                if self.buf.len() < len {
                    bail!("truncated fixed field");
                }
                self.buf = &self.buf[len..];
                Field::Fixed
            }
            2 => {
                let (len, n) = read_varint(self.buf)?;
                let len = len as usize;
                if self.buf.len() < n + len {
                    bail!("truncated length-delimited field");
                }
                let data = &self.buf[n..n + len];
                self.buf = &self.buf[n + len..];
                Field::Bytes(data)
            }
            other => bail!("unsupported protobuf wire type {other}"),
        };
        Ok((num, field))
    }
}

fn fields(buf: &[u8]) -> Fields<'_> {
    Fields { buf }
}

fn utf8(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).context("invalid UTF-8 in string field")
}

/// `TypedMessage { string type = 1; bytes value = 2; }`
fn typed(buf: &[u8]) -> Result<(String, &[u8])> {
    let (mut ty, mut val) = (String::new(), &[][..]);
    for f in fields(buf) {
        match f? {
            (1, Field::Bytes(b)) => ty = utf8(b)?,
            (2, Field::Bytes(b)) => val = b,
            _ => {}
        }
    }
    Ok((ty, val))
}

/// Decodes `AddInboundRequest { core.InboundHandlerConfig inbound = 1; }`.
pub fn decode_add_inbound(msg: &[u8]) -> Result<InboundConfig> {
    let mut handler = None;
    for f in fields(msg) {
        if let (1, Field::Bytes(b)) = f? {
            handler = Some(b);
        }
    }
    let handler = handler.ok_or_else(|| anyhow!("AddInboundRequest has no inbound"))?;

    let mut tag = String::new();
    let mut receiver = None;
    let mut proxy = None;
    for f in fields(handler) {
        match f? {
            (1, Field::Bytes(b)) => tag = utf8(b)?,
            (2, Field::Bytes(b)) => receiver = Some(typed(b)?),
            (3, Field::Bytes(b)) => proxy = Some(typed(b)?),
            _ => {}
        }
    }
    if tag.trim().is_empty() {
        bail!("inbound tag must not be empty");
    }

    let mut inbound = Map::new();
    inbound.insert("tag".into(), json!(tag));

    let (rtype, rval) = receiver.ok_or_else(|| anyhow!("inbound has no receiverSettings"))?;
    if rtype != "xray.app.proxyman.ReceiverConfig" {
        bail!("unsupported receiver settings type '{rtype}'");
    }
    decode_receiver(rval, &mut inbound)?;

    let (ptype, pval) = proxy.ok_or_else(|| anyhow!("inbound has no proxySettings"))?;
    let (protocol, settings) = decode_proxy(&ptype, pval)?;
    inbound.insert("protocol".into(), json!(protocol));
    inbound.insert("settings".into(), settings);

    serde_json::from_value(Value::Object(inbound)).context("could not build inbound config")
}

fn decode_receiver(buf: &[u8], out: &mut Map<String, Value>) -> Result<()> {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for f in fields(buf) {
        match f? {
            (1, Field::Bytes(list)) => {
                for r in fields(list) {
                    if let (1, Field::Bytes(range)) = r? {
                        let (mut from, mut to) = (0u32, 0u32);
                        for p in fields(range) {
                            match p? {
                                (1, Field::Varint(v)) => from = v as u32,
                                (2, Field::Varint(v)) => to = v as u32,
                                _ => {}
                            }
                        }
                        ranges.push((from, to));
                    }
                }
            }
            (2, Field::Bytes(addr)) => {
                out.insert("listen".into(), json!(decode_ip_or_domain(addr)?));
            }
            (3, Field::Bytes(stream)) => {
                out.insert("streamSettings".into(), decode_stream(stream)?);
            }
            (4, Field::Varint(v)) if v != 0 => {
                bail!("receiveOriginalDestination (tproxy) is not supported")
            }
            (6, Field::Bytes(sniff)) => {
                out.insert("sniffing".into(), decode_sniffing(sniff)?);
            }
            _ => {}
        }
    }
    let port = match ranges.as_slice() {
        [] => bail!("inbound has no port"),
        [(a, b)] if a == b => json!(a),
        _ => json!(ranges
            .iter()
            .map(|(a, b)| if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            })
            .collect::<Vec<_>>()
            .join(",")),
    };
    out.insert("port".into(), port);
    Ok(())
}

fn decode_ip_or_domain(buf: &[u8]) -> Result<String> {
    for f in fields(buf) {
        match f? {
            (1, Field::Bytes(ip)) => {
                return match ip.len() {
                    4 => Ok(IpAddr::from(<[u8; 4]>::try_from(ip)?).to_string()),
                    16 => Ok(IpAddr::from(<[u8; 16]>::try_from(ip)?).to_string()),
                    n => bail!("listen address has {n} bytes"),
                };
            }
            (2, Field::Bytes(d)) => {
                let d = utf8(d)?;
                if d.parse::<IpAddr>().is_err() {
                    bail!("listen '{d}' is not an IP address (unix sockets are not supported)");
                }
                return Ok(d);
            }
            _ => {}
        }
    }
    bail!("empty listen address")
}

fn decode_sniffing(buf: &[u8]) -> Result<Value> {
    let mut enabled = false;
    let mut dest = Vec::new();
    let mut route_only = false;
    for f in fields(buf) {
        match f? {
            (1, Field::Varint(v)) => enabled = v != 0,
            (2, Field::Bytes(b)) => dest.push(utf8(b)?),
            (3 | 6, Field::Bytes(_)) => {
                bail!("sniffing domainsExcluded / ipsExcluded are not supported")
            }
            (4, Field::Varint(v)) if v != 0 => bail!("sniffing metadataOnly is not supported"),
            (5, Field::Varint(v)) => route_only = v != 0,
            _ => {}
        }
    }
    Ok(json!({ "enabled": enabled, "destOverride": dest, "routeOnly": route_only }))
}

fn decode_stream(buf: &[u8]) -> Result<Value> {
    let mut protocol = String::new();
    let mut transports: Vec<(String, String, &[u8])> = Vec::new();
    let mut security_type = String::new();
    let mut security: Vec<(String, &[u8])> = Vec::new();
    let mut sockopt = None;
    for f in fields(buf) {
        match f? {
            (5, Field::Bytes(b)) => protocol = utf8(b)?,
            (2, Field::Bytes(tc)) => {
                let mut name = String::new();
                let mut settings = (String::new(), &[][..]);
                for t in fields(tc) {
                    match t? {
                        (3, Field::Bytes(b)) => name = utf8(b)?,
                        (2, Field::Bytes(b)) => settings = typed(b)?,
                        _ => {}
                    }
                }
                transports.push((name, settings.0, settings.1));
            }
            (3, Field::Bytes(b)) => security_type = utf8(b)?,
            (4, Field::Bytes(b)) => security.push(typed(b)?),
            (6, Field::Bytes(b)) => sockopt = Some(decode_sockopt(b)?),
            (10 | 11, Field::Bytes(_)) => bail!("finalmask (udpmasks/tcpmasks) is not supported"),
            _ => {}
        }
    }
    if protocol.is_empty() {
        protocol = "tcp".into();
    }

    let mut out = Map::new();
    let settings_for = |name: &str| {
        transports
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, _, v)| *v)
    };
    match protocol.as_str() {
        "tcp" => {
            out.insert("network".into(), json!("raw"));
            if let Some(v) = settings_for("tcp") {
                let mut accept_pp = false;
                for f in fields(v) {
                    match f? {
                        (2, Field::Bytes(h)) => {
                            let (ty, _) = typed(h)?;
                            if !ty.is_empty() && !ty.ends_with("noop.Config") {
                                bail!("raw/tcp header obfuscation '{ty}' is not supported");
                            }
                        }
                        (3, Field::Varint(v)) => accept_pp = v != 0,
                        _ => {}
                    }
                }
                out.insert(
                    "rawSettings".into(),
                    json!({ "acceptProxyProtocol": accept_pp }),
                );
            }
        }
        "websocket" | "httpupgrade" => {
            let (net, key) = if protocol == "websocket" {
                ("ws", "wsSettings")
            } else {
                ("httpupgrade", "httpupgradeSettings")
            };
            out.insert("network".into(), json!(net));
            if let Some(v) = settings_for(&protocol) {
                let mut s = Map::new();
                let mut headers = Map::new();
                for f in fields(v) {
                    match f? {
                        (1, Field::Bytes(b)) => {
                            s.insert("host".into(), json!(utf8(b)?));
                        }
                        (2, Field::Bytes(b)) => {
                            s.insert("path".into(), json!(utf8(b)?));
                        }
                        (3, Field::Bytes(entry)) => {
                            let (mut k, mut val) = (String::new(), String::new());
                            for e in fields(entry) {
                                match e? {
                                    (1, Field::Bytes(b)) => k = utf8(b)?,
                                    (2, Field::Bytes(b)) => val = utf8(b)?,
                                    _ => {}
                                }
                            }
                            headers.insert(k, json!(val));
                        }
                        (4, Field::Varint(v)) => {
                            s.insert("acceptProxyProtocol".into(), json!(v != 0));
                        }
                        _ => {}
                    }
                }
                s.insert("headers".into(), Value::Object(headers));
                out.insert(key.into(), Value::Object(s));
            }
        }
        "grpc" => {
            out.insert("network".into(), json!("grpc"));
            if let Some(v) = settings_for("grpc") {
                let mut service = String::new();
                for f in fields(v) {
                    if let (2, Field::Bytes(b)) = f? {
                        service = utf8(b)?;
                    }
                }
                out.insert("grpcSettings".into(), json!({ "serviceName": service }));
            }
        }
        "splithttp" => bail!(
            "xhttp inbounds cannot be added over gRPC yet; use POST /api/v1/inbounds with the JSON config"
        ),
        other => bail!("unsupported transport '{other}'"),
    }

    if !security_type.is_empty() {
        let value = security
            .iter()
            .find(|(t, _)| *t == security_type)
            .map(|(_, v)| *v)
            .ok_or_else(|| anyhow!("security type '{security_type}' has no settings"))?;
        match security_type.as_str() {
            "xray.transport.internet.tls.Config" => {
                out.insert("security".into(), json!("tls"));
                out.insert("tlsSettings".into(), decode_tls(value)?);
            }
            "xray.transport.internet.reality.Config" => {
                out.insert("security".into(), json!("reality"));
                out.insert("realitySettings".into(), decode_reality(value)?);
            }
            other => bail!("unsupported security type '{other}'"),
        }
    }
    if let Some(s) = sockopt {
        out.insert("sockopt".into(), s);
    }
    Ok(Value::Object(out))
}

fn pem_lines(b: &[u8]) -> Result<Value> {
    Ok(json!(utf8(b)?
        .lines()
        .map(str::to_string)
        .collect::<Vec<_>>()))
}

fn decode_tls(buf: &[u8]) -> Result<Value> {
    let mut certs = Vec::new();
    let mut s = Map::new();
    let mut alpn = Vec::new();
    for f in fields(buf) {
        match f? {
            (2, Field::Bytes(c)) => {
                let mut cert = Map::new();
                for cf in fields(c) {
                    match cf? {
                        (1, Field::Bytes(b)) if !b.is_empty() => {
                            cert.insert("certificate".into(), pem_lines(b)?);
                        }
                        (2, Field::Bytes(b)) if !b.is_empty() => {
                            cert.insert("key".into(), pem_lines(b)?);
                        }
                        (3, Field::Varint(u)) if u != 0 => {
                            bail!(
                                "TLS certificate usage other than 'encipherment' is not supported"
                            )
                        }
                        (5, Field::Bytes(b)) if !b.is_empty() => {
                            cert.insert("certificateFile".into(), json!(utf8(b)?));
                        }
                        (6, Field::Bytes(b)) if !b.is_empty() => {
                            cert.insert("keyFile".into(), json!(utf8(b)?));
                        }
                        _ => {}
                    }
                }
                // `xray api adi` reads certificate files on the machine it runs on and sends
                // their contents along with the paths; the contents are what this node can use.
                if cert.contains_key("certificate") {
                    cert.remove("certificateFile");
                }
                if cert.contains_key("key") {
                    cert.remove("keyFile");
                }
                certs.push(Value::Object(cert));
            }
            (3, Field::Bytes(b)) => {
                s.insert("serverName".into(), json!(utf8(b)?));
            }
            (4, Field::Bytes(b)) => alpn.push(utf8(b)?),
            (7, Field::Bytes(b)) => {
                s.insert("minVersion".into(), json!(utf8(b)?));
            }
            (8, Field::Bytes(b)) => {
                s.insert("maxVersion".into(), json!(utf8(b)?));
            }
            (18, Field::Bytes(b)) if !b.is_empty() => bail!("TLS ECH is not supported"),
            _ => {}
        }
    }
    s.insert("certificates".into(), json!(certs));
    s.insert("alpn".into(), json!(alpn));
    Ok(Value::Object(s))
}

fn client_ver(b: &[u8]) -> String {
    b.iter().map(u8::to_string).collect::<Vec<_>>().join(".")
}

fn decode_reality(buf: &[u8]) -> Result<Value> {
    let mut s = Map::new();
    let mut names = Vec::new();
    let mut short_ids = Vec::new();
    for f in fields(buf) {
        match f? {
            (1, Field::Varint(v)) => {
                s.insert("show".into(), json!(v != 0));
            }
            (2, Field::Bytes(b)) => {
                s.insert("dest".into(), json!(utf8(b)?));
            }
            (4, Field::Varint(v)) => {
                s.insert("xver".into(), json!(v));
            }
            (5, Field::Bytes(b)) => names.push(utf8(b)?),
            (6, Field::Bytes(b)) => {
                s.insert("privateKey".into(), json!(URL_SAFE_NO_PAD.encode(b)));
            }
            (7, Field::Bytes(b)) if !b.is_empty() => {
                s.insert("minClientVer".into(), json!(client_ver(b)));
            }
            (8, Field::Bytes(b)) if !b.is_empty() => {
                s.insert("maxClientVer".into(), json!(client_ver(b)));
            }
            (9, Field::Varint(v)) => {
                s.insert("maxTimeDiff".into(), json!(v));
            }
            (10, Field::Bytes(b)) => short_ids.push(hex::encode(b)),
            (11, Field::Bytes(b)) if !b.is_empty() => {
                bail!("REALITY mldsa65Seed is not supported")
            }
            (12 | 13, Field::Bytes(b)) if !b.is_empty() => {
                bail!("REALITY limitFallbackUpload / limitFallbackDownload are not supported")
            }
            _ => {}
        }
    }
    s.insert("serverNames".into(), json!(names));
    s.insert("shortIds".into(), json!(short_ids));
    Ok(Value::Object(s))
}

fn decode_sockopt(buf: &[u8]) -> Result<Value> {
    let mut s = Map::new();
    for f in fields(buf) {
        match f? {
            (1, Field::Varint(v)) if v != 0 => {
                s.insert("mark".into(), json!(v as u32));
            }
            (2, Field::Varint(v)) if v != 0 => {
                s.insert("tcpFastOpen".into(), json!(true));
            }
            (3, Field::Varint(v)) if v != 0 => bail!("sockopt tproxy is not supported"),
            (7, Field::Varint(v)) => {
                s.insert("acceptProxyProtocol".into(), json!(v != 0));
            }
            (10, Field::Varint(v)) if v != 0 => {
                s.insert("tcpKeepAliveInterval".into(), json!(v as i32));
            }
            (11, Field::Varint(v)) if v != 0 => {
                s.insert("tcpKeepAliveIdle".into(), json!(v as i32));
            }
            (13, Field::Bytes(b)) if !b.is_empty() => {
                s.insert("interface".into(), json!(utf8(b)?));
            }
            _ => {}
        }
    }
    Ok(Value::Object(s))
}

/// `protocol.User { uint32 level = 1; string email = 2; TypedMessage account = 3; }`
struct User<'a> {
    level: u64,
    email: String,
    account_type: String,
    account: &'a [u8],
}

fn decode_user(buf: &[u8]) -> Result<User<'_>> {
    let mut u = User {
        level: 0,
        email: String::new(),
        account_type: String::new(),
        account: &[],
    };
    for f in fields(buf) {
        match f? {
            (1, Field::Varint(v)) => u.level = v,
            (2, Field::Bytes(b)) => u.email = utf8(b)?,
            (3, Field::Bytes(b)) => {
                let (t, v) = typed(b)?;
                u.account_type = t;
                u.account = v;
            }
            _ => {}
        }
    }
    Ok(u)
}

fn string_field(buf: &[u8], num: u64) -> Result<String> {
    for f in fields(buf) {
        if let (n, Field::Bytes(b)) = f? {
            if n == num {
                return utf8(b);
            }
        }
    }
    Ok(String::new())
}

fn client_base(u: &User) -> Map<String, Value> {
    let mut c = Map::new();
    c.insert("level".into(), json!(u.level));
    if !u.email.is_empty() {
        c.insert("email".into(), json!(u.email));
    }
    c
}

fn decode_fallback(buf: &[u8]) -> Result<Value> {
    let mut fb = Map::new();
    for f in fields(buf) {
        match f? {
            (1, Field::Bytes(b)) => {
                fb.insert("name".into(), json!(utf8(b)?));
            }
            (2, Field::Bytes(b)) => {
                fb.insert("alpn".into(), json!(utf8(b)?));
            }
            (3, Field::Bytes(b)) => {
                fb.insert("path".into(), json!(utf8(b)?));
            }
            (4, Field::Bytes(b)) => {
                let t = utf8(b)?;
                if !t.is_empty() && t != "tcp" {
                    bail!("fallback type '{t}' is not supported (only tcp)");
                }
            }
            (5, Field::Bytes(b)) => {
                fb.insert("dest".into(), json!(utf8(b)?));
            }
            (6, Field::Varint(v)) => {
                fb.insert("xver".into(), json!(v));
            }
            _ => {}
        }
    }
    Ok(Value::Object(fb))
}

fn network_list(values: &[u64]) -> Result<Option<String>> {
    if values.is_empty() {
        return Ok(None);
    }
    let mut names = Vec::new();
    for v in values {
        names.push(match v {
            2 => "tcp",
            3 => "udp",
            other => bail!("unsupported Shadowsocks network {other}"),
        });
    }
    Ok(Some(names.join(",")))
}

fn decode_proxy(ptype: &str, buf: &[u8]) -> Result<(&'static str, Value)> {
    match ptype {
        "xray.proxy.vless.inbound.Config" => {
            let mut clients = Vec::new();
            let mut fallbacks = Vec::new();
            let mut decryption = "none".to_string();
            for f in fields(buf) {
                match f? {
                    (1, Field::Bytes(b)) => {
                        let u = decode_user(b)?;
                        let mut c = client_base(&u);
                        c.insert("id".into(), json!(string_field(u.account, 1)?));
                        c.insert("flow".into(), json!(string_field(u.account, 2)?));
                        clients.push(Value::Object(c));
                    }
                    (2, Field::Bytes(b)) => fallbacks.push(decode_fallback(b)?),
                    (3, Field::Bytes(b)) => decryption = utf8(b)?,
                    _ => {}
                }
            }
            Ok((
                "vless",
                json!({ "clients": clients, "decryption": decryption, "fallbacks": fallbacks }),
            ))
        }
        "xray.proxy.vmess.inbound.Config" => {
            let mut clients = Vec::new();
            for f in fields(buf) {
                if let (1, Field::Bytes(b)) = f? {
                    let u = decode_user(b)?;
                    let mut c = client_base(&u);
                    c.insert("id".into(), json!(string_field(u.account, 1)?));
                    clients.push(Value::Object(c));
                }
            }
            Ok(("vmess", json!({ "clients": clients })))
        }
        "xray.proxy.trojan.ServerConfig" => {
            let mut clients = Vec::new();
            let mut fallbacks = Vec::new();
            for f in fields(buf) {
                match f? {
                    (1, Field::Bytes(b)) => {
                        let u = decode_user(b)?;
                        let mut c = client_base(&u);
                        c.insert("password".into(), json!(string_field(u.account, 1)?));
                        clients.push(Value::Object(c));
                    }
                    (2, Field::Bytes(b)) => fallbacks.push(decode_fallback(b)?),
                    _ => {}
                }
            }
            Ok((
                "trojan",
                json!({ "clients": clients, "fallbacks": fallbacks }),
            ))
        }
        "xray.proxy.shadowsocks_2022.ServerConfig" => {
            let mut s = Map::new();
            let mut nets = Vec::new();
            for f in fields(buf) {
                match f? {
                    (1, Field::Bytes(b)) => {
                        s.insert("method".into(), json!(utf8(b)?));
                    }
                    (2, Field::Bytes(b)) => {
                        s.insert("password".into(), json!(utf8(b)?));
                    }
                    (3, Field::Bytes(b)) => {
                        s.insert("email".into(), json!(utf8(b)?));
                    }
                    (4, Field::Varint(v)) => {
                        s.insert("level".into(), json!(v));
                    }
                    (5, Field::Varint(v)) => nets.push(v),
                    (5, Field::Bytes(packed)) => {
                        let mut rest = packed;
                        while !rest.is_empty() {
                            let (v, n) = read_varint(rest)?;
                            nets.push(v);
                            rest = &rest[n..];
                        }
                    }
                    _ => {}
                }
            }
            if let Some(n) = network_list(&nets)? {
                s.insert("network".into(), json!(n));
            }
            Ok(("shadowsocks", Value::Object(s)))
        }
        "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
            let mut s = Map::new();
            let mut clients = Vec::new();
            let mut nets = Vec::new();
            for f in fields(buf) {
                match f? {
                    (1, Field::Bytes(b)) => {
                        s.insert("method".into(), json!(utf8(b)?));
                    }
                    (2, Field::Bytes(b)) => {
                        s.insert("password".into(), json!(utf8(b)?));
                    }
                    (3, Field::Bytes(b)) => {
                        let u = decode_user(b)?;
                        let mut c = client_base(&u);
                        c.insert("password".into(), json!(string_field(u.account, 1)?));
                        clients.push(Value::Object(c));
                    }
                    (4, Field::Varint(v)) => nets.push(v),
                    (4, Field::Bytes(packed)) => {
                        let mut rest = packed;
                        while !rest.is_empty() {
                            let (v, n) = read_varint(rest)?;
                            nets.push(v);
                            rest = &rest[n..];
                        }
                    }
                    _ => {}
                }
            }
            s.insert("clients".into(), json!(clients));
            if let Some(n) = network_list(&nets)? {
                s.insert("network".into(), json!(n));
            }
            Ok(("shadowsocks", Value::Object(s)))
        }
        other => bail!(
            "unsupported inbound proxy '{other}' (supported: vless, vmess, trojan, shadowsocks 2022)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    fn bytes(f: u64, d: &[u8], out: &mut Vec<u8>) {
        varint((f << 3) | 2, out);
        varint(d.len() as u64, out);
        out.extend_from_slice(d);
    }
    fn uint(f: u64, v: u64, out: &mut Vec<u8>) {
        varint(f << 3, out);
        varint(v, out);
    }
    fn typed_msg(ty: &str, v: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        bytes(1, ty.as_bytes(), &mut m);
        bytes(2, v, &mut m);
        m
    }

    #[test]
    fn decodes_reality_and_tls_security() {
        let mut reality = Vec::new();
        bytes(2, b"www.example.com:443", &mut reality);
        bytes(5, b"www.example.com", &mut reality);
        bytes(6, &[7u8; 32], &mut reality);
        bytes(7, &[25, 1, 0], &mut reality);
        uint(9, 60000, &mut reality);
        bytes(10, &[0xab, 0xcd], &mut reality);
        bytes(10, &[], &mut reality);
        let mut stream = Vec::new();
        bytes(5, b"tcp", &mut stream);
        bytes(3, b"xray.transport.internet.reality.Config", &mut stream);
        bytes(
            4,
            &typed_msg("xray.transport.internet.reality.Config", &reality),
            &mut stream,
        );
        let v = decode_stream(&stream).unwrap();
        assert_eq!(v["network"], "raw");
        assert_eq!(v["security"], "reality");
        let r = &v["realitySettings"];
        assert_eq!(r["dest"], "www.example.com:443");
        assert_eq!(r["privateKey"], URL_SAFE_NO_PAD.encode([7u8; 32]));
        assert_eq!(r["minClientVer"], "25.1.0");
        assert_eq!(r["maxTimeDiff"], 60000);
        assert_eq!(r["shortIds"], json!(["abcd", ""]));

        let mut cert = Vec::new();
        bytes(
            1,
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            &mut cert,
        );
        bytes(
            2,
            b"-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n",
            &mut cert,
        );
        bytes(5, b"/client/side/cert.pem", &mut cert);
        let mut tls = Vec::new();
        bytes(2, &cert, &mut tls);
        bytes(4, b"h2", &mut tls);
        let mut stream = Vec::new();
        bytes(3, b"xray.transport.internet.tls.Config", &mut stream);
        bytes(
            4,
            &typed_msg("xray.transport.internet.tls.Config", &tls),
            &mut stream,
        );
        let v = decode_stream(&stream).unwrap();
        let c = &v["tlsSettings"]["certificates"][0];
        assert_eq!(c["certificate"][1], "AAAA");
        assert!(
            c.get("certificateFile").is_none(),
            "inline contents win over the client's path"
        );
        assert_eq!(v["tlsSettings"]["alpn"], json!(["h2"]));

        // Things oxray cannot do are errors, not silently dropped.
        let mut bad = Vec::new();
        bytes(5, b"mkcp", &mut bad);
        assert!(decode_stream(&bad).is_err());
        let mut sock = Vec::new();
        uint(3, 1, &mut sock);
        let mut bad = Vec::new();
        bytes(6, &sock, &mut bad);
        assert!(decode_stream(&bad)
            .unwrap_err()
            .to_string()
            .contains("tproxy"));
    }
}
