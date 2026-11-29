//! Regression tests for the Phase 10 review fixes: concurrent AddInbound, gRPC AddInbound,
//! UDP from multi-destination protocols over a VLESS outbound, and config checks for
//! outbound features oxray does not implement.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use uuid::Uuid;

use oxray::config::{InboundConfig, XrayConfig};
use oxray::net::addr::{Address, Destination};
use oxray::protocol::trojan::{encode_socks5_addr, encode_trojan_request, TrojanCommand};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;

fn run(server: Server) -> oneshot::Sender<()> {
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = rx.await;
            })
            .await;
    });
    tx
}

async fn tcp_echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    a
}

async fn vless_echo_works(at: SocketAddr, id: Uuid, echo: SocketAddr) -> bool {
    let Ok(mut s) = TcpStream::connect(at).await else {
        return false;
    };
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo.port());
    let hdr = encode_request_header(&id, "", &VlessCommand::Tcp(dest)).unwrap();
    if s.write_all(&hdr).await.is_err() || s.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut buf = [0u8; 6];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut buf)).await,
        Ok(Ok(_))
    ) && &buf[2..] == b"ping"
}

fn vless_inbound(tag: &str, id: Uuid) -> InboundConfig {
    serde_json::from_value(serde_json::json!({
        "tag": tag, "listen": "127.0.0.1", "port": 0, "protocol": "vless",
        "settings": { "clients": [{ "id": id.to_string() }], "decryption": "none" }
    }))
    .unwrap()
}

#[tokio::test]
async fn concurrent_add_inbound_with_same_tag_has_one_winner() {
    let id = Uuid::new_v4();
    let server = Server::build(
        XrayConfig::from_json_str(&format!(
            r#"{{ "inbounds": [{{ "tag": "base", "listen": "127.0.0.1", "port": 0,
                 "protocol": "vless", "settings": {{ "clients": [{{ "id": "{id}" }}], "decryption": "none" }} }}],
                 "outbounds": [{{ "protocol": "freedom" }}] }}"#
        ))
        .unwrap(),
    )
    .await
    .unwrap();
    let mgr = server.inbound_manager();
    let _stop = run(server);

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let mgr = mgr.clone();
        tasks.push(tokio::spawn(async move {
            mgr.add_inbound(vless_inbound("dup", id)).await
        }));
    }
    let mut won = Vec::new();
    let mut lost = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(addrs) => won.push(addrs[0]),
            Err(e) => {
                assert!(e.to_string().contains("already exists"), "{e:#}");
                lost += 1;
            }
        }
    }
    assert_eq!(won.len(), 1, "exactly one add must win");
    assert_eq!(lost, 7);
    let listed: Vec<_> = mgr
        .list_inbounds()
        .await
        .into_iter()
        .filter(|i| i.tag == "dup")
        .collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].addrs, won);

    // The losers' listeners were closed, not leaked: after removing the winner nothing
    // answers on its port, and the tag can be added again.
    let echo = tcp_echo().await;
    assert!(vless_echo_works(won[0], id, echo).await);
    assert!(mgr.remove_inbound("dup").await);
    assert!(TcpStream::connect(won[0]).await.is_err());
    mgr.add_inbound(vless_inbound("dup", id)).await.unwrap();
}

// ---------- gRPC AddInbound ----------

fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn pb_bytes(field: u64, data: &[u8], out: &mut Vec<u8>) {
    pb_varint((field << 3) | 2, out);
    pb_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn pb_uint(field: u64, v: u64, out: &mut Vec<u8>) {
    pb_varint(field << 3, out);
    pb_varint(v, out);
}

fn typed(ty: &str, value: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    pb_bytes(1, ty.as_bytes(), &mut m);
    pb_bytes(2, value, &mut m);
    m
}

/// What `xray api adi` sends for a VLESS inbound over WebSocket on 127.0.0.1:`port`.
fn add_inbound_request(tag: &str, port: u16, id: Uuid, ws_path: &str) -> Vec<u8> {
    let mut range = Vec::new();
    pb_uint(1, port as u64, &mut range);
    pb_uint(2, port as u64, &mut range);
    let mut port_list = Vec::new();
    pb_bytes(1, &range, &mut port_list);
    let mut listen = Vec::new();
    pb_bytes(1, &[127, 0, 0, 1], &mut listen);

    let mut ws = Vec::new();
    pb_bytes(2, ws_path.as_bytes(), &mut ws);
    let mut transport = Vec::new();
    pb_bytes(3, b"websocket", &mut transport);
    pb_bytes(
        2,
        &typed("xray.transport.internet.websocket.Config", &ws),
        &mut transport,
    );
    let mut stream = Vec::new();
    pb_bytes(5, b"websocket", &mut stream);
    pb_bytes(2, &transport, &mut stream);

    let mut sniff = Vec::new();
    pb_uint(1, 1, &mut sniff);
    pb_bytes(2, b"tls", &mut sniff);

    let mut receiver = Vec::new();
    pb_bytes(1, &port_list, &mut receiver);
    pb_bytes(2, &listen, &mut receiver);
    pb_bytes(3, &stream, &mut receiver);
    pb_bytes(6, &sniff, &mut receiver);

    let mut account = Vec::new();
    pb_bytes(1, id.to_string().as_bytes(), &mut account);
    let mut user = Vec::new();
    pb_bytes(2, b"grpc@oxray", &mut user);
    pb_bytes(3, &typed("xray.proxy.vless.Account", &account), &mut user);
    let mut vless = Vec::new();
    pb_bytes(1, &user, &mut vless);
    pb_bytes(3, b"none", &mut vless);

    let mut handler = Vec::new();
    pb_bytes(1, tag.as_bytes(), &mut handler);
    pb_bytes(
        2,
        &typed("xray.app.proxyman.ReceiverConfig", &receiver),
        &mut handler,
    );
    pb_bytes(
        3,
        &typed("xray.proxy.vless.inbound.Config", &vless),
        &mut handler,
    );
    let mut req = Vec::new();
    pb_bytes(1, &handler, &mut req);
    req
}

async fn grpc(api: SocketAddr, path: &str, msg: &[u8]) -> (u32, String) {
    let io = TokioIo::new(TcpStream::connect(api).await.unwrap());
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(conn);
    let mut framed = vec![0u8];
    framed.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    framed.extend_from_slice(msg);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api}{path}"))
        .header("content-type", "application/grpc")
        .body(Full::new(Bytes::from(framed)))
        .unwrap();
    let body = sender
        .send_request(req)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    let trailers = body.trailers().cloned().unwrap_or_default();
    let status = trailers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let message = trailers
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    (status, message)
}

#[tokio::test]
async fn grpc_add_inbound_starts_a_working_inbound() {
    let id = Uuid::new_v4();
    let server = Server::build(
        XrayConfig::from_json_str(&format!(
            r#"{{ "api": {{ "tag": "api", "listen": "127.0.0.1:0" }},
                 "inbounds": [{{ "tag": "base", "listen": "127.0.0.1", "port": 0,
                 "protocol": "vless", "settings": {{ "clients": [{{ "id": "{id}" }}], "decryption": "none" }} }}],
                 "outbounds": [{{ "protocol": "freedom" }}] }}"#
        ))
        .unwrap(),
    )
    .await
    .unwrap();
    let api = server.api_addr().unwrap();
    let mgr = server.inbound_manager();
    let _stop = run(server);

    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let path = "/xray.app.proxyman.command.HandlerService/AddInbound";
    let (status, msg) = grpc(api, path, &add_inbound_request("grpc-ws", port, id, "/gws")).await;
    assert_eq!(status, 0, "AddInbound failed: {msg}");

    let info = mgr
        .list_inbounds()
        .await
        .into_iter()
        .find(|i| i.tag == "grpc-ws")
        .expect("inbound added");
    assert_eq!(info.addrs, vec![SocketAddr::from(([127, 0, 0, 1], port))]);
    match &info.protocol {
        oxray::protocol::InboundProtocol::Vless(h) => {
            assert_eq!(h.list_user_emails(), vec!["grpc@oxray".to_string()])
        }
        _ => panic!("expected a VLESS inbound"),
    }

    // A WebSocket upgrade on the configured path is answered.
    let mut s = TcpStream::connect(info.addrs[0]).await.unwrap();
    s.write_all(
        b"GET /gws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = [0u8; 12];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 101");

    // Same tag again: AlreadyExists with a message.
    let (status, msg) = grpc(api, path, &add_inbound_request("grpc-ws", port, id, "/gws")).await;
    assert_eq!(status, 6, "{msg}");
    assert!(msg.contains("already exists"), "{msg}");

    // Unsupported protocol: InvalidArgument naming it, nothing started.
    let mut handler = Vec::new();
    pb_bytes(1, b"socks-in", &mut handler);
    let mut receiver = Vec::new();
    let mut range = Vec::new();
    pb_uint(1, 1, &mut range);
    pb_uint(2, 1, &mut range);
    let mut pl = Vec::new();
    pb_bytes(1, &range, &mut pl);
    pb_bytes(1, &pl, &mut receiver);
    pb_bytes(
        2,
        &typed("xray.app.proxyman.ReceiverConfig", &receiver),
        &mut handler,
    );
    pb_bytes(
        3,
        &typed("xray.proxy.socks.ServerConfig", &[]),
        &mut handler,
    );
    let mut req = Vec::new();
    pb_bytes(1, &handler, &mut req);
    let (status, msg) = grpc(api, path, &req).await;
    assert_eq!(status, 3, "{msg}");
    assert!(msg.contains("xray.proxy.socks.ServerConfig"), "{msg}");
    assert!(mgr.get_protocol("socks-in").await.is_none());
}

// ---------- UDP from per-packet-destination protocols over a VLESS outbound ----------

#[tokio::test]
async fn trojan_udp_over_vless_outbound_is_relayed_and_labelled() {
    // UDP echo reachable as "localhost".
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], peer).await;
        }
    });

    let exit_id = Uuid::new_v4();
    let exit = Server::build(
        XrayConfig::from_json_str(&format!(
            r#"{{ "inbounds": [{{ "tag": "exit", "listen": "127.0.0.1", "port": 0,
                 "protocol": "vless", "settings": {{ "clients": [{{ "id": "{exit_id}" }}], "decryption": "none" }} }}],
                 "outbounds": [{{ "protocol": "freedom", "settings": {{ "domainStrategy": "UseIPv4" }} }}] }}"#
        ))
        .unwrap(),
    )
    .await
    .unwrap();
    let exit_addr = exit.bound_addrs()[0].1;
    let _stop_exit = run(exit);

    let relay = Server::build(
        XrayConfig::from_json_str(&format!(
            r#"{{ "inbounds": [{{ "tag": "tj", "listen": "127.0.0.1", "port": 0,
                 "protocol": "trojan", "settings": {{ "clients": [{{ "password": "pw" }}] }} }}],
                 "outbounds": [{{ "tag": "up", "protocol": "vless", "settings": {{ "vnext": [{{
                     "address": "127.0.0.1", "port": {port},
                     "users": [{{ "id": "{exit_id}", "encryption": "none" }}] }}] }} }}] }}"#,
            port = exit_addr.port()
        ))
        .unwrap(),
    )
    .await
    .unwrap();
    let relay_addr = relay.bound_addrs()[0].1;
    let _stop_relay = run(relay);

    // Trojan UDP associate, then one datagram to localhost:<echo>.
    let dest = Destination::udp(Address::Domain("localhost".into()), echo_port);
    let mut s = TcpStream::connect(relay_addr).await.unwrap();
    s.write_all(&encode_trojan_request(
        "pw",
        &TrojanCommand::Udp(dest.clone()),
    ))
    .await
    .unwrap();
    let payload = b"udp-through-vless-outbound";
    let mut pkt = encode_socks5_addr(&dest);
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.extend_from_slice(b"\r\n");
    pkt.extend_from_slice(payload);
    s.write_all(&pkt).await.unwrap();

    // Reply: the source must be the destination the client asked for (localhost:<port>),
    // not 0.0.0.0, and the payload must be the echo.
    let want_addr = encode_socks5_addr(&dest);
    let mut got_addr = vec![0u8; want_addr.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got_addr))
        .await
        .expect("no UDP reply through the VLESS outbound")
        .unwrap();
    assert_eq!(got_addr, want_addr);
    let mut len_crlf = [0u8; 4];
    s.read_exact(&mut len_crlf).await.unwrap();
    let n = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
    assert_eq!(&len_crlf[2..], b"\r\n");
    let mut body = vec![0u8; n];
    s.read_exact(&mut body).await.unwrap();
    assert_eq!(body, payload);
}

// ---------- config checks ----------

fn check(outbound: serde_json::Value) -> anyhow::Result<()> {
    let cfg = serde_json::json!({
        "inbounds": [{ "listen": "127.0.0.1", "port": 1, "protocol": "vless",
                       "settings": { "clients": [{ "id": Uuid::new_v4().to_string() }], "decryption": "none" } }],
        "outbounds": [outbound]
    });
    XrayConfig::from_json_str(&cfg.to_string())?.validate()
}

fn reality_outbound(extra: serde_json::Value, flow: &str) -> serde_json::Value {
    let mut rs = serde_json::json!({
        "serverName": "www.example.com",
        "publicKey": "HbMDP8Y6tgZ32cL7gs2V4b_FQAm-QULvfdoOz_Tp-Gs",
        "shortId": "a1b2"
    });
    for (k, v) in extra.as_object().unwrap() {
        rs[k] = v.clone();
    }
    serde_json::json!({
        "protocol": "vless",
        "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443,
            "users": [{ "id": Uuid::new_v4().to_string(), "encryption": "none", "flow": flow }] }] },
        "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": rs }
    })
}

#[test]
fn config_check_rejects_outbound_features_oxray_lacks() {
    check(reality_outbound(
        serde_json::json!({ "fingerprint": "chrome" }),
        "",
    ))
    .unwrap();

    let err = check(reality_outbound(serde_json::json!({}), "xtls-rprx-vision")).unwrap_err();
    assert!(format!("{err:#}").contains("flow"), "{err:#}");

    let err = check(reality_outbound(
        serde_json::json!({ "fingerprint": "firefox" }),
        "",
    ))
    .unwrap_err();
    assert!(format!("{err:#}").contains("fingerprint"), "{err:#}");

    let err = check(reality_outbound(serde_json::json!({ "publicKey": "" }), "")).unwrap_err();
    assert!(format!("{err:#}").contains("publicKey"), "{err:#}");

    let grpc_out = serde_json::json!({
        "protocol": "vless",
        "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443,
            "users": [{ "id": Uuid::new_v4().to_string() }] }] },
        "streamSettings": { "network": "grpc" }
    });
    let err = check(grpc_out).unwrap_err();
    assert!(format!("{err:#}").contains("'grpc'"), "{err:#}");

    let tls_socks = serde_json::json!({
        "protocol": "socks",
        "settings": { "servers": [{ "address": "1.2.3.4", "port": 1080 }] },
        "streamSettings": { "security": "tls" }
    });
    assert!(check(tls_socks).is_err());

    let bad_dns = serde_json::json!({
        "inbounds": [{ "listen": "127.0.0.1", "port": 1, "protocol": "vless",
                       "settings": { "clients": [{ "id": Uuid::new_v4().to_string() }], "decryption": "none" } }],
        "outbounds": [{ "protocol": "freedom" }],
        "dns": { "servers": [{ "address": "1.1.1.1", "domains": ["regexp:(["] }] }
    });
    assert!(XrayConfig::from_json_str(&bad_dns.to_string())
        .unwrap()
        .validate()
        .is_err());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn config_check_rejects_sockopt_mark_off_linux() {
    let out = serde_json::json!({
        "protocol": "freedom",
        "streamSettings": { "sockopt": { "mark": 255 } }
    });
    let err = check(out).unwrap_err();
    assert!(format!("{err:#}").contains("Linux"), "{err:#}");
}
