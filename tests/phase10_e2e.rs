use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use uuid::Uuid;

use oxray::api::encode_remove_inbound_request;
use oxray::config::{DnsConfig, DnsServerSpec, XrayConfig};
use oxray::net::addr::{Address, Destination};
use oxray::net::dns::DnsResolver;
use oxray::protocol::shadowsocks::{
    encode_ss2022_client_handshake, generate_ss2022_psk, read_ss2022_server_response, Ss2022Cipher,
};
use oxray::protocol::trojan::{encode_socks5_addr, encode_trojan_request, TrojanCommand};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::protocol::vmess::spawn_vmess_client_bridge;
use oxray::server::Server;
use oxray::transport::reality::generate_x25519_keypair;

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, serde_json::Value) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("{}");
    let json = serde_json::from_str(body_str).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn grpc_call(api_addr: SocketAddr, path: &str, pb_req: &[u8]) -> (u32, Vec<u8>) {
    let tcp = TcpStream::connect(api_addr).await.unwrap();
    let io = TokioIo::new(tcp);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut framed = Vec::with_capacity(5 + pb_req.len());
    framed.push(0x00);
    framed.extend_from_slice(&(pb_req.len() as u32).to_be_bytes());
    framed.extend_from_slice(pb_req);

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api_addr}{path}"))
        .header("content-type", "application/grpc")
        .body(Full::new(Bytes::from(framed)))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    let collected = resp.into_body().collect().await.unwrap();
    let grpc_status = collected
        .trailers()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let raw = collected.to_bytes();
    let payload = if raw.len() >= 5 {
        let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        raw[5..5 + len].to_vec()
    } else {
        Vec::new()
    };
    (grpc_status, payload)
}

#[tokio::test]
async fn dynamic_add_and_remove_inbound_rest_and_grpc_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let init_uuid = Uuid::new_v4();
    let dyn_uuid = Uuid::new_v4();

    let cfg_json = format!(
        r#"{{
            "api": {{
                "tag": "api",
                "listen": "127.0.0.1:0",
                "services": ["HandlerService", "StatsService"]
            }},
            "inbounds": [{{
                "tag": "initial-vless",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{init_uuid}", "email": "init@oxray.dev" }}],
                    "decryption": "none"
                }}
            }}],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
        }}"#
    );

    let server = Server::build(XrayConfig::from_json_str(&cfg_json).unwrap())
        .await
        .unwrap();
    let api_addr = server.api_addr().unwrap();
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    // 1. Dynamically add a brand-new VLESS inbound via POST /api/v1/inbounds
    let new_inbound = serde_json::json!({
        "tag": "dyn-vless",
        "listen": "127.0.0.1",
        "port": 0,
        "protocol": "vless",
        "settings": {
            "clients": [{ "id": dyn_uuid.to_string(), "email": "dyn@oxray.dev" }],
            "decryption": "none"
        }
    });
    let (st, added) = http_json(
        api_addr,
        "POST",
        "/api/v1/inbounds",
        Some(&new_inbound.to_string()),
    )
    .await;
    assert_eq!(st, 200, "add inbound failed: {added}");
    let dyn_addr: SocketAddr = added["addrs"][0].as_str().unwrap().parse().unwrap();

    // 2. Connect to the dynamically added inbound and verify TCP echo!
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&dyn_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    let mut s = TcpStream::connect(dyn_addr).await.unwrap();
    s.write_all(&hdr).await.unwrap();
    s.write_all(b"hello-dynamic-inbound").await.unwrap();
    s.flush().await.unwrap();
    let mut resp = [0u8; 2 + 21];
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp[2..], b"hello-dynamic-inbound");
    drop(s);

    // 3. Remove the dynamic inbound via Xray gRPC HandlerService/RemoveInbound
    let rem_pb = encode_remove_inbound_request("dyn-vless");
    let (gstatus, _) = grpc_call(
        api_addr,
        "/xray.app.proxyman.command.HandlerService/RemoveInbound",
        &rem_pb,
    )
    .await;
    assert_eq!(gstatus, 0);

    // 4. Verify the removed port no longer accepts connections
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        TcpStream::connect(dyn_addr).await.is_err(),
        "removed inbound port should be closed"
    );

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}

#[tokio::test]
async fn outbound_reality_ws_and_vless_trojan_udp_chaining_e2e() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let (reality_priv, reality_pub) = generate_x25519_keypair();
    let exit_uuid = Uuid::new_v4();
    let exit_trojan_pass = "exit-trojan-udp-pass";

    // Dummy camouflage TCP port for REALITY dest
    let camo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let camo_port = camo_listener.local_addr().unwrap().port();

    // Upstream exit oxray node exposing:
    //  - VLESS + REALITY (TCP + UDP)
    //  - VLESS + WebSocket (TCP + UDP)
    //  - Trojan + WebSocket (TCP + UDP)
    let exit_cfg_json = format!(
        r#"{{
            "inbounds": [
                {{
                    "tag": "exit-reality",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vless",
                    "settings": {{
                        "clients": [{{ "id": "{exit_uuid}", "email": "r@exit" }}],
                        "decryption": "none"
                    }},
                    "streamSettings": {{
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {{
                            "dest": {camo_port},
                            "serverNames": ["reality.example.com"],
                            "privateKey": "{reality_priv}",
                            "maxTimeDiff": 60000,
                            "shortIds": ["aabbccdd"]
                        }}
                    }}
                }},
                {{
                    "tag": "exit-vless-ws",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vless",
                    "settings": {{
                        "clients": [{{ "id": "{exit_uuid}", "email": "ws@exit" }}],
                        "decryption": "none"
                    }},
                    "streamSettings": {{
                        "network": "ws",
                        "wsSettings": {{ "path": "/vless-ws" }}
                    }}
                }},
                {{
                    "tag": "exit-trojan-ws",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "trojan",
                    "settings": {{
                        "clients": [{{ "password": "{exit_trojan_pass}", "email": "t@exit" }}]
                    }},
                    "streamSettings": {{
                        "network": "ws",
                        "wsSettings": {{ "path": "/trojan-ws" }}
                    }}
                }}
            ],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
        }}"#
    );

    let exit_srv = Server::build(XrayConfig::from_json_str(&exit_cfg_json).unwrap())
        .await
        .unwrap();
    let exit_addrs = exit_srv.bound_addrs();
    let find_port = |t: &str| {
        exit_addrs
            .iter()
            .find(|(tag, _)| tag == t)
            .unwrap()
            .1
            .port()
    };
    let reality_port = find_port("exit-reality");
    let vless_ws_port = find_port("exit-vless-ws");
    let trojan_ws_port = find_port("exit-trojan-ws");

    let (exit_tx, exit_rx) = oneshot::channel::<()>();
    let exit_task = tokio::spawn(async move {
        let _ = exit_srv
            .run_until(async move {
                let _ = exit_rx.await;
            })
            .await;
    });

    // Transit relay node chaining via REALITY, VLESS-WS (TCP+UDP), and Trojan-WS (TCP+UDP)
    let entry_uuid = Uuid::new_v4();
    let relay_cfg_json = format!(
        r#"{{
            "inbounds": [
                {{
                    "tag": "in-reality",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vless",
                    "settings": {{
                        "clients": [{{ "id": "{entry_uuid}" }}],
                        "decryption": "none"
                    }}
                }},
                {{
                    "tag": "in-vless-ws",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vless",
                    "settings": {{
                        "clients": [{{ "id": "{entry_uuid}" }}],
                        "decryption": "none"
                    }}
                }},
                {{
                    "tag": "in-trojan-ws",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "trojan",
                    "settings": {{
                        "clients": [{{ "password": "entry-trojan-pass" }}]
                    }}
                }}
            ],
            "outbounds": [
                {{
                    "tag": "out-reality",
                    "protocol": "vless",
                    "settings": {{
                        "vnext": [{{
                            "address": "127.0.0.1",
                            "port": {reality_port},
                            "users": [{{ "id": "{exit_uuid}", "encryption": "none" }}]
                        }}]
                    }},
                    "streamSettings": {{
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {{
                            "serverName": "reality.example.com",
                            "publicKey": "{reality_pub}",
                            "shortId": "aabbccdd"
                        }}
                    }}
                }},
                {{
                    "tag": "out-vless-ws",
                    "protocol": "vless",
                    "settings": {{
                        "vnext": [{{
                            "address": "127.0.0.1",
                            "port": {vless_ws_port},
                            "users": [{{ "id": "{exit_uuid}", "encryption": "none" }}]
                        }}]
                    }},
                    "streamSettings": {{
                        "network": "ws",
                        "wsSettings": {{ "path": "/vless-ws" }}
                    }}
                }},
                {{
                    "tag": "out-trojan-ws",
                    "protocol": "trojan",
                    "settings": {{
                        "servers": [{{
                            "address": "127.0.0.1",
                            "port": {trojan_ws_port},
                            "password": "{exit_trojan_pass}"
                        }}]
                    }},
                    "streamSettings": {{
                        "network": "ws",
                        "wsSettings": {{ "path": "/trojan-ws" }}
                    }}
                }}
            ],
            "routing": {{
                "rules": [
                    {{ "inboundTag": ["in-reality"], "outboundTag": "out-reality" }},
                    {{ "inboundTag": ["in-vless-ws"], "outboundTag": "out-vless-ws" }},
                    {{ "inboundTag": ["in-trojan-ws"], "outboundTag": "out-trojan-ws" }}
                ]
            }}
        }}"#
    );

    let relay_srv = Server::build(XrayConfig::from_json_str(&relay_cfg_json).unwrap())
        .await
        .unwrap();
    let r_addrs = relay_srv.bound_addrs();
    let find_r = |t: &str| r_addrs.iter().find(|(tag, _)| tag == t).unwrap().1;
    let in_reality = find_r("in-reality");
    let in_vless_ws = find_r("in-vless-ws");
    let in_trojan_ws = find_r("in-trojan-ws");

    let (relay_tx, relay_rx) = oneshot::channel::<()>();
    let relay_task = tokio::spawn(async move {
        let _ = relay_srv
            .run_until(async move {
                let _ = relay_rx.await;
            })
            .await;
    });

    // 1. VLESS TCP -> VLESS+REALITY outbound -> exit -> TCP echo
    let tcp_dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), tcp_echo.port());
    let tcp_hdr =
        encode_request_header(&entry_uuid, "", &VlessCommand::Tcp(tcp_dest.clone())).unwrap();
    {
        let mut s = TcpStream::connect(in_reality).await.unwrap();
        s.write_all(&tcp_hdr).await.unwrap();
        s.write_all(b"chained-via-reality-client!").await.unwrap();
        s.flush().await.unwrap();
        let mut resp = [0u8; 2 + 27];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[2..], b"chained-via-reality-client!");
    }

    // 2. VLESS TCP + VLESS UDP -> VLESS+WS outbound -> exit -> echo
    {
        let mut s = TcpStream::connect(in_vless_ws).await.unwrap();
        s.write_all(&tcp_hdr).await.unwrap();
        s.write_all(b"chained-via-vless-ws-tcp!").await.unwrap();
        s.flush().await.unwrap();
        let mut resp = [0u8; 2 + 25];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[2..], b"chained-via-vless-ws-tcp!");
    }
    {
        let udest = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), udp_echo.port());
        let uhdr = encode_request_header(&entry_uuid, "", &VlessCommand::Udp(udest)).unwrap();
        let mut s = TcpStream::connect(in_vless_ws).await.unwrap();
        s.write_all(&uhdr).await.unwrap();
        let msg = b"chained-vless-udp";
        s.write_all(&(msg.len() as u16).to_be_bytes())
            .await
            .unwrap();
        s.write_all(msg).await.unwrap();
        s.flush().await.unwrap();
        let mut rh = [0u8; 2];
        s.read_exact(&mut rh).await.unwrap();
        assert_eq!(rh, [0, 0]);
        let mut rl = [0u8; 2];
        s.read_exact(&mut rl).await.unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(rl) as usize];
        s.read_exact(&mut body).await.unwrap();
        assert_eq!(body, msg);
    }

    // 3. Trojan UDP -> Trojan+WS outbound -> exit -> UDP echo
    {
        let udest = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), udp_echo.port());
        let thdr = encode_trojan_request("entry-trojan-pass", &TrojanCommand::Udp(udest.clone()));
        let mut s = TcpStream::connect(in_trojan_ws).await.unwrap();
        s.write_all(&thdr).await.unwrap();
        let msg = b"chained-trojan-udp";
        let mut pkt = encode_socks5_addr(&udest);
        pkt.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        pkt.extend_from_slice(b"\r\n");
        pkt.extend_from_slice(msg);
        s.write_all(&pkt).await.unwrap();
        s.flush().await.unwrap();

        // Read Trojan UDP reply: [atyp=1][4B ip][2B port][2B len]\r\n[payload]
        let mut hdr_buf = [0u8; 1 + 4 + 2 + 2 + 2];
        s.read_exact(&mut hdr_buf).await.unwrap();
        assert_eq!(hdr_buf[0], 0x01);
        let rlen = u16::from_be_bytes([hdr_buf[7], hdr_buf[8]]) as usize;
        assert_eq!(&hdr_buf[9..11], b"\r\n");
        let mut body = vec![0u8; rlen];
        s.read_exact(&mut body).await.unwrap();
        assert_eq!(body, msg);
    }

    let _ = relay_tx.send(());
    let _ = exit_tx.send(());
    let _ = relay_task.await;
    let _ = exit_task.await;
}

#[tokio::test]
async fn uniform_rate_limit_and_quota_on_vmess_and_ss2022_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let vmess_uuid = Uuid::new_v4();
    let ss_psk_b64 = generate_ss2022_psk(16);
    let ss_psk = STANDARD.decode(&ss_psk_b64).unwrap();

    // Level 0: 64 KiB/s downlink limit (burst 16 KiB)
    // Level 1: 4 KiB strict traffic quota
    let cfg_json = format!(
        r#"{{
            "stats": {{}},
            "policy": {{
                "levels": {{
                    "0": {{ "downlinkRateLimit": 65536 }},
                    "1": {{ "trafficQuota": 4096 }}
                }}
            }},
            "inbounds": [
                {{
                    "tag": "vmess-rl",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vmess",
                    "settings": {{
                        "clients": [{{ "id": "{vmess_uuid}", "alterId": 0, "email": "vmess-rl@oxray.dev", "level": 0 }}]
                    }}
                }},
                {{
                    "tag": "ss-quota",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "shadowsocks",
                    "settings": {{
                        "method": "2022-blake3-aes-128-gcm",
                        "password": "{ss_psk_b64}",
                        "email": "ss-quota@oxray.dev",
                        "level": 1
                    }}
                }}
            ],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
        }}"#
    );

    let srv = Server::build(XrayConfig::from_json_str(&cfg_json).unwrap())
        .await
        .unwrap();
    let addrs = srv.bound_addrs();
    let vmess_addr = addrs.iter().find(|(t, _)| t == "vmess-rl").unwrap().1;
    let ss_addr = addrs.iter().find(|(t, _)| t == "ss-quota").unwrap().1;
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = srv
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());

    // 1. VMess AEAD downlink rate-limit check (36 KiB at 64 KiB/s with 16 KiB burst -> >= 200ms)
    let payload = vec![0x33u8; 36 * 1024];
    let start = Instant::now();
    let tcp = TcpStream::connect(vmess_addr).await.unwrap();
    let mut vs = spawn_vmess_client_bridge(tcp, &vmess_uuid, &dest, Some("aes-128-gcm"))
        .await
        .unwrap();
    vs.write_all(&payload).await.unwrap();
    vs.flush().await.unwrap();
    let mut got = vec![0u8; payload.len()];
    vs.read_exact(&mut got).await.unwrap();
    let elapsed = start.elapsed();
    assert_eq!(got, payload);
    assert!(
        elapsed >= Duration::from_millis(200),
        "expected VMess downlink throttle >= 200ms, got {elapsed:?}"
    );

    // 2. Shadowsocks 2022 quota enforcement: exceed 4 KiB then confirm next handshake rejected
    let big = vec![0x77u8; 5 * 1024];
    let (wire1, salt1, _, _) =
        encode_ss2022_client_handshake(Ss2022Cipher::Aes128Gcm, &ss_psk, &dest, &big).unwrap();
    let mut s1 = TcpStream::connect(ss_addr).await.unwrap();
    s1.write_all(&wire1).await.unwrap();
    let _ = s1.flush().await;
    let _ = read_ss2022_server_response(&mut s1, Ss2022Cipher::Aes128Gcm, &ss_psk, &salt1).await;
    drop(s1);

    let (wire2, salt2, _, _) =
        encode_ss2022_client_handshake(Ss2022Cipher::Aes128Gcm, &ss_psk, &dest, b"over-quota")
            .unwrap();
    let mut s2 = TcpStream::connect(ss_addr).await.unwrap();
    s2.write_all(&wire2).await.unwrap();
    let _ = s2.flush().await;
    assert!(
        read_ss2022_server_response(&mut s2, Ss2022Cipher::Aes128Gcm, &ss_psk, &salt2)
            .await
            .is_err(),
        "SS2022 user over trafficQuota must be rejected"
    );

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}

/// Builds a minimal RFC 1035 A-record DNS response returning `ip` for `query`.
fn build_mock_dns_a_response(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(query.len() + 16);
    resp.extend_from_slice(&query[0..2]); // tx_id
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..]); // echo question
    resp.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME
    resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
    resp.extend_from_slice(&ip.octets());
    resp
}

#[tokio::test]
async fn split_dns_domains_and_udp_source_filter_e2e() {
    // 1. Split-DNS: route `domain:corp.internal` to DNS server A (returns 10.10.10.10)
    //    and everything else to DNS server B (returns 203.0.113.42).
    let dns_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_a_addr = dns_a.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = dns_a.recv_from(&mut buf).await {
            let reply = build_mock_dns_a_response(&buf[..n], Ipv4Addr::new(10, 10, 10, 10));
            let _ = dns_a.send_to(&reply, peer).await;
        }
    });

    let dns_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_b_addr = dns_b.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = dns_b.recv_from(&mut buf).await {
            let reply = build_mock_dns_a_response(&buf[..n], Ipv4Addr::new(203, 0, 113, 42));
            let _ = dns_b.send_to(&reply, peer).await;
        }
    });

    let dns_cfg = DnsConfig {
        hosts: Default::default(),
        servers: vec![
            DnsServerSpec::Object {
                address: dns_a_addr.to_string(),
                port: None,
                domains: vec![
                    "domain:corp.internal".into(),
                    "regexp:^db[0-9]+\\.example\\.net$".into(),
                    "intranet".into(),
                    "geosite:private".into(),
                ],
            },
            DnsServerSpec::Address(dns_b_addr.to_string()),
        ],
        query_strategy: Some("UseIPv4".into()),
    };
    let resolver = DnsResolver::from_config(&dns_cfg).unwrap();
    assert_eq!(
        resolver.resolve("api.corp.internal").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10))]
    );
    assert_eq!(
        resolver.resolve("public.example.org").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]
    );
    // regexp:, plain (substring, as in Xray) and geosite:private all select server A.
    let a = vec![IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10))];
    let b = vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))];
    assert_eq!(resolver.resolve("db12.example.net").await.unwrap(), a);
    assert_eq!(resolver.resolve("xdb12.example.net").await.unwrap(), b);
    assert_eq!(resolver.resolve("my-intranet-portal.com").await.unwrap(), a);
    assert_eq!(resolver.resolve("printer.lan").await.unwrap(), a);
    // Unsupported or broken rules are refused instead of silently never matching.
    for bad in ["regexp:([", "geosite:no_such_category_zzz", "foo:bar"] {
        let cfg = DnsConfig {
            hosts: Default::default(),
            servers: vec![DnsServerSpec::Object {
                address: dns_a_addr.to_string(),
                port: None,
                domains: vec![bad.into()],
            }],
            query_strategy: None,
        };
        assert!(
            DnsResolver::from_config(&cfg).is_err(),
            "{bad} must be rejected"
        );
    }

    // 2. UDP source filtering: a packet from any address other than the destination (here a
    //    second socket on another port, sent first) must not reach the client labelled as the
    //    destination's reply; the real reply must.
    let sock1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock1_addr = sock1.local_addr().unwrap();
    let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((n, nat_mapped_peer)) = sock1.recv_from(&mut buf).await {
            let _ = sock2.send_to(b"injected", nat_mapped_peer).await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let mut reply = b"real:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = sock1.send_to(&reply, nat_mapped_peer).await;
        }
    });

    let uuid = Uuid::new_v4();
    let cfg_json = format!(
        r#"{{
            "inbounds": [{{
                "tag": "vless-fc",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{uuid}" }}],
                    "decryption": "none"
                }}
            }}],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
        }}"#
    );
    let srv = Server::build(XrayConfig::from_json_str(&cfg_json).unwrap())
        .await
        .unwrap();
    let inbound_addr = srv.bound_addrs()[0].1;
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = srv
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    let udest = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), sock1_addr.port());
    let uhdr = encode_request_header(&uuid, "", &VlessCommand::Udp(udest)).unwrap();
    let mut s = TcpStream::connect(inbound_addr).await.unwrap();
    s.write_all(&uhdr).await.unwrap();
    let ping = b"stun-probe";
    s.write_all(&(ping.len() as u16).to_be_bytes())
        .await
        .unwrap();
    s.write_all(ping).await.unwrap();
    s.flush().await.unwrap();

    let mut rh = [0u8; 2];
    s.read_exact(&mut rh).await.unwrap();
    assert_eq!(rh, [0, 0]);
    let mut rl = [0u8; 2];
    s.read_exact(&mut rl).await.unwrap();
    let mut reply = vec![0u8; u16::from_be_bytes(rl) as usize];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(
        reply, b"real:stun-probe",
        "the injected packet must be dropped"
    );

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}
