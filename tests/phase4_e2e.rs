use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use oxray::api::{
    decode_query_stats_response, decode_single_varint_field1, encode_alter_inbound_add_vless,
    encode_alter_inbound_remove_user, encode_get_inbound_users_count_request,
    encode_query_stats_request,
};
use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::router::geodata::{
    encode_geoip_list_for_test, encode_geosite_list_for_test, GeoSiteDomain,
};
use oxray::server::Server;
use oxray::transport::grpc::{decode_hunk_payloads, encode_grpc_hunk_frame};
use oxray::transport::proxy_proto::encode_proxy_protocol;
use oxray::transport::tls::ensure_crypto_provider;

fn generate_test_cert(domain: &str) -> (String, String, CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec![domain.into()]).unwrap();
    (
        cert.cert.pem(),
        cert.key_pair.serialize_pem(),
        cert.cert.der().clone(),
    )
}

fn build_test_tls_connector(cert_der: CertificateDer<'static>) -> TlsConnector {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });
    addr
}

async fn grpc_call(addr: SocketAddr, path: &str, proto_req: &[u8]) -> (u32, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(tcp);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut grpc_body = Vec::with_capacity(5 + proto_req.len());
    grpc_body.push(0x00);
    grpc_body.extend_from_slice(&(proto_req.len() as u32).to_be_bytes());
    grpc_body.extend_from_slice(proto_req);

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://localhost{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from(grpc_body)))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let collected = resp.into_body().collect().await.unwrap();
    let status: u32 = collected
        .trailers()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let raw = collected.to_bytes();
    let payload = if raw.len() >= 5 {
        let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        raw[5..5 + len].to_vec()
    } else {
        Vec::new()
    };
    (status, payload)
}

// ---------- Test 1: VLESS over gRPC (`Tun`) HTTP/2 transport ----------

#[tokio::test]
async fn vless_grpc_transport_e2e() {
    let client_uuid = Uuid::new_v4();
    let echo_addr = spawn_tcp_echo().await;

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "vless-grpc",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": client_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "grpc",
                    "security": "none",
                    "grpcSettings": {
                        "serviceName": "mygun"
                    }
                }
            }
        ],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    });

    let cfg = XrayConfig::from_json_str(&cfg_json.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let (_, server_addr) = server.bound_addrs()[0];

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let tcp = TcpStream::connect(server_addr).await.unwrap();
    let io = TokioIo::new(tcp);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let mut vless_data = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    vless_data.extend_from_slice(b"hello-over-grpc-tun");

    let hunk = encode_grpc_hunk_frame(&vless_data);
    let req = Request::builder()
        .method(Method::POST)
        .uri("http://localhost/mygun/Tun")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from(hunk)))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let collected = resp.into_body().collect().await.unwrap();
    let raw = collected.to_bytes();

    // Unwrap gRPC Hunk frames into raw tunnel bytes
    let mut tunnel_bytes = Vec::new();
    let mut pos = 0;
    while pos + 5 <= raw.len() {
        let mlen =
            u32::from_be_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]]) as usize;
        for chunk in decode_hunk_payloads(&raw[pos + 5..pos + 5 + mlen]) {
            tunnel_bytes.extend_from_slice(chunk);
        }
        pos += 5 + mlen;
    }

    assert_eq!(&tunnel_bytes[..2], &[0x00, 0x00]);
    assert_eq!(&tunnel_bytes[2..], b"hello-over-grpc-tun");

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 2: VLESS + HTTPUpgrade + Incoming PROXY Protocol v2 ----------

#[tokio::test]
async fn vless_httpupgrade_and_proxy_protocol_v2_e2e() {
    let client_uuid = Uuid::new_v4();
    let echo_addr = spawn_tcp_echo().await;

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "vless-hu",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": client_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "httpupgrade",
                    "security": "none",
                    "httpupgradeSettings": {
                        "path": "/hu-tunnel",
                        "host": "cdn.oxray.test",
                        "acceptProxyProtocol": true
                    }
                }
            }
        ],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    });

    let cfg = XrayConfig::from_json_str(&cfg_json.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let (_, server_addr) = server.bound_addrs()[0];

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut tcp = TcpStream::connect(server_addr).await.unwrap();
    // 1. Prepend PROXY protocol v2 header (as Nginx/HAProxy would)
    let pp_v2 = encode_proxy_protocol(2, "203.0.113.42:40000".parse().unwrap(), server_addr);
    tcp.write_all(&pp_v2).await.unwrap();

    // 2. Send HTTPUpgrade request
    tcp.write_all(
        b"GET /hu-tunnel HTTP/1.1\r\nHost: cdn.oxray.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .unwrap();
    tcp.flush().await.unwrap();

    // Read 101 Switching Protocols
    let mut hdr_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !hdr_buf.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.unwrap();
        hdr_buf.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&hdr_buf).starts_with("HTTP/1.1 101"));

    // 3. Send VLESS request directly over upgraded raw stream
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    tcp.write_all(&hdr).await.unwrap();
    tcp.write_all(b"httpupgrade-ok").await.unwrap();
    tcp.flush().await.unwrap();

    let mut resp = [0u8; 16];
    tcp.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp[..2], &[0x00, 0x00]);
    assert_eq!(&resp[2..], b"httpupgrade-ok");

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 3: Xray gRPC HandlerService + Online User Stats ----------

#[tokio::test]
async fn grpc_handler_service_and_online_stats_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let initial_uuid = Uuid::new_v4();
    let charlie_uuid = Uuid::new_v4();

    let cfg_json = serde_json::json!({
        "stats": {},
        "api": {
            "tag": "api",
            "listen": "127.0.0.1:0",
            "services": ["StatsService", "HandlerService"]
        },
        "inbounds": [
            {
                "tag": "vless-panel",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": initial_uuid.to_string(), "email": "alice@oxray.dev" }],
                    "decryption": "none"
                }
            }
        ],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    });

    let cfg = XrayConfig::from_json_str(&cfg_json.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let (_, server_addr) = server.bound_addrs()[0];
    let api_addr = server.api_addr().unwrap();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 3a. Initial count = 1
    let (st, pb) = grpc_call(
        api_addr,
        "/xray.app.proxyman.command.HandlerService/GetInboundUsersCount",
        &encode_get_inbound_users_count_request("vless-panel"),
    )
    .await;
    assert_eq!(st, 0);
    assert_eq!(decode_single_varint_field1(&pb), Some(1));

    // 3b. Add `charlie@oxray.dev` via Xray gRPC HandlerService/AlterInbound
    let (st, _) = grpc_call(
        api_addr,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &encode_alter_inbound_add_vless(
            "vless-panel",
            "charlie@oxray.dev",
            &charlie_uuid.to_string(),
            "",
        ),
    )
    .await;
    assert_eq!(st, 0);

    let (_, pb) = grpc_call(
        api_addr,
        "/xray.app.proxyman.command.HandlerService/GetInboundUsersCount",
        &encode_get_inbound_users_count_request("vless-panel"),
    )
    .await;
    assert_eq!(decode_single_varint_field1(&pb), Some(2));

    // 3c. Hold an active connection as `charlie@oxray.dev` and check GetStatsOnline == 1
    {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&charlie_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tcp.write_all(&hdr).await.unwrap();
        tcp.write_all(b"keep-open").await.unwrap();
        tcp.flush().await.unwrap();

        let mut resp = [0u8; 11];
        tcp.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[2..], b"keep-open");

        let (st, pb) = grpc_call(
            api_addr,
            "/xray.app.stats.command.StatsService/GetStatsOnline",
            &encode_query_stats_request("user>>>charlie@oxray.dev>>>online", false),
        )
        .await;
        assert_eq!(st, 0);
        let stats = decode_query_stats_response(&pb);
        assert_eq!(
            stats,
            vec![("user>>>charlie@oxray.dev>>>online".to_string(), 1)]
        );
    }

    // Wait briefly for server task to drop OnlineGuard
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (_, pb) = grpc_call(
        api_addr,
        "/xray.app.stats.command.StatsService/GetStatsOnline",
        &encode_query_stats_request("user>>>charlie@oxray.dev>>>online", false),
    )
    .await;
    assert_eq!(
        decode_query_stats_response(&pb),
        vec![("user>>>charlie@oxray.dev>>>online".to_string(), 0)]
    );

    // 3d. Remove `charlie@oxray.dev` via gRPC HandlerService/AlterInbound
    let (st, _) = grpc_call(
        api_addr,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &encode_alter_inbound_remove_user("vless-panel", "charlie@oxray.dev"),
    )
    .await;
    assert_eq!(st, 0);

    let mut tcp = TcpStream::connect(server_addr).await.unwrap();
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&charlie_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    tcp.write_all(&hdr).await.unwrap();
    tcp.flush().await.unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(tcp.read(&mut buf).await.unwrap_or(0), 0);

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 4: Multi-Cert SNI, BitTorrent Sniff Blocking, and ext: geoip.dat / geosite.dat ----------

#[tokio::test]
async fn multi_cert_sni_bittorrent_block_and_geodata_e2e() {
    let (alpha_pem, alpha_key, alpha_der) = generate_test_cert("alpha.oxray.test");
    let (beta_pem, beta_key, beta_der) = generate_test_cert("beta.oxray.test");
    let client_uuid = Uuid::new_v4();
    let echo_addr = spawn_tcp_echo().await;

    // Write temporary binary geoip.dat and geosite.dat files
    let tmp_dir = std::env::temp_dir();
    let geoip_path = tmp_dir.join(format!("oxray_test_geoip_{}.dat", Uuid::new_v4()));
    let geosite_path = tmp_dir.join(format!("oxray_test_geosite_{}.dat", Uuid::new_v4()));

    let geoip_bytes = encode_geoip_list_for_test(&[(
        "BLOCKME",
        &[(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24)],
    )]);
    let geosite_bytes = encode_geosite_list_for_test(&[(
        "BANNED",
        &[(GeoSiteDomain::Domain("evil.example".into()), &[])],
    )]);
    std::fs::write(&geoip_path, geoip_bytes).unwrap();
    std::fs::write(&geosite_path, geosite_bytes).unwrap();

    let ext_geoip_rule = format!("ext:{}:blockme", geoip_path.display());
    let ext_geosite_rule = format!("ext:{}:banned", geosite_path.display());

    let cfg_json = serde_json::json!({
        "policy": {
            "levels": {
                "0": { "handshake": 5, "connIdle": 120 }
            }
        },
        "inbounds": [
            {
                "tag": "vless-multi-sni",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": client_uuid.to_string() }],
                    "decryption": "none"
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "bittorrent"],
                    "routeOnly": true
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [
                            {
                                "certificate": alpha_pem.lines().map(|l| l.to_string()).collect::<Vec<_>>(),
                                "key": alpha_key.lines().map(|l| l.to_string()).collect::<Vec<_>>()
                            },
                            {
                                "certificate": beta_pem.lines().map(|l| l.to_string()).collect::<Vec<_>>(),
                                "key": beta_key.lines().map(|l| l.to_string()).collect::<Vec<_>>()
                            }
                        ]
                    }
                }
            }
        ],
        "outbounds": [
            { "tag": "direct", "protocol": "freedom", "sendThrough": "127.0.0.1" },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": {
            "rules": [
                { "protocol": ["bittorrent"], "outboundTag": "block" },
                { "ip": [ext_geoip_rule], "outboundTag": "block" },
                { "domain": [ext_geosite_rule], "outboundTag": "block" }
            ]
        }
    });

    let cfg = XrayConfig::from_json_str(&cfg_json.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let (_, server_addr) = server.bound_addrs()[0];

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 4a. Multi-cert SNI: alpha.oxray.test trusts ONLY alpha_der, beta.oxray.test trusts ONLY beta_der!
    for (domain, cert_der) in [
        ("alpha.oxray.test", alpha_der),
        ("beta.oxray.test", beta_der.clone()),
    ] {
        let connector = build_test_tls_connector(cert_der);
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from(domain).unwrap(), tcp)
            .await
            .unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tls.write_all(&hdr).await.unwrap();
        tls.write_all(b"sni-ok").await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; 8];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[2..], b"sni-ok");
    }

    // 4b. BitTorrent peer handshake is sniffed and blocked!
    {
        let connector = build_test_tls_connector(beta_der.clone());
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("beta.oxray.test").unwrap(), tcp)
            .await
            .unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        let mut bt = vec![19u8];
        bt.extend_from_slice(b"BitTorrent protocol");
        bt.extend_from_slice(&[0u8; 48]);
        tls.write_all(&hdr).await.unwrap();
        tls.write_all(&bt).await.unwrap();
        tls.flush().await.unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            tls.read(&mut buf).await.unwrap_or(0),
            0,
            "BitTorrent handshake must be blocked"
        );
    }

    // 4c. ext:geosite.dat blocks sub.evil.example
    {
        let connector = build_test_tls_connector(beta_der);
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("beta.oxray.test").unwrap(), tcp)
            .await
            .unwrap();
        let dest = Destination::tcp(Address::Domain("sub.evil.example".into()), 443);
        let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tls.write_all(&hdr).await.unwrap();
        tls.flush().await.unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(tls.read(&mut buf).await.unwrap_or(0), 0);
    }

    let _ = std::fs::remove_file(&geoip_path);
    let _ = std::fs::remove_file(&geosite_path);
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- HandlerService manages Shadowsocks 2022 users; GetInboundUsers filters by email ----------

fn pb_bytes(field: u8, data: &[u8], out: &mut Vec<u8>) {
    out.push((field << 3) | 2);
    let mut len = data.len();
    while len >= 0x80 {
        out.push((len as u8) | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    out.extend_from_slice(data);
}

fn typed(type_name: &str, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    pb_bytes(1, type_name.as_bytes(), &mut out);
    pb_bytes(2, value, &mut out);
    out
}

#[tokio::test]
async fn grpc_handler_service_manages_ss2022_users() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use oxray::protocol::shadowsocks::{
        encode_ss2022_client_handshake_eih, read_ss2022_server_response, Ss2022Cipher,
    };

    let echo = spawn_tcp_echo().await;
    let ipsk = [1u8; 16];
    let existing = [2u8; 16];
    let added = [3u8; 16];
    let cfg = XrayConfig::from_json_str(
        &serde_json::json!({
            "stats": {},
            "api": { "tag": "api", "listen": "127.0.0.1:0" },
            "inbounds": [{
                "tag": "ss", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": STANDARD.encode(ipsk),
                    "clients": [{ "password": STANDARD.encode(existing), "email": "old@test" }]
                }
            }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        })
        .to_string(),
    )
    .unwrap();
    let server = Server::build(cfg).await.unwrap();
    let (_, ss_addr) = server.bound_addrs()[0];
    let api = server.api_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = rx.await;
            })
            .await;
    });

    // AlterInbound(AddUserOperation{ User{ email, account: shadowsocks_2022.Account{ key } } })
    let mut account = Vec::new();
    pb_bytes(1, STANDARD.encode(added).as_bytes(), &mut account);
    let mut user = Vec::new();
    pb_bytes(2, b"new@test", &mut user);
    pb_bytes(
        3,
        &typed("xray.proxy.shadowsocks_2022.Account", &account),
        &mut user,
    );
    let mut op = Vec::new();
    pb_bytes(1, &user, &mut op);
    let mut req = Vec::new();
    pb_bytes(1, b"ss", &mut req);
    pb_bytes(
        2,
        &typed("xray.app.proxyman.command.AddUserOperation", &op),
        &mut req,
    );
    let (status, _) = grpc_call(
        api,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &req,
    )
    .await;
    assert_eq!(status, 0, "AddUser for SS2022 failed");

    // GetInboundUsers with an email returns only that user.
    let mut req = Vec::new();
    pb_bytes(1, b"ss", &mut req);
    pb_bytes(2, b"new@test", &mut req);
    let (status, body) = grpc_call(
        api,
        "/xray.app.proxyman.command.HandlerService/GetInboundUsers",
        &req,
    )
    .await;
    assert_eq!(status, 0);
    assert!(body.windows(8).any(|w| w == b"new@test"));
    assert!(
        !body.windows(8).any(|w| w == b"old@test"),
        "email filter ignored"
    );

    // The added user can connect.
    let cipher = Ss2022Cipher::Aes128Gcm;
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo.port());
    let (wire, salt, _, _) =
        encode_ss2022_client_handshake_eih(cipher, &ipsk, &added, &dest, b"ping").unwrap();
    let mut tcp = TcpStream::connect(ss_addr).await.unwrap();
    tcp.write_all(&wire).await.unwrap();
    let resp = read_ss2022_server_response(&mut tcp, cipher, &added, &salt)
        .await
        .unwrap();
    assert_eq!(resp, b"ping");

    // RemoveUserOperation, then the user is refused.
    let (status, _) = grpc_call(
        api,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &encode_alter_inbound_remove_user("ss", "new@test"),
    )
    .await;
    assert_eq!(status, 0);
    let (wire, _, _, _) =
        encode_ss2022_client_handshake_eih(cipher, &ipsk, &added, &dest, b"ping").unwrap();
    let mut tcp = TcpStream::connect(ss_addr).await.unwrap();
    tcp.write_all(&wire).await.unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(
        tcp.read(&mut buf).await.unwrap_or(0),
        0,
        "removed user still accepted"
    );
    let _ = tx.send(());
}
