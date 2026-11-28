use std::net::Ipv4Addr;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::RngCore;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use oxray::api::{decode_query_stats_response, encode_query_stats_request};
use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::shadowsocks::{
    encode_ss2022_client_handshake, read_ss2022_server_response, Ss2022Cipher,
};
use oxray::protocol::trojan::{encode_socks5_addr, encode_trojan_request, TrojanCommand};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;
use oxray::transport::tls::ensure_crypto_provider;

fn generate_test_cert() -> (String, String, CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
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

async fn spawn_tcp_echo() -> std::net::SocketAddr {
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

// ---------- Test 1: Trojan + TLS (TCP, UDP, and Fallback) ----------

#[tokio::test]
async fn trojan_tls_tcp_udp_and_fallback_e2e() {
    let (cert_pem, key_pem, cert_der) = generate_test_cert();
    let tcp_echo_addr = spawn_tcp_echo().await;

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_port = fb_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = fb_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\ntrojan-fallback")
                    .await;
            });
        }
    });

    let cert_lines: Vec<String> = cert_pem.lines().map(|l| l.to_string()).collect();
    let key_lines: Vec<String> = key_pem.lines().map(|l| l.to_string()).collect();

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "trojan-in",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "trojan",
                "settings": {
                    "clients": [{ "password": "super-secret-password", "email": "trojan@oxray.dev" }],
                    "fallbacks": [{ "dest": fb_port }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{ "certificate": cert_lines, "key": key_lines }]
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

    let connector = build_test_tls_connector(cert_der);

    // 1a. Trojan TCP relay
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();

        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), tcp_echo_addr.port());
        let hdr = encode_trojan_request("super-secret-password", &TrojanCommand::Tcp(dest));
        tls.write_all(&hdr).await.unwrap();
        tls.write_all(b"hello-trojan-tcp").await.unwrap();
        tls.flush().await.unwrap();

        let mut echo = [0u8; 16];
        tls.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello-trojan-tcp");
    }

    // 1b. Trojan UDP relay
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();

        let dest = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), udp_echo_addr.port());
        let hdr = encode_trojan_request("super-secret-password", &TrojanCommand::Udp(dest.clone()));
        let payload = b"trojan-udp-msg";
        let mut pkt = encode_socks5_addr(&dest);
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt.extend_from_slice(b"\r\n");
        pkt.extend_from_slice(payload);

        tls.write_all(&hdr).await.unwrap();
        tls.write_all(&pkt).await.unwrap();
        tls.flush().await.unwrap();

        // Response frame: [ATYP(1)=1 | IPv4(4) | PORT(2) | LEN(2) | CRLF(2) | PAYLOAD]
        let mut resp_hdr = [0u8; 11];
        tls.read_exact(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr[0], 0x01);
        let resp_len = u16::from_be_bytes([resp_hdr[7], resp_hdr[8]]) as usize;
        assert_eq!(&resp_hdr[9..11], b"\r\n");
        assert_eq!(resp_len, payload.len());
        let mut resp_payload = vec![0u8; resp_len];
        tls.read_exact(&mut resp_payload).await.unwrap();
        assert_eq!(&resp_payload, payload);
    }

    // 1c. Trojan fallback on active HTTP probe
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();

        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: probe-0123456789abcdef0123456789\r\n\r\n")
            .await
            .unwrap();
        tls.flush().await.unwrap();

        let mut buf = [0u8; 256];
        let n = tls.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.contains("trojan-fallback"), "got: {resp}");
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 2: Shadowsocks 2022 AEAD TCP + Anti-Replay ----------

#[tokio::test]
async fn shadowsocks_2022_aes256_gcm_and_replay_rejection_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let mut psk = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut psk);
    let psk_b64 = STANDARD.encode(psk);

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "ss2022-in",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-aes-256-gcm",
                    "password": psk_b64,
                    "email": "ss@oxray.dev"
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

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let (wire, salt, _, _) = encode_ss2022_client_handshake(
        Ss2022Cipher::Aes256Gcm,
        &psk,
        &dest,
        b"hello-ss2022-payload",
    )
    .unwrap();

    // 2a. Valid Shadowsocks 2022 request succeeds
    {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        tcp.write_all(&wire).await.unwrap();
        tcp.flush().await.unwrap();

        let resp = read_ss2022_server_response(&mut tcp, Ss2022Cipher::Aes256Gcm, &psk, &salt)
            .await
            .unwrap();
        assert_eq!(&resp, b"hello-ss2022-payload");
    }

    // 2b. Replaying the exact same salt/wire packet is rejected
    {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        tcp.write_all(&wire).await.unwrap();
        tcp.flush().await.unwrap();

        let mut buf = [0u8; 32];
        let n = tcp.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "replayed SS2022 salt must be rejected");
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 3: HTTP Sniffing + Regex Routing + Stats + Dynamic Users + gRPC StatsService ----------

#[tokio::test]
async fn sniffing_dynamic_users_stats_and_grpc_api_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let initial_uuid = Uuid::new_v4();
    let dynamic_uuid = Uuid::new_v4();

    let cfg_json = serde_json::json!({
        "stats": {},
        "api": {
            "tag": "api",
            "listen": "127.0.0.1:0",
            "services": ["StatsService", "HandlerService"]
        },
        "inbounds": [
            {
                "tag": "vless-ops",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": initial_uuid.to_string(), "email": "alice@oxray.dev" }],
                    "decryption": "none"
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls"],
                    "routeOnly": true
                }
            }
        ],
        "outbounds": [
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": {
            "rules": [
                {
                    "domain": ["regexp:^ads\\."],
                    "protocol": ["http"],
                    "outboundTag": "block"
                }
            ]
        }
    });

    let cfg = XrayConfig::from_json_str(&cfg_json.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let (_, server_addr) = server.bound_addrs()[0];
    let api_addr = server.api_addr().expect("API listener must be bound");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 3a. HTTP Sniffing blocks `Host: ads.tracker.test` even when client dialed raw IP!
    {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&initial_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tcp.write_all(&hdr).await.unwrap();
        tcp.write_all(b"GET /pixel HTTP/1.1\r\nHost: ads.tracker.test\r\n\r\n")
            .await
            .unwrap();
        tcp.flush().await.unwrap();

        let mut buf = [0u8; 16];
        let n = tcp.read(&mut buf).await.unwrap_or(0);
        assert_eq!(
            n, 0,
            "sniffed HTTP Host matching regexp:^ads\\. must be blocked"
        );
    }

    // 3b. Dynamic user not yet added -> connection rejected
    {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&dynamic_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tcp.write_all(&hdr).await.unwrap();
        tcp.flush().await.unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(tcp.read(&mut buf).await.unwrap_or(0), 0);
    }

    // 3c. Add dynamic user `bob@oxray.dev` live via HTTP/1.1 Management API
    {
        let body = serde_json::json!({
            "email": "bob@oxray.dev",
            "id": dynamic_uuid.to_string(),
            "level": 0
        })
        .to_string();
        let mut api = TcpStream::connect(api_addr).await.unwrap();
        let req = format!(
            "POST /api/v1/inbounds/vless-ops/users HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        api.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        api.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK"), "add user failed: {resp_str}");
    }

    // 3d. Now `bob@oxray.dev` connects and sends allowed HTTP request -> succeeds and records stats!
    {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&dynamic_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        let http_req = b"GET /ok HTTP/1.1\r\nHost: good.example.com\r\n\r\n";
        tcp.write_all(&hdr).await.unwrap();
        tcp.write_all(http_req).await.unwrap();
        tcp.flush().await.unwrap();

        let mut resp_hdr = [0u8; 2];
        tcp.read_exact(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);

        let mut echoed = vec![0u8; http_req.len()];
        tcp.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, http_req);
        drop(tcp);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // 3e. Query Xray-compatible gRPC `StatsService/QueryStats` over HTTP/2 (`h2c`)!
    {
        let tcp = TcpStream::connect(api_addr).await.unwrap();
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let pb_req = encode_query_stats_request("user>>>bob@oxray.dev", false);
        let mut grpc_body = Vec::with_capacity(5 + pb_req.len());
        grpc_body.push(0x00);
        grpc_body.extend_from_slice(&(pb_req.len() as u32).to_be_bytes());
        grpc_body.extend_from_slice(&pb_req);

        let req = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/xray.app.stats.command.StatsService/QueryStats")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(Full::new(Bytes::from(grpc_body)))
            .unwrap();

        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/grpc"
        );

        let collected = resp.into_body().collect().await.unwrap();
        let trailers = collected
            .trailers()
            .expect("gRPC response must carry trailers");
        assert_eq!(trailers.get("grpc-status").unwrap(), "0");

        let raw = collected.to_bytes();
        assert!(raw.len() >= 5);
        let msg_len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        let stats = decode_query_stats_response(&raw[5..5 + msg_len]);
        assert!(
            stats
                .iter()
                .any(|(k, v)| k == "user>>>bob@oxray.dev>>>traffic>>>uplink" && *v > 0),
            "expected bob uplink stat > 0, got: {stats:?}"
        );
        assert!(
            stats
                .iter()
                .any(|(k, v)| k == "user>>>bob@oxray.dev>>>traffic>>>downlink" && *v > 0),
            "expected bob downlink stat > 0, got: {stats:?}"
        );
    }

    // 3f. Remove `bob@oxray.dev` live via DELETE API -> subsequent connection immediately rejected!
    {
        let mut api = TcpStream::connect(api_addr).await.unwrap();
        api.write_all(
            b"DELETE /api/v1/inbounds/vless-ops/users/bob@oxray.dev HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        api.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.contains("200 OK"),
            "delete user failed: {resp_str}"
        );

        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&dynamic_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tcp.write_all(&hdr).await.unwrap();
        tcp.flush().await.unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(tcp.read(&mut buf).await.unwrap_or(0), 0);
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}
