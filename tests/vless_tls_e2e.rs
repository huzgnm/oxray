use std::net::Ipv4Addr;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;
use oxray::transport::tls::ensure_crypto_provider;

fn generate_test_cert() -> (String, String, rustls::pki_types::CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let cert_der = cert.cert.der().clone();
    (cert_pem, key_pem, cert_der)
}

fn build_test_tls_connector(cert_der: rustls::pki_types::CertificateDer<'static>) -> TlsConnector {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn vless_tls_end_to_end_tcp_udp_and_fallback() {
    let (cert_pem, key_pem, cert_der) = generate_test_cert();
    let client_uuid = Uuid::new_v4();

    // 1. Start a local TCP echo server as the target destination
    let tcp_echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_addr = tcp_echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // 2. Start a local UDP echo server as the target destination
    let udp_echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo_sock.recv_from(&mut buf).await {
            let _ = udp_echo_sock.send_to(&buf[..n], peer).await;
        }
    });

    // 3. Start a local fallback HTTP server (for non-VLESS probes / wrong UUID)
    let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback_port = fallback_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = fallback_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello-nginx")
                    .await;
            });
        }
    });

    // 4. Build Xray-compatible config JSON with inline PEM cert/key and port 0
    let cert_lines: Vec<String> = cert_pem.lines().map(|l| l.to_string()).collect();
    let key_lines: Vec<String> = key_pem.lines().map(|l| l.to_string()).collect();

    let cfg_json = serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "tag": "vless-tls-test",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [
                        { "id": client_uuid.to_string(), "email": "alice@oxray.dev" }
                    ],
                    "decryption": "none",
                    "fallbacks": [
                        { "dest": fallback_port }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "alpn": ["http/1.1"],
                        "minVersion": "1.2",
                        "certificates": [
                            {
                                "certificate": cert_lines,
                                "key": key_lines
                            }
                        ]
                    }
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
                    "domain": ["full:blocked.test"],
                    "outboundTag": "block"
                }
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

    let tls_connector = build_test_tls_connector(cert_der);

    // --- TEST A: VLESS + TLS TCP relay ---
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap();
        let mut tls = tls_connector.connect(sni, tcp).await.unwrap();

        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), tcp_echo_addr.port());
        let header = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tls.write_all(&header).await.unwrap();
        tls.write_all(b"ping over vless tls").await.unwrap();
        tls.flush().await.unwrap();

        let mut resp_hdr = [0u8; 2];
        tls.read_exact(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);

        let mut echo = [0u8; 19];
        tls.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping over vless tls");
    }

    // --- TEST B: VLESS + TLS UDP relay ---
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap();
        let mut tls = tls_connector.connect(sni, tcp).await.unwrap();

        let dest = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), udp_echo_addr.port());
        let header = encode_request_header(&client_uuid, "", &VlessCommand::Udp(dest)).unwrap();
        let payload = b"udp-datagram-hello";

        tls.write_all(&header).await.unwrap();
        tls.write_all(&(payload.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tls.write_all(payload).await.unwrap();
        tls.flush().await.unwrap();

        let mut resp_hdr = [0u8; 2];
        tls.read_exact(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);

        let mut len_buf = [0u8; 2];
        tls.read_exact(&mut len_buf).await.unwrap();
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        assert_eq!(resp_len, payload.len());

        let mut resp_payload = vec![0u8; resp_len];
        tls.read_exact(&mut resp_payload).await.unwrap();
        assert_eq!(&resp_payload, payload);
    }

    // --- TEST C: Active HTTP probe falls back cleanly to fallback backend ---
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap();
        let mut tls = tls_connector.connect(sni, tcp).await.unwrap();

        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        tls.flush().await.unwrap();

        let mut resp = Vec::new();
        let mut buf = [0u8; 256];
        let n = tls.read(&mut buf).await.unwrap();
        resp.extend_from_slice(&buf[..n]);
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.contains("hello-nginx"),
            "expected fallback HTTP response, got: {resp_str}"
        );
    }

    // --- TEST D: Routing rule to blackhole drops blocked domain ---
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap();
        let mut tls = tls_connector.connect(sni, tcp).await.unwrap();

        let dest = Destination::tcp(Address::Domain("blocked.test".into()), 443);
        let header = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tls.write_all(&header).await.unwrap();
        tls.flush().await.unwrap();

        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap_or(0);
        assert_eq!(
            n, 0,
            "blocked domain must be closed without VLESS response header"
        );
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}
