use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::protocol::vmess::VmessTestClient;
use oxray::server::Server;
use oxray::transport::tls::ensure_crypto_provider;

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

fn build_tls_connector(cert_der: CertificateDer<'static>) -> TlsConnector {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

// ---------- Test 1: VMess AEAD (AES-128-GCM + ChaCha20-Poly1305) + Anti-Replay + Access Log ----------

#[tokio::test]
async fn vmess_aead_aes128_gcm_chacha20_replay_and_access_log_e2e() {
    let client_uuid = Uuid::new_v4();
    let echo_addr = spawn_tcp_echo().await;
    let access_log_path = std::env::temp_dir().join(format!("oxray_access_{}.log", Uuid::new_v4()));

    let cfg_json = serde_json::json!({
        "log": {
            "loglevel": "warning",
            "access": access_log_path.to_str().unwrap()
        },
        "stats": {},
        "inbounds": [
            {
                "tag": "vmess-in",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vmess",
                "settings": {
                    "clients": [{
                        "id": client_uuid.to_string(),
                        "alterId": 0,
                        "email": "vmess@oxray.dev"
                    }]
                }
            }
        ],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    });

    let cfg = XrayConfig::from_json_str(&cfg_json.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let (_, server_addr) = server.bound_addrs()[0];
    let stats = server.stats().unwrap();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());

    // 1a. VMess AEAD with AES-128-GCM (sec = 3)
    let (wire_aes, client_aes) = VmessTestClient::build_request(&client_uuid, &dest, 3).unwrap();
    {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        tcp.write_all(&wire_aes).await.unwrap();
        let echoed = client_aes
            .send_and_recv(&mut tcp, b"hello-vmess-aes128-gcm")
            .await
            .unwrap();
        assert_eq!(&echoed, b"hello-vmess-aes128-gcm");
    }

    // 1a'. The options real Xray clients send (0x0d: ChunkStream | ChunkMasking |
    // GlobalPadding), so both directions carry SHAKE-derived padding.
    for sec in [3u8, 4] {
        let (wire, client) =
            VmessTestClient::build_request_with_opt(&client_uuid, &dest, sec, 0x0d).unwrap();
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        tcp.write_all(&wire).await.unwrap();
        let echoed = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.send_and_recv(&mut tcp, b"hello-vmess-global-padding"),
        )
        .await
        .expect("VMess with GlobalPadding stalled")
        .unwrap();
        assert_eq!(&echoed, b"hello-vmess-global-padding", "security {sec}");
    }

    // 1b. Replaying the exact same VMess AuthID is rejected
    {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        tcp.write_all(&wire_aes).await.unwrap();
        tcp.flush().await.unwrap();
        let mut buf = [0u8; 32];
        assert_eq!(
            tcp.read(&mut buf).await.unwrap_or(0),
            0,
            "replayed VMess AuthID must be rejected"
        );
    }

    // 1c. VMess AEAD with ChaCha20-Poly1305 (sec = 4)
    {
        let (wire_chacha, client_chacha) =
            VmessTestClient::build_request(&client_uuid, &dest, 4).unwrap();
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        tcp.write_all(&wire_chacha).await.unwrap();
        let echoed = client_chacha
            .send_and_recv(&mut tcp, b"hello-vmess-chacha20")
            .await
            .unwrap();
        assert_eq!(&echoed, b"hello-vmess-chacha20");
    }

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Verify stats recorded and access log file written
    assert!(
        stats
            .get("user>>>vmess@oxray.dev>>>traffic>>>uplink", false)
            .unwrap_or(0)
            > 0
    );
    let log_content = std::fs::read_to_string(&access_log_path).unwrap();
    assert!(
        log_content.contains("[vmess-in -> direct]")
            && log_content.contains("email: vmess@oxray.dev"),
        "unexpected access log content: {log_content}"
    );

    let _ = std::fs::remove_file(&access_log_path);
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 2: Built-in UDP DNS + Static Hosts + `domainStrategy: "IPIfNonMatch"` ----------

#[tokio::test]
async fn dns_ipifnonmatch_blocks_private_rebinding_e2e() {
    let client_uuid = Uuid::new_v4();

    // Start a mock RFC 1035 UDP DNS server that answers `127.0.0.1` for every A query
    let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
            if n < 12 {
                continue;
            }
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[7] = 1; // ANCOUNT=1
                         // Pointer to question name (0xc00c), Type A (1), Class IN (1), TTL 60, len 4, 127.0.0.1
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0,
                1,
            ]);
            let _ = dns_sock.send_to(&resp, peer).await;
        }
    });

    let cfg_json = serde_json::json!({
        "dns": {
            "hosts": {
                "hosts-private.test": "10.0.0.5"
            },
            "servers": [dns_addr.to_string()],
            "queryStrategy": "UseIPv4"
        },
        "inbounds": [
            {
                "tag": "vless-dns",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": client_uuid.to_string() }],
                    "decryption": "none"
                }
            }
        ],
        "outbounds": [
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                { "ip": ["geoip:private"], "outboundTag": "block" }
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

    // Both UDP-resolved `rebind.example` (-> 127.0.0.1) and static host `hosts-private.test` (-> 10.0.0.5)
    // must be blocked by `geoip:private` under `domainStrategy: "IPIfNonMatch"`!
    for domain in ["rebind.example", "hosts-private.test"] {
        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        let dest = Destination::tcp(Address::Domain(domain.into()), 80);
        let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tcp.write_all(&hdr).await.unwrap();
        tcp.flush().await.unwrap();

        let mut buf = [0u8; 16];
        assert_eq!(
            tcp.read(&mut buf).await.unwrap_or(0),
            0,
            "domain '{domain}' resolving to private IP must be blocked"
        );
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 3: Zero-Downtime TLS Certificate Hot Reload ----------

#[tokio::test]
async fn tls_hot_reload_swaps_cert_without_restarting_e2e() {
    let client_uuid = Uuid::new_v4();
    let echo_addr = spawn_tcp_echo().await;

    let tmp_dir = std::env::temp_dir();
    let cert_path = tmp_dir.join(format!("oxray_reload_cert_{}.pem", Uuid::new_v4()));
    let key_path = tmp_dir.join(format!("oxray_reload_key_{}.pem", Uuid::new_v4()));

    let cert_v1 = rcgen::generate_simple_self_signed(vec!["v1.oxray.test".into()]).unwrap();
    std::fs::write(&cert_path, cert_v1.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_v1.key_pair.serialize_pem()).unwrap();

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "vless-hot-tls",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": client_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{
                            "certificateFile": cert_path.to_str().unwrap(),
                            "keyFile": key_path.to_str().unwrap()
                        }]
                    }
                }
            }
        ],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    });

    let cfg = XrayConfig::from_json_str(&cfg_json.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let (_, server_addr) = server.bound_addrs()[0];
    let reload_handle = server.tls_reload_handle();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 3a. Connect using cert v1
    {
        let connector = build_tls_connector(cert_v1.cert.der().clone());
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("v1.oxray.test").unwrap(), tcp)
            .await
            .unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tls.write_all(&hdr).await.unwrap();
        tls.write_all(b"cert-v1").await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; 9];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[2..], b"cert-v1");
    }

    // 3b. Overwrite cert/key on disk with cert v2 and hot-reload (same mechanism as SIGHUP)
    let cert_v2 = rcgen::generate_simple_self_signed(vec!["v2.oxray.test".into()]).unwrap();
    std::fs::write(&cert_path, cert_v2.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_v2.key_pair.serialize_pem()).unwrap();
    reload_handle.reload_all().unwrap();

    // 3c. New connection trusting ONLY cert v2 succeeds immediately on the same listener!
    {
        let connector = build_tls_connector(cert_v2.cert.der().clone());
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("v2.oxray.test").unwrap(), tcp)
            .await
            .unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tls.write_all(&hdr).await.unwrap();
        tls.write_all(b"cert-v2").await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; 9];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[2..], b"cert-v2");
    }

    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}
