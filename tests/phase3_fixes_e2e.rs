//! Regression tests for the Phase 3 review: live stats, Shadowsocks 2022 multi-user (SIP023),
//! replay protection and large chunks, Trojan UDP to several destinations.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use ring::aead::{Aad, Nonce};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::shadowsocks::{
    encode_ss2022_client_handshake_eih, read_ss2022_server_response, Ss2022Cipher,
};
use oxray::protocol::trojan::{encode_socks5_addr, encode_trojan_request, TrojanCommand};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;
use oxray::transport::tls::ensure_crypto_provider;

struct Running {
    addrs: Vec<SocketAddr>,
    api: Option<SocketAddr>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn start(cfg: serde_json::Value) -> Running {
    let cfg = XrayConfig::from_json_str(&cfg.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let addrs = server.bound_addrs().into_iter().map(|(_, a)| a).collect();
    let api = server.api_addr();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = rx.await;
            })
            .await;
    });
    Running {
        addrs,
        api,
        shutdown: Some(tx),
    }
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Target that reports how many bytes each connection sent before closing.
async fn spawn_tcp_sink() -> (SocketAddr, mpsc::Receiver<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut total = 0;
                let mut buf = [0u8; 16384];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                let _ = tx.send(total).await;
            });
        }
    });
    (addr, rx)
}

async fn spawn_udp_echo(tag: &'static str) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let mut reply = tag.as_bytes().to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&reply, from).await;
        }
    });
    addr
}

/// GET /api/v1/stats and return `name -> value`.
async fn rest_stats(api: SocketAddr, pattern: &str) -> std::collections::HashMap<String, i64> {
    let mut tcp = TcpStream::connect(api).await.unwrap();
    let req = format!(
        "GET /api/v1/stats?pattern={pattern} HTTP/1.0\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let body = text.split("\r\n\r\n").nth(1).unwrap();
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    v["stats"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["name"].as_str().unwrap().to_string(),
                s["value"].as_i64().unwrap(),
            )
        })
        .collect()
}

fn le_nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(n)
}

fn key16() -> [u8; 16] {
    let mut k = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

#[tokio::test]
async fn ss2022_multi_user_identity_headers_replay_and_large_chunks() {
    let echo = spawn_tcp_echo().await;
    let (sink, mut sink_rx) = spawn_tcp_sink().await;
    let (ipsk, alice, bob) = (key16(), key16(), key16());

    let node = start(serde_json::json!({
        "stats": {},
        "api": { "tag": "api", "listen": "127.0.0.1:0" },
        "inbounds": [{
            "tag": "ss-in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "password": STANDARD.encode(ipsk),
                "clients": [
                    { "password": STANDARD.encode(alice), "email": "alice@test" },
                    { "password": STANDARD.encode(bob), "email": "bob@test" }
                ]
            }
        }],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    }))
    .await;
    let server = node.addrs[0];
    let cipher = Ss2022Cipher::Aes128Gcm;
    let to_echo = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo.port());

    // Each user authenticates through its identity header; the reply uses that user's key.
    for (name, upsk) in [("alice", alice), ("bob", bob)] {
        let msg = format!("hello-{name}");
        let (wire, salt, _, _) =
            encode_ss2022_client_handshake_eih(cipher, &ipsk, &upsk, &to_echo, msg.as_bytes())
                .unwrap();
        let mut tcp = TcpStream::connect(server).await.unwrap();
        tcp.write_all(&wire).await.unwrap();
        let resp = read_ss2022_server_response(&mut tcp, cipher, &upsk, &salt)
            .await
            .unwrap();
        assert_eq!(resp, msg.as_bytes());

        // Replaying the same request is rejected.
        let mut replay = TcpStream::connect(server).await.unwrap();
        replay.write_all(&wire).await.unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            replay.read(&mut buf).await.unwrap_or(0),
            0,
            "replay accepted"
        );
    }

    // A key that is not configured is refused.
    let (wire, _, _, _) =
        encode_ss2022_client_handshake_eih(cipher, &ipsk, &key16(), &to_echo, b"x").unwrap();
    let mut tcp = TcpStream::connect(server).await.unwrap();
    tcp.write_all(&wire).await.unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(
        tcp.read(&mut buf).await.unwrap_or(0),
        0,
        "unknown user accepted"
    );

    // SIP022 allows payload chunks up to 0xFFFF bytes.
    let to_sink = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), sink.port());
    let (wire, _, key, next) =
        encode_ss2022_client_handshake_eih(cipher, &ipsk, &alice, &to_sink, b"x").unwrap();
    let mut tcp = TcpStream::connect(server).await.unwrap();
    tcp.write_all(&wire).await.unwrap();
    let big = vec![0x5au8; 60_000];
    let mut len = (big.len() as u16).to_be_bytes().to_vec();
    key.seal_in_place_append_tag(le_nonce(next), Aad::empty(), &mut len)
        .unwrap();
    let mut payload = big.clone();
    key.seal_in_place_append_tag(le_nonce(next + 1), Aad::empty(), &mut payload)
        .unwrap();
    tcp.write_all(&len).await.unwrap();
    tcp.write_all(&payload).await.unwrap();
    tcp.shutdown().await.unwrap();
    let received = tokio::time::timeout(std::time::Duration::from_secs(5), sink_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, 1 + big.len(), "large chunk was not forwarded");

    let stats = rest_stats(node.api.unwrap(), "user").await;
    assert!(stats["user>>>alice@test>>>traffic>>>uplink"] > 60_000);
    assert!(stats["user>>>bob@test>>>traffic>>>uplink"] > 0);
}

#[tokio::test]
async fn stats_are_live_while_a_connection_is_open() {
    let echo = spawn_tcp_echo().await;
    let uuid = Uuid::new_v4();
    let node = start(serde_json::json!({
        "stats": {},
        "api": { "tag": "api", "listen": "127.0.0.1:0" },
        "inbounds": [{
            "tag": "vless-in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": { "clients": [{ "id": uuid.to_string(), "email": "live@test" }], "decryption": "none" }
        }],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    }))
    .await;

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo.port());
    let mut tcp = TcpStream::connect(node.addrs[0]).await.unwrap();
    tcp.write_all(&encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap())
        .await
        .unwrap();
    let data = vec![7u8; 5000];
    tcp.write_all(&data).await.unwrap();
    let mut got = vec![0u8; 2 + data.len()];
    tcp.read_exact(&mut got).await.unwrap();

    // The connection is still open: counters must already show the traffic.
    let stats = rest_stats(node.api.unwrap(), "live@test").await;
    assert!(stats["user>>>live@test>>>traffic>>>uplink"] >= 5000);
    assert!(stats["user>>>live@test>>>traffic>>>downlink"] >= 5000);
    drop(tcp);
}

fn test_cert() -> (Vec<String>, Vec<String>, CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    (
        cert.cert.pem().lines().map(String::from).collect(),
        cert.key_pair
            .serialize_pem()
            .lines()
            .map(String::from)
            .collect(),
        cert.cert.der().clone(),
    )
}

#[tokio::test]
async fn trojan_udp_packets_go_to_their_own_destinations() {
    ensure_crypto_provider();
    let (cert, key, der) = test_cert();
    let echo_a = spawn_udp_echo("A:").await;
    let echo_b = spawn_udp_echo("B:").await;
    let node = start(serde_json::json!({
        "inbounds": [{
            "tag": "trojan-in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
            "settings": { "clients": [{ "password": "pw", "email": "t@test" }] },
            "streamSettings": { "network": "tcp", "security": "tls",
                "tlsSettings": { "certificates": [{ "certificate": cert, "key": key }] } }
        }],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    }))
    .await;

    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    let connector = TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let tcp = TcpStream::connect(node.addrs[0]).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();

    let dest = |a: SocketAddr| Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), a.port());
    tls.write_all(&encode_trojan_request(
        "pw",
        &TrojanCommand::Udp(dest(echo_a)),
    ))
    .await
    .unwrap();

    for (target, payload, expect) in [
        (echo_a, &b"one"[..], &b"A:one"[..]),
        (echo_b, b"two", b"B:two"),
        (echo_a, b"three", b"A:three"),
    ] {
        let mut pkt = encode_socks5_addr(&dest(target));
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt.extend_from_slice(b"\r\n");
        pkt.extend_from_slice(payload);
        tls.write_all(&pkt).await.unwrap();

        // Reply: [atyp=1][ip:4][port:2][len:2][CRLF][payload]
        let mut hdr = [0u8; 11];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x01);
        assert_eq!(u16::from_be_bytes([hdr[5], hdr[6]]), target.port());
        let n = u16::from_be_bytes([hdr[7], hdr[8]]) as usize;
        let mut body = vec![0u8; n];
        tls.read_exact(&mut body).await.unwrap();
        assert_eq!(body, expect);
    }
}
