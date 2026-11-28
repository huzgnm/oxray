use std::net::{Ipv4Addr, SocketAddr};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use uuid::Uuid;

use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::mux::{encode_frame as encode_mux_frame, parse_meta, FrameMeta};

const MUX_STATUS_NEW: u8 = 0x01;
const MUX_STATUS_KEEP: u8 = 0x02;
const MUX_STATUS_END: u8 = 0x03;
const MUX_OPT_DATA: u8 = 0x01;

async fn read_mux_frame_meta(
    r: &mut (impl AsyncReadExt + Unpin),
) -> std::io::Result<Option<FrameMeta>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await?;
    let mut meta = vec![0u8; u16::from_be_bytes(len) as usize];
    r.read_exact(&mut meta).await?;
    Ok(Some(parse_meta(&meta)?))
}
use oxray::protocol::shadowsocks::{
    decode_ss2022_udp_server_packet, encode_ss2022_client_handshake, encode_ss2022_udp_packet,
    read_ss2022_server_response, Ss2022Cipher,
};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;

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

// ---------- Test 1: XHTTP (`stream-one` & out-of-order `packet-up`) ----------

#[tokio::test]
async fn vless_xhttp_stream_one_and_packet_up_e2e() {
    let client_uuid = Uuid::new_v4();
    let echo_addr = spawn_tcp_echo().await;

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "vless-xhttp",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": client_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "none",
                    "xhttpSettings": {
                        "path": "/xhttp",
                        "host": "xhttp.oxray.test"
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

    // 1a. stream-one mode (POST /xhttp over HTTP/2)
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let mut payload =
            encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        payload.extend_from_slice(b"xhttp-stream-one");

        let req = Request::builder()
            .method(Method::POST)
            .uri("http://xhttp.oxray.test/xhttp")
            .header("host", "xhttp.oxray.test")
            .body(Full::new(Bytes::from(payload)))
            .unwrap();

        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..2], &[0x00, 0x00]);
        assert_eq!(&body[2..], b"xhttp-stream-one");
    }

    // 1b. packet-up mode (GET /xhttp/{sid} + out-of-order POST seq=1 before seq=0)
    {
        let sid = Uuid::new_v4().to_string();
        let tcp_get = TcpStream::connect(server_addr).await.unwrap();
        let (mut get_sender, get_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp_get))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = get_conn.await;
        });

        let get_req = Request::builder()
            .method(Method::GET)
            .uri(format!("http://xhttp.oxray.test/xhttp/{sid}"))
            .header("host", "xhttp.oxray.test")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let get_resp = get_sender.send_request(get_req).await.unwrap();
        assert_eq!(get_resp.status(), 200);
        let mut down_body = get_resp.into_body();

        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let mut seq0 = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        seq0.extend_from_slice(b"first-");
        let seq1 = b"second".to_vec();

        // Send seq=1 FIRST, then seq=0 (server must reorder!)
        for (seq, bytes) in [(1u64, seq1), (0u64, seq0)] {
            let tcp_p = TcpStream::connect(server_addr).await.unwrap();
            let (mut ps, pc) = hyper::client::conn::http1::handshake(TokioIo::new(tcp_p))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = pc.await;
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("/xhttp/{sid}/{seq}"))
                .header("host", "xhttp.oxray.test")
                .body(Full::new(Bytes::from(bytes)))
                .unwrap();
            let resp = ps.send_request(req).await.unwrap();
            assert_eq!(resp.status(), 200);
        }

        let mut received = Vec::new();
        while received.len() < 2 + 12 {
            let frame = down_body.frame().await.unwrap().unwrap();
            if let Some(d) = frame.data_ref() {
                received.extend_from_slice(d);
            }
        }
        assert_eq!(&received[..2], &[0x00, 0x00]);
        assert_eq!(&received[2..14], b"first-second");
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 2: VLESS Mux / XUDP (`0x03`) Concurrent TCP + UDP ----------

#[tokio::test]
async fn vless_mux_concurrent_tcp_and_udp_e2e() {
    let client_uuid = Uuid::new_v4();
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "vless-mux",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": client_uuid.to_string(), "email": "mux@oxray.dev" }],
                    "decryption": "none"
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
    let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Mux).unwrap();
    tcp.write_all(&hdr).await.unwrap();

    // Open session 1 (TCP) and session 2 (UDP) concurrently over the same VLESS connection!
    let dest_tcp = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), tcp_echo.port());
    let dest_udp = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), udp_echo.port());

    let f1 = encode_mux_frame(
        1,
        MUX_STATUS_NEW,
        MUX_OPT_DATA,
        Some(&dest_tcp),
        Some(b"mux-tcp-1"),
    );
    let f2 = encode_mux_frame(
        2,
        MUX_STATUS_NEW,
        MUX_OPT_DATA,
        Some(&dest_udp),
        Some(b"mux-udp-2"),
    );
    tcp.write_all(&f1).await.unwrap();
    tcp.write_all(&f2).await.unwrap();
    tcp.flush().await.unwrap();

    // Read VLESS response header [0x00, 0x00]
    let mut resp_hdr = [0u8; 2];
    tcp.read_exact(&mut resp_hdr).await.unwrap();
    assert_eq!(resp_hdr, [0x00, 0x00]);

    let mut got_tcp = Vec::new();
    let mut got_udp = Vec::new();
    while got_tcp.is_empty() || got_udp.is_empty() {
        let meta = read_mux_frame_meta(&mut tcp).await.unwrap().unwrap();
        if meta.status == MUX_STATUS_KEEP && (meta.option & MUX_OPT_DATA) != 0 {
            let mut lbuf = [0u8; 2];
            tcp.read_exact(&mut lbuf).await.unwrap();
            let dlen = u16::from_be_bytes(lbuf) as usize;
            let mut data = vec![0u8; dlen];
            tcp.read_exact(&mut data).await.unwrap();
            if meta.session_id == 1 {
                got_tcp.extend_from_slice(&data);
            } else if meta.session_id == 2 {
                got_udp.extend_from_slice(&data);
            }
        }
    }

    assert_eq!(&got_tcp, b"mux-tcp-1");
    assert_eq!(&got_udp, b"mux-udp-2");

    // Gracefully end both sessions
    tcp.write_all(&encode_mux_frame(1, MUX_STATUS_END, 0, None, None))
        .await
        .unwrap();
    tcp.write_all(&encode_mux_frame(2, MUX_STATUS_END, 0, None, None))
        .await
        .unwrap();

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 3: Multi-Hop Outbound Chaining (VLESS+TLS Relay + SOCKS5 Auth) ----------

async fn spawn_mock_socks5(expected_user: &'static str, expected_pass: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if sock.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Request username/password auth (0x02)
                let _ = sock.write_all(&[0x05, 0x02]).await;
                let mut ver_ulen = [0u8; 2];
                if sock.read_exact(&mut ver_ulen).await.is_err() {
                    return;
                }
                let mut u = vec![0u8; ver_ulen[1] as usize];
                let _ = sock.read_exact(&mut u).await;
                let mut plen = [0u8; 1];
                let _ = sock.read_exact(&mut plen).await;
                let mut p = vec![0u8; plen[0] as usize];
                let _ = sock.read_exact(&mut p).await;
                if u != expected_user.as_bytes() || p != expected_pass.as_bytes() {
                    let _ = sock.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = sock.write_all(&[0x01, 0x00]).await;

                // Read CONNECT request (IPv4 only for mock)
                let mut req = [0u8; 10];
                if sock.read_exact(&mut req).await.is_err() {
                    return;
                }
                let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                let port = u16::from_be_bytes([req[8], req[9]]);
                let Ok(mut remote) = TcpStream::connect((ip, port)).await else {
                    return;
                };
                let _ = sock
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut remote).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn outbound_chaining_vless_tls_and_socks5_e2e() {
    let echo_vless = spawn_tcp_echo().await;
    let echo_socks = spawn_tcp_echo().await;
    let socks_srv = spawn_mock_socks5("warp", "secret").await;

    let exit_uuid = Uuid::new_v4();
    let entry_uuid = Uuid::new_v4();

    // Node B (Exit VLESS+TLS server)
    let cert = rcgen::generate_simple_self_signed(vec!["exit.oxray.test".into()]).unwrap();
    let exit_cfg_json = serde_json::json!({
        "inbounds": [{
            "tag": "exit-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "vless",
            "settings": {
                "clients": [{ "id": exit_uuid.to_string() }],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{
                        "certificate": cert.cert.pem().lines().map(|l| l.to_string()).collect::<Vec<_>>(),
                        "key": cert.key_pair.serialize_pem().lines().map(|l| l.to_string()).collect::<Vec<_>>()
                    }]
                }
            }
        }],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    });
    let exit_server = Server::build(XrayConfig::from_json_str(&exit_cfg_json.to_string()).unwrap())
        .await
        .unwrap();
    let (_, exit_addr) = exit_server.bound_addrs()[0];
    let (exit_stop_tx, exit_stop_rx) = oneshot::channel::<()>();
    let exit_task = tokio::spawn(async move {
        let _ = exit_server
            .run_until(async {
                let _ = exit_stop_rx.await;
            })
            .await;
    });

    // Node A (Entry / Relay node routing echo_vless -> Node B via VLESS+TLS, echo_socks -> SOCKS5)
    let entry_cfg_json = serde_json::json!({
        "inbounds": [{
            "tag": "entry-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "vless",
            "settings": {
                "clients": [{ "id": entry_uuid.to_string() }],
                "decryption": "none"
            }
        }],
        "outbounds": [
            {
                "tag": "relay-vless",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": exit_addr.port(),
                        "users": [{ "id": exit_uuid.to_string(), "encryption": "none" }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "exit.oxray.test",
                        "allowInsecure": true
                    }
                }
            },
            {
                "tag": "warp-socks",
                "protocol": "socks",
                "settings": {
                    "servers": [{
                        "address": "127.0.0.1",
                        "port": socks_srv.port(),
                        "users": [{ "user": "warp", "pass": "secret" }]
                    }]
                }
            }
        ],
        "routing": {
            "rules": [
                { "port": echo_socks.port(), "outboundTag": "warp-socks" }
            ]
        }
    });

    let entry_server =
        Server::build(XrayConfig::from_json_str(&entry_cfg_json.to_string()).unwrap())
            .await
            .unwrap();
    let (_, entry_addr) = entry_server.bound_addrs()[0];
    let (entry_stop_tx, entry_stop_rx) = oneshot::channel::<()>();
    let entry_task = tokio::spawn(async move {
        let _ = entry_server
            .run_until(async {
                let _ = entry_stop_rx.await;
            })
            .await;
    });

    // 3a. Traffic routed through Entry -> VLESS+TLS outbound -> Exit -> echo_vless
    {
        let mut tcp = TcpStream::connect(entry_addr).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_vless.port());
        let hdr = encode_request_header(&entry_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tcp.write_all(&hdr).await.unwrap();
        tcp.write_all(b"multi-hop-vless").await.unwrap();
        tcp.flush().await.unwrap();

        let mut resp = [0u8; 17];
        tcp.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[..2], &[0x00, 0x00]);
        assert_eq!(&resp[2..], b"multi-hop-vless");
    }

    // 3b. Traffic routed through Entry -> SOCKS5 auth outbound -> echo_socks
    {
        let mut tcp = TcpStream::connect(entry_addr).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_socks.port());
        let hdr = encode_request_header(&entry_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tcp.write_all(&hdr).await.unwrap();
        tcp.write_all(b"via-socks5-auth").await.unwrap();
        tcp.flush().await.unwrap();

        let mut resp = [0u8; 17];
        tcp.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[..2], &[0x00, 0x00]);
        assert_eq!(&resp[2..], b"via-socks5-auth");
    }

    let _ = entry_stop_tx.send(());
    let _ = exit_stop_tx.send(());
    let _ = entry_task.await;
    let _ = exit_task.await;
}

// ---------- Test 4: Shadowsocks 2022 ChaCha20 TCP + SIP022 AES-256-GCM UDP + Port Lists ----------

#[tokio::test]
async fn shadowsocks_2022_chacha20_tcp_and_aes256_udp_e2e() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;

    let mut psk_chacha = [0u8; 32];
    let mut psk_aes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut psk_chacha);
    rand::rngs::OsRng.fill_bytes(&mut psk_aes);

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "ss-chacha",
                "listen": "127.0.0.1",
                "port": "0,0",
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-chacha20-poly1305",
                    "password": STANDARD.encode(psk_chacha),
                    "network": "tcp"
                }
            },
            {
                "tag": "ss-aes-udp",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-aes-256-gcm",
                    "password": STANDARD.encode(psk_aes),
                    "network": "tcp,udp"
                }
            }
        ],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    });

    let cfg = XrayConfig::from_json_str(&cfg_json.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let bound = server.bound_addrs();
    // Port list `"0,0"` spawns 2 distinct listeners + 1 listener for ss-aes-udp = 3 total!
    assert_eq!(bound.len(), 3);
    let chacha_addr = bound[0].1;
    let aes_udp_addr = bound[2].1;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 4a. Shadowsocks 2022 ChaCha20-Poly1305 TCP
    {
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), tcp_echo.port());
        let (wire, salt, _, _) = encode_ss2022_client_handshake(
            Ss2022Cipher::ChaCha20Poly1305,
            &psk_chacha,
            &dest,
            b"chacha20-ss2022-ok",
        )
        .unwrap();
        let mut tcp = TcpStream::connect(chacha_addr).await.unwrap();
        tcp.write_all(&wire).await.unwrap();
        tcp.flush().await.unwrap();

        let resp = read_ss2022_server_response(
            &mut tcp,
            Ss2022Cipher::ChaCha20Poly1305,
            &psk_chacha,
            &salt,
        )
        .await
        .unwrap();
        assert_eq!(&resp, b"chacha20-ss2022-ok");
    }

    // 4b. Shadowsocks 2022 AES-256-GCM SIP022 UDP
    {
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_sid = 0x1122_3344_5566_7788u64;
        let target = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), udp_echo.port());
        let pkt = encode_ss2022_udp_packet(
            Ss2022Cipher::Aes256Gcm,
            &psk_aes,
            0x00,
            client_sid,
            None,
            0,
            &target,
            b"sip022-udp-ping",
        )
        .unwrap();
        client_udp.send_to(&pkt, aes_udp_addr).await.unwrap();

        let mut rbuf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client_udp.recv_from(&mut rbuf),
        )
        .await
        .unwrap()
        .unwrap();
        let (_src, payload) = decode_ss2022_udp_server_packet(
            Ss2022Cipher::Aes256Gcm,
            &psk_aes,
            client_sid,
            &rbuf[..n],
        )
        .unwrap();
        assert_eq!(&payload, b"sip022-udp-ping");
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}
