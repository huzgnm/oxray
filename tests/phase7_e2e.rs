use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp as smol_tcp, udp as smol_udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use uuid::Uuid;

use oxray::api::{
    decode_online_ip_list_response, encode_alter_inbound_add_ss2022,
    encode_alter_inbound_remove_user, encode_query_stats_request,
};
use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::outbound::wireguard::generate_wg_keypair;
use oxray::protocol::shadowsocks::{
    decode_ss2022_udp_server_packet, encode_ss2022_eih_client_handshake,
    encode_ss2022_eih_udp_packet, generate_ss2022_psk, read_ss2022_server_response, Ss2022Cipher,
};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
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

// ---------- In-process WireGuard/WARP peer for E2E verification ----------

struct MockIpDev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct MockRx(Vec<u8>);
impl RxToken for MockRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MockTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for MockTx<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for MockIpDev {
    type RxToken<'a> = MockRx;
    type TxToken<'a> = MockTx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((MockRx(p), MockTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MockTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1280;
        c
    }
}

/// Spawns a real WireGuard peer on `127.0.0.1:0` hosting TCP echo on `10.99.0.1:8080`
/// and UDP echo on `10.99.0.1:8081` inside the encrypted tunnel, asserting WARP `reserved` bytes.
async fn spawn_mock_warp_peer(
    peer_priv_b64: &str,
    client_pub_b64: &str,
    expected_reserved: [u8; 3],
) -> (SocketAddr, Arc<AtomicUsize>) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local_addr = udp.local_addr().unwrap();
    let reserved_matches = Arc::new(AtomicUsize::new(0));
    let reserved_counter = Arc::clone(&reserved_matches);

    let priv_bytes: [u8; 32] = STANDARD.decode(peer_priv_b64).unwrap().try_into().unwrap();
    let pub_bytes: [u8; 32] = STANDARD.decode(client_pub_b64).unwrap().try_into().unwrap();

    tokio::spawn(async move {
        let mut tunn = Tunn::new(
            StaticSecret::from(priv_bytes),
            PublicKey::from(pub_bytes),
            None,
            None,
            2,
            None,
        );
        let started = StdInstant::now();
        let now_smol = |s: StdInstant| SmolInstant::from_millis(s.elapsed().as_millis() as i64);

        let mut dev = MockIpDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0x5152_5354;
        let mut iface = Interface::new(cfg, &mut dev, now_smol(started));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(10, 99, 0, 1)),
                24,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 99, 0, 2));

        let mut sockets = SocketSet::new(vec![]);
        let tcp_rx = smol_tcp::SocketBuffer::new(vec![0u8; 32768]);
        let tcp_tx = smol_tcp::SocketBuffer::new(vec![0u8; 32768]);
        let mut tcp_sock = smol_tcp::Socket::new(tcp_rx, tcp_tx);
        tcp_sock.listen(8080).unwrap();
        let tcp_handle = sockets.add(tcp_sock);

        let udp_rx = smol_udp::PacketBuffer::new(
            vec![smol_udp::PacketMetadata::EMPTY; 32],
            vec![0u8; 32768],
        );
        let udp_tx = smol_udp::PacketBuffer::new(
            vec![smol_udp::PacketMetadata::EMPTY; 32],
            vec![0u8; 32768],
        );
        let mut udp_sock = smol_udp::Socket::new(udp_rx, udp_tx);
        udp_sock.bind(8081).unwrap();
        let udp_handle = sockets.add(udp_sock);

        let mut in_buf = vec![0u8; 65535];
        let mut scratch = vec![0u8; 65535];
        let mut client_udp_addr: Option<SocketAddr> = None;

        loop {
            tokio::select! {
                res = udp.recv_from(&mut in_buf) => {
                    let Ok((n, from)) = res else { break };
                    client_udp_addr = Some(from);
                    if n >= 4 && in_buf[1..4] == expected_reserved {
                        reserved_counter.fetch_add(1, Ordering::Relaxed);
                        in_buf[1..4].copy_from_slice(&[0, 0, 0]);
                    }
                    match tunn.decapsulate(Some(from.ip()), &in_buf[..n], &mut scratch) {
                        TunnResult::WriteToNetwork(resp) => {
                            if resp.len() >= 4 {
                                resp[1..4].copy_from_slice(&expected_reserved);
                            }
                            let _ = udp.send_to(resp, from).await;
                            while let TunnResult::WriteToNetwork(q) =
                                tunn.decapsulate(None, &[], &mut scratch)
                            {
                                if q.len() >= 4 {
                                    q[1..4].copy_from_slice(&expected_reserved);
                                }
                                let _ = udp.send_to(q, from).await;
                            }
                        }
                        TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                            dev.rx.push_back(ip_pkt.to_vec());
                        }
                        _ => {}
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }

            for _ in 0..2 {
                let _ = iface.poll(now_smol(started), &mut dev, &mut sockets);

                // TCP echo on 10.99.0.1:8080
                let ts = sockets.get_mut::<smol_tcp::Socket>(tcp_handle);
                let mut tmp = [0u8; 4096];
                while ts.can_recv() && ts.can_send() {
                    if let Ok(n) = ts.recv_slice(&mut tmp) {
                        if n == 0 {
                            break;
                        }
                        let _ = ts.send_slice(&tmp[..n]);
                    } else {
                        break;
                    }
                }

                // UDP echo on 10.99.0.1:8081
                let us = sockets.get_mut::<smol_udp::Socket>(udp_handle);
                while us.can_recv() && us.can_send() {
                    if let Ok((data, meta)) = us.recv() {
                        let copy = data.to_vec();
                        let _ = us.send_slice(&copy, meta);
                    } else {
                        break;
                    }
                }

                let _ = iface.poll(now_smol(started), &mut dev, &mut sockets);

                if let Some(peer) = client_udp_addr {
                    while let Some(ip_pkt) = dev.tx.pop_front() {
                        if let TunnResult::WriteToNetwork(wg_pkt) =
                            tunn.encapsulate(&ip_pkt, &mut scratch)
                        {
                            if wg_pkt.len() >= 4 {
                                wg_pkt[1..4].copy_from_slice(&expected_reserved);
                            }
                            let _ = udp.send_to(wg_pkt, peer).await;
                        }
                    }
                }
            }
        }
    });

    (local_addr, reserved_matches)
}

#[tokio::test]
async fn wireguard_warp_outbound_tcp_and_udp_e2e() {
    let (client_priv, client_pub) = generate_wg_keypair();
    let (peer_priv, peer_pub) = generate_wg_keypair();
    let reserved = [0x12u8, 0x34, 0x56];
    let (wg_peer_addr, reserved_hits) =
        spawn_mock_warp_peer(&peer_priv, &client_pub, reserved).await;

    let uuid = Uuid::new_v4();
    let config_json = format!(
        r#"{{
            "inbounds": [{{
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{uuid}", "email": "warp@oxray.dev" }}],
                    "decryption": "none"
                }}
            }}],
            "outbounds": [{{
                "tag": "warp",
                "protocol": "wireguard",
                "settings": {{
                    "secretKey": "{client_priv}",
                    "address": ["10.99.0.2/24"],
                    "mtu": 1280,
                    "reserved": [18, 52, 86],
                    "peers": [{{
                        "publicKey": "{peer_pub}",
                        "endpoint": "{wg_peer_addr}",
                        "allowedIPs": ["0.0.0.0/0"],
                        "keepAlive": 25
                    }}]
                }}
            }}]
        }}"#
    );

    let cfg = XrayConfig::from_json_str(&config_json).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let inbound_addr = server.bound_addrs()[0].1;
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    // 1. VLESS TCP -> WireGuard/WARP outbound -> 10.99.0.1:8080 TCP echo
    let mut tcp = TcpStream::connect(inbound_addr).await.unwrap();
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::new(10, 99, 0, 1)), 8080);
    let hdr = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    tcp.write_all(&hdr).await.unwrap();
    tcp.write_all(b"hello-over-wireguard-warp").await.unwrap();
    tcp.flush().await.unwrap();

    let mut vless_resp = [0u8; 2];
    tcp.read_exact(&mut vless_resp).await.unwrap();
    assert_eq!(vless_resp, [0x00, 0x00]);

    let mut echo = [0u8; 25];
    tcp.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"hello-over-wireguard-warp");
    drop(tcp);

    // 2. VLESS UDP -> WireGuard/WARP outbound -> 10.99.0.1:8081 UDP echo
    let mut udp_s = TcpStream::connect(inbound_addr).await.unwrap();
    let udest = Destination::udp(Address::Ipv4(Ipv4Addr::new(10, 99, 0, 1)), 8081);
    let uhdr = encode_request_header(&uuid, "", &VlessCommand::Udp(udest)).unwrap();
    udp_s.write_all(&uhdr).await.unwrap();
    let msg = b"udp-over-warp";
    udp_s
        .write_all(&(msg.len() as u16).to_be_bytes())
        .await
        .unwrap();
    udp_s.write_all(msg).await.unwrap();
    udp_s.flush().await.unwrap();

    let mut ur = [0u8; 2];
    udp_s.read_exact(&mut ur).await.unwrap();
    assert_eq!(ur, [0x00, 0x00]);
    let mut ulen = [0u8; 2];
    udp_s.read_exact(&mut ulen).await.unwrap();
    let mut uecho = vec![0u8; u16::from_be_bytes(ulen) as usize];
    udp_s.read_exact(&mut uecho).await.unwrap();
    assert_eq!(uecho, msg);

    // 3. XUDP (VLESS Mux) -> WireGuard: how Xray clients actually send UDP. Packets go
    //    through the shared UDP NAT, which must forward them into the tunnel.
    {
        use oxray::protocol::mux::{encode_frame, parse_meta};
        let mut m = TcpStream::connect(inbound_addr).await.unwrap();
        let mux_hdr = encode_request_header(&uuid, "", &VlessCommand::Mux).unwrap();
        m.write_all(&mux_hdr).await.unwrap();
        let target = Destination::udp(Address::Ipv4(Ipv4Addr::new(10, 99, 0, 1)), 8081);
        m.write_all(&encode_frame(
            1,
            0x01,
            0,
            Some(&target),
            Some(b"xudp-over-warp"),
        ))
        .await
        .unwrap();
        let mut resp = [0u8; 2];
        m.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x00, 0x00]);
        let got = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let mut len = [0u8; 2];
                m.read_exact(&mut len).await.unwrap();
                let mut meta = vec![0u8; u16::from_be_bytes(len) as usize];
                m.read_exact(&mut meta).await.unwrap();
                let meta = parse_meta(&meta).unwrap();
                if meta.option & 0x01 == 0 {
                    continue;
                }
                m.read_exact(&mut len).await.unwrap();
                let mut data = vec![0u8; u16::from_be_bytes(len) as usize];
                m.read_exact(&mut data).await.unwrap();
                return (meta, data);
            }
        })
        .await
        .expect("XUDP reply through WireGuard never arrived");
        assert_eq!(got.0.target, Some(target));
        assert_eq!(got.1, b"xudp-over-warp");
    }

    assert!(
        reserved_hits.load(Ordering::Relaxed) >= 2,
        "expected WARP reserved header bytes on WireGuard packets"
    );

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}

#[tokio::test]
async fn shadowsocks_2022_multi_user_eih_tcp_udp_and_grpc_crud() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;

    let server_psk_b64 = generate_ss2022_psk(16);
    let alice_psk_b64 = generate_ss2022_psk(16);
    let bob_psk_b64 = generate_ss2022_psk(16);
    let server_psk = STANDARD.decode(&server_psk_b64).unwrap();
    let alice_psk = STANDARD.decode(&alice_psk_b64).unwrap();
    let bob_psk = STANDARD.decode(&bob_psk_b64).unwrap();

    let config_json = format!(
        r#"{{
            "stats": {{}},
            "api": {{
                "tag": "api",
                "listen": "127.0.0.1:0",
                "services": ["StatsService", "HandlerService"]
            }},
            "inbounds": [{{
                "tag": "ss-multi",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "shadowsocks",
                "settings": {{
                    "method": "2022-blake3-aes-128-gcm",
                    "password": "{server_psk_b64}",
                    "network": "tcp,udp",
                    "clients": [
                        {{ "password": "{alice_psk_b64}", "email": "alice@oxray.dev" }}
                    ]
                }}
            }}],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
        }}"#
    );

    let cfg = XrayConfig::from_json_str(&config_json).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let ss_addr = server.bound_addrs()[0].1;
    let api_addr = server.api_addr().unwrap();
    let stats = server.stats().unwrap();
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    // 1. Alice TCP over EIH
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), tcp_echo.port());
    let (wire, salt, _, _) = encode_ss2022_eih_client_handshake(
        Ss2022Cipher::Aes128Gcm,
        &server_psk,
        &alice_psk,
        &dest,
        b"alice-eih-tcp",
    )
    .unwrap();
    let mut s = TcpStream::connect(ss_addr).await.unwrap();
    s.write_all(&wire).await.unwrap();
    s.flush().await.unwrap();
    let reply = read_ss2022_server_response(&mut s, Ss2022Cipher::Aes128Gcm, &alice_psk, &salt)
        .await
        .unwrap();
    assert_eq!(reply, b"alice-eih-tcp");
    drop(s);

    // 2. Alice UDP over EIH
    let udest = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), udp_echo.port());
    let udp_pkt = encode_ss2022_eih_udp_packet(
        Ss2022Cipher::Aes128Gcm,
        &server_psk,
        &alice_psk,
        0x1122_3344_5566_7788,
        0,
        &udest,
        b"alice-eih-udp",
    )
    .unwrap();
    let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli_udp.send_to(&udp_pkt, ss_addr).await.unwrap();
    let mut rbuf = [0u8; 2048];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let (_, ureply) = decode_ss2022_udp_server_packet(
        Ss2022Cipher::Aes128Gcm,
        &alice_psk,
        0x1122_3344_5566_7788,
        &rbuf[..rn],
    )
    .unwrap();
    assert_eq!(ureply, b"alice-eih-udp");

    // 3. Dynamically add Bob via gRPC HandlerService/AlterInbound
    let add_pb = encode_alter_inbound_add_ss2022("ss-multi", "bob@oxray.dev", &bob_psk_b64);
    let (status, _) = grpc_call(
        api_addr,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &add_pb,
    )
    .await;
    assert_eq!(status, 0);

    // Bob TCP succeeds after dynamic add
    let (b_wire, b_salt, _, _) = encode_ss2022_eih_client_handshake(
        Ss2022Cipher::Aes128Gcm,
        &server_psk,
        &bob_psk,
        &dest,
        b"bob-eih-live",
    )
    .unwrap();
    let mut bs = TcpStream::connect(ss_addr).await.unwrap();
    bs.write_all(&b_wire).await.unwrap();
    bs.flush().await.unwrap();
    let b_reply = read_ss2022_server_response(&mut bs, Ss2022Cipher::Aes128Gcm, &bob_psk, &b_salt)
        .await
        .unwrap();
    assert_eq!(b_reply, b"bob-eih-live");
    drop(bs);

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        stats
            .get("user>>>alice@oxray.dev>>>traffic>>>uplink", false)
            .unwrap_or(0)
            > 0
    );
    assert!(
        stats
            .get("user>>>bob@oxray.dev>>>traffic>>>uplink", false)
            .unwrap_or(0)
            > 0
    );

    // 4. Remove Bob via gRPC and verify rejection
    let rem_pb = encode_alter_inbound_remove_user("ss-multi", "bob@oxray.dev");
    let (rstatus, _) = grpc_call(
        api_addr,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &rem_pb,
    )
    .await;
    assert_eq!(rstatus, 0);

    let (b_wire2, b_salt2, _, _) = encode_ss2022_eih_client_handshake(
        Ss2022Cipher::Aes128Gcm,
        &server_psk,
        &bob_psk,
        &dest,
        b"bob-revoked",
    )
    .unwrap();
    let mut bs2 = TcpStream::connect(ss_addr).await.unwrap();
    bs2.write_all(&b_wire2).await.unwrap();
    bs2.flush().await.unwrap();
    assert!(
        read_ss2022_server_response(&mut bs2, Ss2022Cipher::Aes128Gcm, &bob_psk, &b_salt2)
            .await
            .is_err()
    );

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}

#[tokio::test]
async fn online_ip_list_grpc_and_connection_limit_enforcement() {
    let echo_addr = spawn_tcp_echo().await;
    let uuid = Uuid::new_v4();

    let config_json = format!(
        r#"{{
            "stats": {{}},
            "policy": {{
                "levels": {{
                    "0": {{
                        "maxConnections": 1,
                        "maxIps": 1
                    }}
                }}
            }},
            "api": {{
                "tag": "api",
                "listen": "127.0.0.1:0",
                "services": ["StatsService"]
            }},
            "inbounds": [{{
                "tag": "vless-lim",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{uuid}", "email": "limited@oxray.dev", "level": 0 }}],
                    "decryption": "none"
                }}
            }}],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
        }}"#
    );

    let cfg = XrayConfig::from_json_str(&config_json).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let inbound_addr = server.bound_addrs()[0].1;
    let api_addr = server.api_addr().unwrap();
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    // Connection #1 succeeds and stays open
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest.clone())).unwrap();
    let mut c1 = TcpStream::connect(inbound_addr).await.unwrap();
    c1.write_all(&hdr).await.unwrap();
    c1.write_all(b"ping1").await.unwrap();
    c1.flush().await.unwrap();
    let mut r1 = [0u8; 7];
    c1.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1[..2], &[0, 0]);
    assert_eq!(&r1[2..], b"ping1");

    // Query gRPC GetStatsOnlineIpList while c1 is open
    let ip_req = encode_query_stats_request("user>>>limited@oxray.dev>>>online", false);
    let (status, pb_resp) = grpc_call(
        api_addr,
        "/xray.app.stats.command.StatsService/GetStatsOnlineIpList",
        &ip_req,
    )
    .await;
    assert_eq!(status, 0);
    let (name, ips) = decode_online_ip_list_response(&pb_resp);
    assert_eq!(name, "user>>>limited@oxray.dev>>>online");
    assert_eq!(ips.len(), 1);
    assert_eq!(ips[0].0, IpAddr::V4(Ipv4Addr::LOCALHOST).to_string());

    // Connection #2 is rejected due to maxConnections=1
    let mut c2 = TcpStream::connect(inbound_addr).await.unwrap();
    c2.write_all(&hdr).await.unwrap();
    c2.write_all(b"ping2").await.unwrap();
    c2.flush().await.unwrap();
    let mut buf2 = [0u8; 16];
    let n2 = c2.read(&mut buf2).await.unwrap_or(0);
    assert_eq!(n2, 0, "second concurrent connection must be rejected");

    // Close c1 -> online IP list empties -> new connection succeeds
    drop(c1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (_, pb_resp_after) = grpc_call(
        api_addr,
        "/xray.app.stats.command.StatsService/GetStatsOnlineIpList",
        &ip_req,
    )
    .await;
    let (_, ips_after) = decode_online_ip_list_response(&pb_resp_after);
    assert!(ips_after.is_empty());

    let mut c3 = TcpStream::connect(inbound_addr).await.unwrap();
    c3.write_all(&hdr).await.unwrap();
    c3.write_all(b"ping3").await.unwrap();
    c3.flush().await.unwrap();
    let mut r3 = [0u8; 7];
    c3.read_exact(&mut r3).await.unwrap();
    assert_eq!(&r3[2..], b"ping3");

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}

async fn spawn_http_connect_proxy(expected_auth: String, hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut cli, _)) = listener.accept().await {
            let auth = expected_auth.clone();
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut b = [0u8; 1];
                while !raw.ends_with(b"\r\n\r\n") && raw.len() < 4096 {
                    if cli.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    raw.push(b[0]);
                }
                let text = String::from_utf8_lossy(&raw);
                if !text.contains(&format!("Proxy-Authorization: {auth}")) {
                    let _ = cli
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                    return;
                }
                let target = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    let _ = cli.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                hits.fetch_add(1, Ordering::Relaxed);
                let _ = cli
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut cli, &mut upstream).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn routing_balancer_round_robin_and_http_connect_outbound() {
    let echo_addr = spawn_tcp_echo().await;
    let expected_auth = format!("Basic {}", STANDARD.encode("admin:secret123"));
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let proxy_a = spawn_http_connect_proxy(expected_auth.clone(), Arc::clone(&hits_a)).await;
    let proxy_b = spawn_http_connect_proxy(expected_auth, Arc::clone(&hits_b)).await;

    let uuid = Uuid::new_v4();
    let config_json = format!(
        r#"{{
            "inbounds": [{{
                "tag": "vless-bal",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{uuid}", "email": "bal@oxray.dev" }}],
                    "decryption": "none"
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "sockopt": {{
                        "tcpNoDelay": true,
                        "tcpKeepAliveInterval": 15,
                        "tcpKeepAliveIdle": 30,
                        "reusePort": true
                    }}
                }}
            }}],
            "outbounds": [
                {{
                    "tag": "http-a",
                    "protocol": "http",
                    "settings": {{
                        "servers": [{{
                            "address": "127.0.0.1",
                            "port": {port_a},
                            "users": [{{ "user": "admin", "pass": "secret123" }}]
                        }}]
                    }}
                }},
                {{
                    "tag": "http-b",
                    "protocol": "http",
                    "settings": {{
                        "servers": [{{
                            "address": "127.0.0.1",
                            "port": {port_b},
                            "users": [{{ "user": "admin", "pass": "secret123" }}]
                        }}]
                    }}
                }}
            ],
            "routing": {{
                "balancers": [{{
                    "tag": "http-pool",
                    "selector": ["http-"],
                    "strategy": {{ "type": "roundRobin" }}
                }}],
                "rules": [{{
                    "type": "field",
                    "inboundTag": ["vless-bal"],
                    "balancerTag": "http-pool"
                }}]
            }}
        }}"#,
        port_a = proxy_a.port(),
        port_b = proxy_b.port()
    );

    let cfg = XrayConfig::from_json_str(&config_json).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let inbound_addr = server.bound_addrs()[0].1;
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap();

    for payload in [b"req-one" as &[u8], b"req-two"] {
        let mut s = TcpStream::connect(inbound_addr).await.unwrap();
        s.write_all(&hdr).await.unwrap();
        s.write_all(payload).await.unwrap();
        s.flush().await.unwrap();
        let mut resp = vec![0u8; 2 + payload.len()];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[2..], payload);
    }

    assert_eq!(hits_a.load(Ordering::Relaxed), 1);
    assert_eq!(hits_b.load(Ordering::Relaxed), 1);

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}
