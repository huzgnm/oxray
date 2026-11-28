//! Regression tests for the Phase 5 review: Shadowsocks 2022 UDP replay protection, XHTTP
//! packet-up when the uplink POST overtakes the downlink GET, and XHTTP stream-up.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use uuid::Uuid;

use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::shadowsocks::{
    decode_ss2022_udp_server_packet, encode_ss2022_udp_packet, Ss2022Cipher,
};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;

async fn start(cfg: serde_json::Value) -> (Vec<SocketAddr>, oneshot::Sender<()>) {
    let cfg = XrayConfig::from_json_str(&cfg.to_string()).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let addrs = server.bound_addrs().into_iter().map(|(_, a)| a).collect();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = rx.await;
            })
            .await;
    });
    (addrs, tx)
}

async fn udp_echo() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 2048];
        while let Ok((n, f)) = s.recv_from(&mut b).await {
            let _ = s.send_to(&b[..n], f).await;
        }
    });
    a
}

async fn tcp_echo() -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    a
}

async fn recv_udp(sock: &UdpSocket) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 2048];
    match tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

#[tokio::test]
async fn ss2022_udp_rejects_replayed_packets() {
    let echo = udp_echo().await;
    let psk = [9u8; 32];
    let (addrs, _stop) = start(serde_json::json!({
        "inbounds": [{
            "tag": "ss", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
            "settings": { "method": "2022-blake3-aes-256-gcm", "password": STANDARD.encode(psk), "network": "tcp,udp" }
        }],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    }))
    .await;
    let server = addrs[0];
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sid = 42u64;
    let dest = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo.port());
    let cipher = Ss2022Cipher::Aes256Gcm;

    let pkt0 = encode_ss2022_udp_packet(cipher, &psk, 0, sid, None, 0, &dest, b"zero").unwrap();
    client.send_to(&pkt0, server).await.unwrap();
    let reply = recv_udp(&client)
        .await
        .expect("first packet must be answered");
    let (_, payload) = decode_ss2022_udp_server_packet(cipher, &psk, sid, &reply).unwrap();
    assert_eq!(payload, b"zero");

    // The exact same packet again: dropped.
    client.send_to(&pkt0, server).await.unwrap();
    assert!(
        recv_udp(&client).await.is_none(),
        "replayed packet was relayed"
    );

    // A new packet ID still works, and so does an older ID that was never used.
    for id in [5u64, 3] {
        let pkt = encode_ss2022_udp_packet(cipher, &psk, 0, sid, None, id, &dest, b"next").unwrap();
        client.send_to(&pkt, server).await.unwrap();
        assert!(
            recv_udp(&client).await.is_some(),
            "packet id {id} was dropped"
        );
    }
}

async fn h2_client(
    addr: SocketAddr,
) -> hyper::client::conn::http2::SendRequest<
    http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>,
> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
}

fn full(b: Vec<u8>) -> http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible> {
    Full::new(Bytes::from(b)).boxed()
}

/// Reads the downlink of an XHTTP GET until `want` bytes arrived.
async fn read_body(resp: hyper::Response<hyper::body::Incoming>, want: usize) -> Vec<u8> {
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while got.len() < want {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("downlink stalled")
            .unwrap()
            .unwrap();
        if let Some(d) = frame.data_ref() {
            got.extend_from_slice(d);
        }
    }
    got
}

#[tokio::test]
async fn xhttp_packet_up_post_before_get_and_stream_up() {
    let echo = tcp_echo().await;
    let uuid = Uuid::new_v4();
    let (addrs, _stop) = start(serde_json::json!({
        "inbounds": [{
            "tag": "xh", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": { "clients": [{ "id": uuid.to_string() }], "decryption": "none" },
            "streamSettings": { "network": "xhttp", "xhttpSettings": { "path": "/xh" } }
        }],
        "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
    }))
    .await;
    let server = addrs[0];
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo.port());
    let mut first = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    first.extend_from_slice(b"hello");

    // packet-up: seq 1 and seq 0 are posted before the GET exists.
    let mut client = h2_client(server).await;
    for (seq, body) in [(1, b" world".to_vec()), (0, first.clone())] {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost/xh/sess-a/{seq}"))
            .body(full(body))
            .unwrap();
        let resp = client.send_request(req).await.unwrap();
        assert!(
            resp.status().is_success(),
            "POST seq {seq}: {}",
            resp.status()
        );
    }
    let get = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/xh/sess-a")
        .body(full(Vec::new()))
        .unwrap();
    let resp = client.send_request(get).await.unwrap();
    assert!(resp.status().is_success());
    let got = read_body(resp, 2 + 11).await;
    assert_eq!(&got[2..], b"hello world");

    // stream-up: GET downlink plus one streaming POST /xh/{session}.
    let mut client = h2_client(server).await;
    let get = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/xh/sess-b")
        .body(full(Vec::new()))
        .unwrap();
    let get_fut = tokio::spawn({
        let mut c = client.clone();
        async move { c.send_request(get).await.unwrap() }
    });
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(4);
    let body = StreamBody::new(tokio_stream_from(rx)).boxed();
    let post = Request::builder()
        .method(Method::POST)
        .uri("http://localhost/xh/sess-b")
        .body(body)
        .unwrap();
    tokio::spawn(async move {
        let _ = client.send_request(post).await;
    });
    tx.send(Ok(Frame::data(Bytes::from(first)))).await.unwrap();
    tx.send(Ok(Frame::data(Bytes::from_static(b" stream"))))
        .await
        .unwrap();
    let resp = get_fut.await.unwrap();
    let got = read_body(resp, 2 + 12).await;
    assert_eq!(&got[2..], b"hello stream");
    drop(tx);
}

/// Minimal `Stream` over an mpsc receiver (avoids a tokio-stream dependency).
fn tokio_stream_from<T>(
    mut rx: tokio::sync::mpsc::Receiver<T>,
) -> impl futures_util::Stream<Item = T> {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}
