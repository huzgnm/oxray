use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::digest::{self, SHA256};
use ring::hkdf::{KeyType, Prk, HKDF_SHA256};
use ring::hmac;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::vision::{TrafficState, VisionReader, VisionWriter, FLOW_VISION};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;
use oxray::transport::reality::{
    compute_reality_cert_hmac, extract_ed25519_pub_and_sig_from_der, generate_x25519_keypair,
    seal_reality_client_hello,
};
use oxray::transport::record::TlsRecordReader;
use oxray::transport::tls::ensure_crypto_provider;

fn generate_test_cert(domain: &str) -> (String, String, CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec![domain.into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let cert_der = cert.cert.der().clone();
    (cert_pem, key_pem, cert_der)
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

// ---------- Helpers that mimic an Xray client running XTLS Vision ----------

/// Inner TLS ClientHello as a browser would send it through the proxy (contents irrelevant).
fn inner_client_hello() -> Vec<u8> {
    let mut rec = vec![
        0x16, 0x03, 0x01, 0x00, 0x30, 0x01, 0x00, 0x00, 0x2c, 0x03, 0x03,
    ];
    rec.extend_from_slice(&[0x33; 0x2c - 2]);
    rec
}

/// Inner TLS 1.3 ServerHello (TLS_AES_128_GCM_SHA256 + supported_versions=TLS 1.3).
fn inner_server_hello() -> Vec<u8> {
    let mut body = vec![0x02, 0, 0, 0, 0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    body.extend_from_slice(&[0x22; 32]);
    body.extend_from_slice(&[0x13, 0x01, 0x00]);
    let exts = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let hs_len = body.len() - 4;
    body[1..4].copy_from_slice(&(hs_len as u32).to_be_bytes()[1..]);
    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
    rec.extend_from_slice(&body);
    rec
}

/// First inner application-data record: the client sends it with `PaddingDirect`.
const INNER_APP_1: &[u8] = &[
    0x17, 0x03, 0x03, 0x00, 0x06, b'u', b'p', b'-', b'o', b'n', b'e',
];
/// Second inner record: the client writes it on raw TCP, outside the outer TLS layer.
const INNER_APP_2: &[u8] = &[
    0x17, 0x03, 0x03, 0x00, 0x06, b'u', b'p', b'-', b't', b'w', b'o',
];

/// Target that answers the inner ClientHello with a TLS 1.3 ServerHello, then echoes.
async fn spawn_inner_tls_target() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hello = vec![0u8; inner_client_hello().len()];
                if sock.read_exact(&mut hello).await.is_err() {
                    return;
                }
                assert_eq!(hello, inner_client_hello());
                sock.write_all(&inner_server_hello()).await.unwrap();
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

/// rustls client driven by hand so the test can leave TLS for raw TCP like Xray does.
struct ManualTlsClient {
    conn: rustls::ClientConnection,
    tcp: TcpStream,
    pending: Vec<u8>,
}

impl ManualTlsClient {
    async fn connect(connector: &TlsConnector, addr: std::net::SocketAddr, sni: &str) -> Self {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from(sni.to_string()).unwrap();
        let tls = connector
            .connect(sni, TlsRecordReader::new(tcp))
            .await
            .unwrap();
        let (io, conn) = tls.into_inner();
        let (tcp, pending) = io.into_parts();
        Self { conn, tcp, pending }
    }

    async fn write_tls(&mut self, data: &[u8]) {
        use std::io::Write;
        self.conn.writer().write_all(data).unwrap();
        let mut out = Vec::new();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut out).unwrap();
        }
        self.tcp.write_all(&out).await.unwrap();
    }

    async fn write_raw(&mut self, data: &[u8]) {
        self.tcp.write_all(data).await.unwrap();
    }

    async fn read_tls(&mut self) -> Vec<u8> {
        use std::io::Read;
        loop {
            let mut buf = vec![0u8; 16 * 1024];
            match self.conn.reader().read(&mut buf) {
                Ok(0) => panic!("server closed the TLS stream"),
                Ok(n) => return buf[..n].to_vec(),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("TLS read failed: {e}"),
            }
            let record = self.next_record().await;
            let mut rd: &[u8] = &record;
            while !rd.is_empty() {
                self.conn.read_tls(&mut rd).unwrap();
                self.conn.process_new_packets().unwrap();
            }
        }
    }

    fn drain_tls(&mut self) -> Vec<u8> {
        use std::io::Read;
        let mut out = Vec::new();
        let _ = self.conn.reader().read_to_end(&mut out);
        out
    }

    async fn read_raw(&mut self) -> Vec<u8> {
        if !self.pending.is_empty() {
            return std::mem::take(&mut self.pending);
        }
        let mut buf = vec![0u8; 4096];
        let n = self.tcp.read(&mut buf).await.unwrap();
        assert!(n > 0, "server closed raw TCP early");
        buf[..n].to_vec()
    }

    async fn next_record(&mut self) -> Vec<u8> {
        let mut tmp = [0u8; 4096];
        while self.pending.len() < 5 {
            let n = self.tcp.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF");
            self.pending.extend_from_slice(&tmp[..n]);
        }
        let len = 5 + u16::from_be_bytes([self.pending[3], self.pending[4]]) as usize;
        while self.pending.len() < len {
            let n = self.tcp.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF");
            self.pending.extend_from_slice(&tmp[..n]);
        }
        self.pending.drain(..len).collect()
    }
}

// ---------- Test 1: VLESS + WebSocket + TLS (with Xray ?ed=2048 early data) ----------

#[tokio::test]
async fn vless_websocket_tls_with_early_data_e2e() {
    let (cert_pem, key_pem, cert_der) = generate_test_cert("localhost");
    let client_uuid = Uuid::new_v4();
    let echo_addr = spawn_tcp_echo().await;

    let cert_lines: Vec<String> = cert_pem.lines().map(|l| l.to_string()).collect();
    let key_lines: Vec<String> = key_pem.lines().map(|l| l.to_string()).collect();

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "vless-ws-tls",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": client_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "wsSettings": {
                        "path": "/vless-ws?ed=2048",
                        "host": "ws.localhost"
                    },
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

    let tls_connector = build_test_tls_connector(cert_der);
    let tcp = TcpStream::connect(server_addr).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap();
    let tls = tls_connector.connect(sni, tcp).await.unwrap();

    // Send VLESS request header + first bytes as Xray WebSocket early data in Sec-WebSocket-Protocol
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let mut early = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    early.extend_from_slice(b"early-");
    let early_b64 = URL_SAFE_NO_PAD.encode(&early);

    let mut req = "ws://ws.localhost/vless-ws?ed=2048"
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("sec-websocket-protocol", early_b64.parse().unwrap());

    let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
    ws.send(Message::Binary(bytes::Bytes::from_static(b"ws-payload")))
        .await
        .unwrap();

    // Read VLESS response header [0x00, 0x00] + echoed "early-ws-payload"
    let mut received = Vec::new();
    while received.len() < 2 + 16 {
        let msg = ws.next().await.unwrap().unwrap();
        if let Message::Binary(data) = msg {
            received.extend_from_slice(&data);
        }
    }
    assert_eq!(&received[..2], &[0x00, 0x00]);
    assert_eq!(&received[2..18], b"early-ws-payload");

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 2: VLESS + XTLS-Vision + TLS (including UDP/443 QUIC block) ----------

#[tokio::test]
async fn vless_xtls_vision_tls_e2e() {
    let (cert_pem, key_pem, cert_der) = generate_test_cert("localhost");
    let client_uuid = Uuid::new_v4();
    let echo_addr = spawn_tcp_echo().await;

    let cert_lines: Vec<String> = cert_pem.lines().map(|l| l.to_string()).collect();
    let key_lines: Vec<String> = key_pem.lines().map(|l| l.to_string()).collect();

    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "vless-vision-tls",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{
                        "id": client_uuid.to_string(),
                        "flow": "xtls-rprx-vision"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "minVersion": "1.3",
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

    let tls_connector = build_test_tls_connector(cert_der);

    // 2a. Full Vision session the way an Xray client runs it: padded inner handshake, then
    //     both directions leave the outer TLS layer and copy on raw TCP.
    {
        let target = spawn_inner_tls_target().await;
        let mut client = ManualTlsClient::connect(&tls_connector, server_addr, "localhost").await;
        let uuid = *client_uuid.as_bytes();
        let mut state = TrafficState::default();
        let mut writer = VisionWriter::new(uuid, None);
        let mut reader = VisionReader::new(uuid);

        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), target.port());
        let mut first =
            encode_request_header(&client_uuid, FLOW_VISION, &VlessCommand::Tcp(dest)).unwrap();
        let (block, direct) = writer.encode(&inner_client_hello(), &mut state);
        assert!(!direct);
        first.extend_from_slice(&block);
        client.write_tls(&first).await;

        // VLESS response header + padded inner ServerHello.
        let mut down = Vec::new();
        let mut header_seen = false;
        while down.len() < inner_server_hello().len() {
            let mut chunk = client.read_tls().await;
            if !header_seen {
                assert_eq!(&chunk[..2], &[0x00, 0x00]);
                chunk.drain(..2);
                header_seen = true;
            }
            down.extend(reader.process(&chunk, &mut state).unwrap());
        }
        assert_eq!(down, inner_server_hello());

        // Client: first app-data record with PaddingDirect, then raw TCP.
        let (block, direct) = writer.encode(INNER_APP_1, &mut state);
        assert!(
            direct,
            "client must switch to direct after inner TLS 1.3 app data"
        );
        client.write_tls(&block).await;
        client.write_raw(INNER_APP_2).await;

        // Server: echoes through TLS until its own PaddingDirect, then raw TCP.
        let mut down = Vec::new();
        while !reader.switched_to_direct() {
            let chunk = client.read_tls().await;
            down.extend(reader.process(&chunk, &mut state).unwrap());
        }
        down.extend(client.drain_tls());
        while down.len() < INNER_APP_1.len() + INNER_APP_2.len() {
            down.extend(client.read_raw().await);
        }
        assert_eq!(down, [INNER_APP_1, INNER_APP_2].concat());
    }

    // 2c. A Vision user that connects without the flow is rejected, as in Xray.
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap();
        let mut tls = tls_connector.connect(sni, tcp).await.unwrap();
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
        let hdr = encode_request_header(&client_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        tls.write_all(&hdr).await.unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "Vision user without flow must be rejected");
    }

    // 2b. Vision rejects UDP/443 (QUIC)
    {
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap();
        let mut tls = tls_connector.connect(sni, tcp).await.unwrap();

        let dest = Destination::udp(Address::Ipv4(Ipv4Addr::LOCALHOST), 443);
        let vless_hdr =
            encode_request_header(&client_uuid, FLOW_VISION, &VlessCommand::Udp(dest)).unwrap();
        tls.write_all(&vless_hdr).await.unwrap();
        tls.flush().await.unwrap();

        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "XTLS-Vision must reject UDP/443 QUIC");
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

// ---------- Test 3: Genuine RFC 8446 TLS 1.3 REALITY Client + VLESS + XTLS-Vision ----------

struct FixedLen(usize);
impl KeyType for FixedLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let prk = Prk::new_less_safe(HKDF_SHA256, secret);
    let mut hkdf_label = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push((6 + label.len()) as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let info_slice = [&hkdf_label[..]];
    let okm = prk.expand(&info_slice, FixedLen(out_len)).unwrap();
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out).unwrap();
    out
}

fn hkdf_extract_raw(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn make_tls13_nonce(iv: &[u8], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(iv);
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

fn encrypt_tls13_record(
    key: &[u8],
    iv: &[u8],
    seq: u64,
    inner_type: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut inner = Vec::with_capacity(payload.len() + 1 + 16);
    inner.extend_from_slice(payload);
    inner.push(inner_type);

    let record_len = (inner.len() + 16) as u16;
    let aad = [
        0x17,
        0x03,
        0x03,
        (record_len >> 8) as u8,
        (record_len & 0xff) as u8,
    ];

    let unbound = UnboundKey::new(&AES_128_GCM, key).unwrap();
    let aead_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(make_tls13_nonce(iv, seq));
    aead_key
        .seal_in_place_append_tag(nonce, Aad::from(&aad), &mut inner)
        .unwrap();

    let mut rec = Vec::with_capacity(5 + inner.len());
    rec.extend_from_slice(&aad);
    rec.extend_from_slice(&inner);
    rec
}

fn decrypt_tls13_record(
    key: &[u8],
    iv: &[u8],
    seq: u64,
    hdr: &[u8; 5],
    ciphertext: &[u8],
) -> (u8, Vec<u8>) {
    let unbound = UnboundKey::new(&AES_128_GCM, key).unwrap();
    let aead_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(make_tls13_nonce(iv, seq));
    let mut buf = ciphertext.to_vec();
    let plain = aead_key
        .open_in_place(nonce, Aad::from(hdr), &mut buf)
        .unwrap();
    // Strip trailing zero padding to find inner content type byte
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    assert!(end > 0, "empty TLS 1.3 inner plaintext");
    let content_type = plain[end - 1];
    (content_type, plain[..end - 1].to_vec())
}

fn build_tls13_client_hello(sni: &str, client_pub: &[u8; 32]) -> Vec<u8> {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);

    // Extensions
    let mut exts = Vec::new();
    // 1. SNI (0x0000)
    let sni_bytes = sni.as_bytes();
    let sni_list_len = (3 + sni_bytes.len()) as u16;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(2 + sni_list_len).to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // 2. supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 3. supported_groups (0x000a): X25519 (0x001d)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);

    // 4. signature_algorithms (0x000d): exactly what Chrome / the uTLS "chrome" fingerprint
    //    sends. Ed25519 is deliberately absent, as it is for every browser fingerprint.
    let sig_algs: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&((2 + sig_algs.len() * 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for alg in sig_algs {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // 5. key_share (0x0033): X25519 (0x001d, 32 bytes)
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(client_pub);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&random);
    body.push(32); // legacy_session_id len = 32
    body.extend_from_slice(&[0u8; 32]); // placeholder for REALITY sealed SessionId
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // compression null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn extract_server_hello_x25519(sh_raw: &[u8]) -> [u8; 32] {
    assert_eq!(sh_raw[0], 0x02, "expected ServerHello");
    let mut pos = 4 + 2 + 32; // hdr + version + random
    let sid_len = sh_raw[pos] as usize;
    pos += 1 + sid_len + 2 + 1; // sid + cipher_suite + compression
    let ext_len = u16::from_be_bytes([sh_raw[pos], sh_raw[pos + 1]]) as usize;
    pos += 2;
    let end = pos + ext_len;
    while pos + 4 <= end {
        let et = u16::from_be_bytes([sh_raw[pos], sh_raw[pos + 1]]);
        let el = u16::from_be_bytes([sh_raw[pos + 2], sh_raw[pos + 3]]) as usize;
        pos += 4;
        if et == 0x0033 && el == 36 {
            let group = u16::from_be_bytes([sh_raw[pos], sh_raw[pos + 1]]);
            assert_eq!(group, 0x001d);
            let mut key = [0u8; 32];
            key.copy_from_slice(&sh_raw[pos + 4..pos + 36]);
            return key;
        }
        pos += el;
    }
    panic!("ServerHello missing X25519 key_share");
}

#[tokio::test]
async fn reality_auth_vision_and_camouflage_mirror_e2e() {
    ensure_crypto_provider();
    let (server_priv_b64, server_pub_b64) = generate_x25519_keypair();
    let server_pub: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&server_pub_b64)
        .unwrap()
        .try_into()
        .unwrap();

    let client_uuid = Uuid::new_v4();

    // Start a camouflage HTTPS server (simulating www.microsoft.com:443)
    let (camo_cert_pem, camo_key_pem, camo_cert_der) = generate_test_cert("camo.example.com");
    let camo_tls = oxray::transport::tls::build_tls_acceptor(&oxray::config::TlsSettings {
        server_name: None,
        alpn: vec!["http/1.1".into()],
        min_version: Some("1.2".into()),
        max_version: Some("1.3".into()),
        allow_insecure: false,
        certificates: vec![oxray::config::TlsCertificateConfig {
            certificate_file: None,
            key_file: None,
            certificate: Some(camo_cert_pem.lines().map(|l| l.to_string()).collect()),
            key: Some(camo_key_pem.lines().map(|l| l.to_string()).collect()),
            usage: None,
        }],
    })
    .unwrap();

    let camo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let camo_port = camo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = camo_listener.accept().await {
            let acceptor = camo_tls.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(sock).await {
                    let mut buf = [0u8; 512];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\ncamo-real-site")
                        .await;
                    let _ = tls.flush().await;
                }
            });
        }
    });

    // Start oxray with REALITY security
    let cfg_json = serde_json::json!({
        "inbounds": [
            {
                "tag": "vless-reality",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {
                    "clients": [{
                        "id": client_uuid.to_string(),
                        "flow": "xtls-rprx-vision"
                    }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "dest": camo_port,
                        "serverNames": ["camo.example.com"],
                        "privateKey": server_priv_b64,
                        "maxTimeDiff": 60000,
                        "shortIds": ["a1b2c3d4"]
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

    // 3a. Genuine RFC 8446 TLS 1.3 REALITY client -> verifies HMAC-SHA512 Ed25519 cert -> VLESS + Vision echo
    {
        let mut raw_priv = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw_priv);
        let client_secret = StaticSecret::from(raw_priv);
        let client_pub = PublicKey::from(&client_secret);

        let mut ch_raw = build_tls13_client_hello("camo.example.com", client_pub.as_bytes());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let auth_key = seal_reality_client_hello(
            &mut ch_raw,
            &server_pub,
            &client_secret.to_bytes(),
            (1, 8, 24),
            now,
            &[0xa1, 0xb2, 0xc3, 0xd4, 0, 0, 0, 0],
        )
        .unwrap();

        let mut tcp = TcpStream::connect(server_addr).await.unwrap();
        // Send ClientHello record
        let mut ch_rec = vec![0x16, 0x03, 0x01];
        ch_rec.extend_from_slice(&(ch_raw.len() as u16).to_be_bytes());
        ch_rec.extend_from_slice(&ch_raw);
        tcp.write_all(&ch_rec).await.unwrap();
        tcp.flush().await.unwrap();

        // Read ServerHello record
        let mut sh_hdr = [0u8; 5];
        tcp.read_exact(&mut sh_hdr).await.unwrap();
        assert_eq!(sh_hdr[0], 0x16);
        let sh_len = u16::from_be_bytes([sh_hdr[3], sh_hdr[4]]) as usize;
        let mut sh_raw = vec![0u8; sh_len];
        tcp.read_exact(&mut sh_raw).await.unwrap();

        let server_ephemeral_pub = extract_server_hello_x25519(&sh_raw);
        let ecdhe_shared = client_secret.diffie_hellman(&PublicKey::from(server_ephemeral_pub));

        // TLS 1.3 Handshake key schedule
        let empty_hash = digest::digest(&SHA256, b"");
        let early_secret = hkdf_extract_raw(&[0u8; 32], &[0u8; 32]);
        let derived = hkdf_expand_label(&early_secret, b"derived", empty_hash.as_ref(), 32);
        let hs_secret = hkdf_extract_raw(&derived, ecdhe_shared.as_bytes());

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&ch_raw);
        transcript.extend_from_slice(&sh_raw);
        let ch_sh_hash = digest::digest(&SHA256, &transcript);

        let c_hs_secret = hkdf_expand_label(&hs_secret, b"c hs traffic", ch_sh_hash.as_ref(), 32);
        let s_hs_secret = hkdf_expand_label(&hs_secret, b"s hs traffic", ch_sh_hash.as_ref(), 32);
        let c_hs_key = hkdf_expand_label(&c_hs_secret, b"key", b"", 16);
        let c_hs_iv = hkdf_expand_label(&c_hs_secret, b"iv", b"", 12);
        let s_hs_key = hkdf_expand_label(&s_hs_secret, b"key", b"", 16);
        let s_hs_iv = hkdf_expand_label(&s_hs_secret, b"iv", b"", 12);

        // Read encrypted handshake messages until server Finished (0x14)
        let mut s_hs_seq = 0u64;
        let mut hs_stream = Vec::new();
        let mut saw_cert_verified = false;
        let mut saw_server_finished = false;
        let mut cert_ed25519_pub = [0u8; 32];

        while !saw_server_finished {
            let mut rec_hdr = [0u8; 5];
            tcp.read_exact(&mut rec_hdr).await.unwrap();
            let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
            let mut rec_body = vec![0u8; rec_len];
            tcp.read_exact(&mut rec_body).await.unwrap();

            if rec_hdr[0] == 0x14 {
                continue; // ChangeCipherSpec compatibility record
            }
            assert_eq!(rec_hdr[0], 0x17);
            let (inner_type, plain) =
                decrypt_tls13_record(&s_hs_key, &s_hs_iv, s_hs_seq, &rec_hdr, &rec_body);
            s_hs_seq += 1;
            assert_eq!(inner_type, 0x16);
            hs_stream.extend_from_slice(&plain);

            // Parse complete handshake messages from hs_stream
            let mut cursor = 0;
            while cursor + 4 <= hs_stream.len() {
                let mtype = hs_stream[cursor];
                let mlen = ((hs_stream[cursor + 1] as usize) << 16)
                    | ((hs_stream[cursor + 2] as usize) << 8)
                    | (hs_stream[cursor + 3] as usize);
                if cursor + 4 + mlen > hs_stream.len() {
                    break;
                }
                let msg = &hs_stream[cursor..cursor + 4 + mlen];
                match mtype {
                    0x0b => {
                        // Certificate: verify REALITY HMAC-SHA512(auth_key, ed25519_pub) == cert.signature!
                        let ctx_len = msg[4] as usize;
                        let list_off = 5 + ctx_len;
                        let cert_len = ((msg[list_off + 3] as usize) << 16)
                            | ((msg[list_off + 4] as usize) << 8)
                            | (msg[list_off + 5] as usize);
                        let cert_der = &msg[list_off + 6..list_off + 6 + cert_len];
                        let (pub_k, cert_sig) =
                            extract_ed25519_pub_and_sig_from_der(cert_der).unwrap();
                        let expected_hmac = compute_reality_cert_hmac(&auth_key, &pub_k);
                        assert_eq!(
                            cert_sig, expected_hmac,
                            "REALITY server certificate HMAC-SHA512 mismatch"
                        );
                        cert_ed25519_pub = pub_k;
                        saw_cert_verified = true;
                        transcript.extend_from_slice(msg);
                    }
                    0x0f => {
                        // CertificateVerify: verify Ed25519 signature over TLS 1.3 transcript
                        let pre_cv_hash = digest::digest(&SHA256, &transcript);
                        let mut verify_content = vec![0x20u8; 64];
                        verify_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                        verify_content.extend_from_slice(pre_cv_hash.as_ref());

                        let scheme = u16::from_be_bytes([msg[4], msg[5]]);
                        assert_eq!(scheme, 0x0807, "expected Ed25519 CertificateVerify");
                        let sig_len = u16::from_be_bytes([msg[6], msg[7]]) as usize;
                        let sig = &msg[8..8 + sig_len];
                        let verifier = ring::signature::UnparsedPublicKey::new(
                            &ring::signature::ED25519,
                            &cert_ed25519_pub,
                        );
                        verifier.verify(&verify_content, sig).unwrap();
                        transcript.extend_from_slice(msg);
                    }
                    0x14 => {
                        // Server Finished
                        let pre_fin_hash = digest::digest(&SHA256, &transcript);
                        let fin_key = hkdf_expand_label(&s_hs_secret, b"finished", b"", 32);
                        let expected_fin = hmac::sign(
                            &hmac::Key::new(hmac::HMAC_SHA256, &fin_key),
                            pre_fin_hash.as_ref(),
                        );
                        assert_eq!(&msg[4..], expected_fin.as_ref());
                        transcript.extend_from_slice(msg);
                        saw_server_finished = true;
                    }
                    _ => {
                        transcript.extend_from_slice(msg);
                    }
                }
                cursor += 4 + mlen;
            }
            hs_stream.drain(..cursor);
        }
        assert!(
            saw_cert_verified,
            "must receive and verify REALITY Ed25519 HMAC cert"
        );

        // Derive application traffic keys & send Client Finished
        let sf_hash = digest::digest(&SHA256, &transcript);
        let derived_hs = hkdf_expand_label(&hs_secret, b"derived", empty_hash.as_ref(), 32);
        let master_secret = hkdf_extract_raw(&derived_hs, &[0u8; 32]);
        let c_app_secret = hkdf_expand_label(&master_secret, b"c ap traffic", sf_hash.as_ref(), 32);
        let s_app_secret = hkdf_expand_label(&master_secret, b"s ap traffic", sf_hash.as_ref(), 32);
        let c_app_key = hkdf_expand_label(&c_app_secret, b"key", b"", 16);
        let c_app_iv = hkdf_expand_label(&c_app_secret, b"iv", b"", 12);
        let s_app_key = hkdf_expand_label(&s_app_secret, b"key", b"", 16);
        let s_app_iv = hkdf_expand_label(&s_app_secret, b"iv", b"", 12);

        let c_fin_key = hkdf_expand_label(&c_hs_secret, b"finished", b"", 32);
        let c_fin_mac = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &c_fin_key),
            sf_hash.as_ref(),
        );
        let mut c_fin_msg = vec![0x14, 0x00, 0x00, 32];
        c_fin_msg.extend_from_slice(c_fin_mac.as_ref());
        let c_fin_rec = encrypt_tls13_record(&c_hs_key, &c_hs_iv, 0, 0x16, &c_fin_msg);
        tcp.write_all(&c_fin_rec).await.unwrap();

        // VLESS + Vision over REALITY, driven like an Xray client: padded inner handshake,
        // then both directions switch to raw TCP.
        let target = spawn_inner_tls_target().await;
        let uuid = *client_uuid.as_bytes();
        let mut state = TrafficState::default();
        let mut writer = VisionWriter::new(uuid, None);
        let mut reader = VisionReader::new(uuid);

        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), target.port());
        let mut app_payload =
            encode_request_header(&client_uuid, FLOW_VISION, &VlessCommand::Tcp(dest)).unwrap();
        let (block, _) = writer.encode(&inner_client_hello(), &mut state);
        app_payload.extend_from_slice(&block);
        let mut c_app_seq = 0u64;
        let app_rec = encrypt_tls13_record(&c_app_key, &c_app_iv, c_app_seq, 0x17, &app_payload);
        c_app_seq += 1;
        tcp.write_all(&app_rec).await.unwrap();

        // Reads one server record and returns its application data (skips session tickets).
        let mut s_app_seq = 0u64;
        async fn read_app_record(
            tcp: &mut TcpStream,
            key: &[u8],
            iv: &[u8],
            seq: &mut u64,
        ) -> Option<Vec<u8>> {
            let mut rec_hdr = [0u8; 5];
            tcp.read_exact(&mut rec_hdr).await.unwrap();
            assert_eq!(rec_hdr[0], 0x17, "expected an encrypted TLS record");
            let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
            let mut rec_body = vec![0u8; rec_len];
            tcp.read_exact(&mut rec_body).await.unwrap();
            let (inner_type, plain) = decrypt_tls13_record(key, iv, *seq, &rec_hdr, &rec_body);
            *seq += 1;
            (inner_type == 0x17).then_some(plain)
        }

        let mut down = Vec::new();
        let mut header_seen = false;
        while down.len() < inner_server_hello().len() {
            let Some(mut chunk) =
                read_app_record(&mut tcp, &s_app_key, &s_app_iv, &mut s_app_seq).await
            else {
                continue;
            };
            if !header_seen {
                assert_eq!(&chunk[..2], &[0x00, 0x00]);
                chunk.drain(..2);
                header_seen = true;
            }
            down.extend(reader.process(&chunk, &mut state).unwrap());
        }
        assert_eq!(down, inner_server_hello());

        let (block, direct) = writer.encode(INNER_APP_1, &mut state);
        assert!(direct);
        let rec = encrypt_tls13_record(&c_app_key, &c_app_iv, c_app_seq, 0x17, &block);
        tcp.write_all(&rec).await.unwrap();
        tcp.write_all(INNER_APP_2).await.unwrap();

        let mut down = Vec::new();
        while !reader.switched_to_direct() {
            if let Some(chunk) =
                read_app_record(&mut tcp, &s_app_key, &s_app_iv, &mut s_app_seq).await
            {
                down.extend(reader.process(&chunk, &mut state).unwrap());
            }
        }
        let mut buf = [0u8; 256];
        while down.len() < INNER_APP_1.len() + INNER_APP_2.len() {
            let n = tcp.read(&mut buf).await.unwrap();
            assert!(n > 0);
            down.extend_from_slice(&buf[..n]);
        }
        assert_eq!(down, [INNER_APP_1, INNER_APP_2].concat());
    }

    // 3b. Unauthenticated browser/prober -> transparently mirrored to camouflage HTTPS server!
    {
        let connector = build_test_tls_connector(camo_cert_der);
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let sni = ServerName::try_from("camo.example.com").unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();

        tls.write_all(b"GET / HTTP/1.1\r\nHost: camo.example.com\r\n\r\n")
            .await
            .unwrap();
        tls.flush().await.unwrap();

        let mut buf = [0u8; 256];
        let n = tls.read(&mut buf).await.unwrap();
        let body = String::from_utf8_lossy(&buf[..n]);
        assert!(
            body.contains("camo-real-site"),
            "active prober must receive genuine camouflage site response, got: {body}"
        );
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}
