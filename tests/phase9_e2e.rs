use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use uuid::Uuid;

use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::vless::{encode_request_header, VlessCommand};
use oxray::server::Server;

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

#[tokio::test]
async fn per_user_bandwidth_rate_limit_throttles_vless_stream_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let uuid = Uuid::new_v4();

    // 64 KiB/s downlink limit (16 KiB initial burst)
    let config_json = format!(
        r#"{{
            "policy": {{
                "levels": {{
                    "0": {{
                        "downlinkRateLimit": 65536
                    }}
                }}
            }},
            "inbounds": [{{
                "tag": "vless-rl",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{uuid}", "email": "throttled@oxray.dev", "level": 0 }}],
                    "decryption": "none"
                }}
            }}],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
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

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap();

    // Send 40 KiB -> burst covers 16 KiB, remaining 24 KiB at 64 KiB/s should take ~375ms
    let payload = vec![0x42u8; 40 * 1024];
    let start = Instant::now();
    let mut s = TcpStream::connect(inbound_addr).await.unwrap();
    s.write_all(&hdr).await.unwrap();
    s.write_all(&payload).await.unwrap();
    s.flush().await.unwrap();

    let mut vless_hdr = [0u8; 2];
    s.read_exact(&mut vless_hdr).await.unwrap();
    assert_eq!(vless_hdr, [0, 0]);

    let mut received = vec![0u8; payload.len()];
    s.read_exact(&mut received).await.unwrap();
    let elapsed = start.elapsed();

    assert_eq!(received, payload);
    assert!(
        elapsed >= Duration::from_millis(220),
        "expected downlink throttling >= 220ms, got {elapsed:?}"
    );

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}

#[tokio::test]
async fn traffic_quota_enforcement_and_dynamic_quota_rest_api_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let uuid = Uuid::new_v4();

    // Small 4 KiB traffic quota
    let config_json = format!(
        r#"{{
            "stats": {{}},
            "policy": {{
                "levels": {{
                    "0": {{
                        "trafficQuota": 4096
                    }}
                }}
            }},
            "api": {{
                "tag": "api",
                "listen": "127.0.0.1:0",
                "services": ["StatsService"]
            }},
            "inbounds": [{{
                "tag": "vless-q",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{uuid}", "email": "quota@oxray.dev", "level": 0 }}],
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

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap();

    // 1. Send 5 KiB -> exhausts the 4 KiB quota mid-stream
    let big = vec![0x5Au8; 5 * 1024];
    let mut s1 = TcpStream::connect(inbound_addr).await.unwrap();
    s1.write_all(&hdr).await.unwrap();
    s1.write_all(&big).await.unwrap();
    let _ = s1.flush().await;
    let mut sink = Vec::new();
    let _ = s1.read_to_end(&mut sink).await;
    drop(s1);

    // 2. Verify quota API reports exceeded = true
    let (st, q_json) =
        http_json(api_addr, "GET", "/api/v1/users/quota@oxray.dev/quota", None).await;
    assert_eq!(st, 200);
    assert_eq!(q_json["exceeded"], serde_json::Value::Bool(true));
    assert!(q_json["usedBytes"].as_u64().unwrap_or(0) >= 4096);

    // 2b. Panels poll counters with reset=true; quota usage must not be reset with them.
    let (st, polled) = http_json(
        api_addr,
        "GET",
        "/api/v1/stats?pattern=quota@oxray.dev&reset=true",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(!polled["stats"].as_array().unwrap().is_empty());
    let (_, after_poll) =
        http_json(api_addr, "GET", "/api/v1/users/quota@oxray.dev/quota", None).await;
    assert_eq!(after_poll["exceeded"], serde_json::Value::Bool(true));
    assert!(after_poll["usedBytes"].as_u64().unwrap_or(0) >= 4096);

    // 3. New connection is rejected immediately while over quota
    let mut s2 = TcpStream::connect(inbound_addr).await.unwrap();
    s2.write_all(&hdr).await.unwrap();
    s2.write_all(b"blocked").await.unwrap();
    let _ = s2.flush().await;
    let mut buf = [0u8; 16];
    let n2 = s2.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n2, 0, "user over traffic quota must be rejected");

    // 4. Dynamically upgrade user's quota to 1 MiB via REST API
    let (up_st, up_json) = http_json(
        api_addr,
        "POST",
        "/api/v1/users/quota@oxray.dev/quota",
        Some(r#"{"quotaBytes": 1048576}"#),
    )
    .await;
    assert_eq!(up_st, 200);
    assert_eq!(up_json["quotaBytes"], serde_json::json!(1048576));

    // 5. Connection now succeeds cleanly!
    let mut s3 = TcpStream::connect(inbound_addr).await.unwrap();
    s3.write_all(&hdr).await.unwrap();
    s3.write_all(b"quota-upgraded!").await.unwrap();
    s3.flush().await.unwrap();
    let mut resp = [0u8; 2 + 15];
    s3.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp[2..], b"quota-upgraded!");
    drop(s3);

    // 6. A new billing period: back to 4 KiB with usage started over.
    let (st, reset_json) = http_json(
        api_addr,
        "POST",
        "/api/v1/users/quota@oxray.dev/quota",
        Some(r#"{"quotaBytes": 4096, "resetUsage": true}"#),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(reset_json["usedBytes"], serde_json::json!(0));
    let mut s4 = TcpStream::connect(inbound_addr).await.unwrap();
    s4.write_all(&hdr).await.unwrap();
    s4.write_all(b"fresh-period").await.unwrap();
    s4.flush().await.unwrap();
    let mut resp = [0u8; 2 + 12];
    s4.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp[2..], b"fresh-period");

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}
