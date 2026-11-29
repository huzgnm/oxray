use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use uuid::Uuid;

use oxray::config::XrayConfig;
use oxray::net::addr::{Address, Destination};
use oxray::protocol::shadowsocks::generate_ss2022_psk;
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

async fn spawn_http_204_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

async fn spawn_delayed_http_connect_proxy(delay: Duration, hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut cli, _)) = listener.accept().await {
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
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let text = String::from_utf8_lossy(&raw);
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

async fn http_request(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn observatory_least_ping_failover_and_prometheus_metrics_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let probe_addr = spawn_http_204_server().await;

    // Reserve a closed port to simulate a dead outbound
    let dead_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap().port()
    };

    let fast_hits = Arc::new(AtomicUsize::new(0));
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let fast_proxy = spawn_delayed_http_connect_proxy(Duration::ZERO, Arc::clone(&fast_hits)).await;
    let slow_proxy =
        spawn_delayed_http_connect_proxy(Duration::from_millis(60), Arc::clone(&slow_hits)).await;

    let uuid = Uuid::new_v4();
    let config_json = format!(
        r#"{{
            "stats": {{}},
            "api": {{
                "tag": "api",
                "listen": "127.0.0.1:0",
                "services": ["StatsService"]
            }},
            "observatory": {{
                "subjectSelector": ["exit-"],
                "probeUrl": "http://127.0.0.1:{probe_port}/generate_204",
                "probeInterval": "5s",
                "enableConcurrency": true
            }},
            "inbounds": [{{
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{uuid}", "email": "obs@oxray.dev" }}],
                    "decryption": "none"
                }}
            }}],
            "outbounds": [
                {{
                    "tag": "exit-dead",
                    "protocol": "http",
                    "settings": {{ "servers": [{{ "address": "127.0.0.1", "port": {dead_port} }}] }}
                }},
                {{
                    "tag": "exit-slow",
                    "protocol": "http",
                    "settings": {{ "servers": [{{ "address": "127.0.0.1", "port": {slow_port} }}] }}
                }},
                {{
                    "tag": "exit-fast",
                    "protocol": "http",
                    "settings": {{ "servers": [{{ "address": "127.0.0.1", "port": {fast_port} }}] }}
                }}
            ],
            "routing": {{
                "balancers": [{{
                    "tag": "best-exit",
                    "selector": ["exit-"],
                    "strategy": {{ "type": "leastPing" }}
                }}],
                "rules": [{{
                    "type": "field",
                    "inboundTag": ["vless-in"],
                    "balancerTag": "best-exit"
                }}]
            }}
        }}"#,
        probe_port = probe_addr.port(),
        slow_port = slow_proxy.port(),
        fast_port = fast_proxy.port(),
    );

    let cfg = XrayConfig::from_json_str(&config_json).unwrap();
    let server = Server::build(cfg).await.unwrap();
    let inbound_addr = server.bound_addrs()[0].1;
    let api_addr = server.api_addr().unwrap();
    let obs = server.observatory();
    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    // Wait for initial observatory probes to populate all 3 outbounds
    for _ in 0..40 {
        if obs.snapshot().len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (obs_status, obs_body) = http_request(api_addr, "GET", "/api/v1/observatory").await;
    assert_eq!(obs_status, 200);
    let obs_json: serde_json::Value = serde_json::from_str(&obs_body).unwrap();
    let list = obs_json["outbounds"].as_array().unwrap();
    assert_eq!(list.len(), 3);

    let dead_h = obs.get("exit-dead").unwrap();
    let fast_h = obs.get("exit-fast").unwrap();
    let slow_h = obs.get("exit-slow").unwrap();
    assert!(!dead_h.alive);
    assert!(fast_h.alive);
    assert!(slow_h.alive);
    assert!(
        fast_h.rtt_ms < slow_h.rtt_ms,
        "expected exit-fast ({}ms) < exit-slow ({}ms)",
        fast_h.rtt_ms,
        slow_h.rtt_ms
    );

    // Reset hit counters (probes themselves counted as 1 hit each)
    let fast_before = fast_hits.load(Ordering::Relaxed);
    let slow_before = slow_hits.load(Ordering::Relaxed);

    // Send 3 VLESS connections through the leastPing balancer -> all 3 must choose exit-fast
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    for i in 0..3 {
        let payload = format!("least-ping-{i}");
        let mut s = TcpStream::connect(inbound_addr).await.unwrap();
        s.write_all(&hdr).await.unwrap();
        s.write_all(payload.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut resp = vec![0u8; 2 + payload.len()];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[2..], payload.as_bytes());
    }

    assert_eq!(fast_hits.load(Ordering::Relaxed) - fast_before, 3);
    assert_eq!(slow_hits.load(Ordering::Relaxed) - slow_before, 0);

    // Verify /healthz and Prometheus /metrics
    let (h_status, h_body) = http_request(api_addr, "GET", "/healthz").await;
    assert_eq!(h_status, 200);
    assert!(h_body.contains("\"status\":\"ok\""));
    assert!(h_body.contains(&format!("\"version\":\"{}\"", env!("CARGO_PKG_VERSION"))));

    let (m_status, m_body) = http_request(api_addr, "GET", "/metrics").await;
    assert_eq!(m_status, 200);
    assert!(m_body.contains("oxray_uptime_seconds"));
    assert!(m_body.contains("oxray_outbound_alive{tag=\"exit-fast\"} 1"));
    assert!(m_body.contains("oxray_outbound_alive{tag=\"exit-dead\"} 0"));
    assert!(m_body.contains("oxray_outbound_rtt_ms{tag=\"exit-fast\"}"));
    assert!(m_body.contains("oxray_traffic_bytes_total{scope=\"user\",tag=\"obs@oxray.dev\""));

    let _ = shut_tx.send(());
    let _ = srv_task.await;
}

#[tokio::test]
async fn outbound_chaining_trojan_ss2022_eih_and_vmess_aead_e2e() {
    let echo_trojan = spawn_tcp_echo().await;
    let echo_ss2022 = spawn_tcp_echo().await;
    let echo_vmess = spawn_tcp_echo().await;

    let vmess_uuid = Uuid::new_v4();
    let ss_server_psk = generate_ss2022_psk(16);
    let ss_user_psk = generate_ss2022_psk(16);
    let trojan_pass = "trojan-relay-secret";

    // Upstream exit oxray node exposing Trojan, Shadowsocks 2022 EIH, and VMess AEAD inbounds
    let exit_cfg_json = format!(
        r#"{{
            "inbounds": [
                {{
                    "tag": "up-trojan",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "trojan",
                    "settings": {{
                        "clients": [{{ "password": "{trojan_pass}", "email": "t@exit" }}]
                    }}
                }},
                {{
                    "tag": "up-ss2022",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "shadowsocks",
                    "settings": {{
                        "method": "2022-blake3-aes-128-gcm",
                        "password": "{ss_server_psk}",
                        "clients": [{{ "password": "{ss_user_psk}", "email": "s@exit" }}]
                    }}
                }},
                {{
                    "tag": "up-vmess",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vmess",
                    "settings": {{
                        "clients": [{{ "id": "{vmess_uuid}", "alterId": 0, "email": "v@exit" }}]
                    }}
                }}
            ],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
        }}"#
    );
    let exit_srv = Server::build(XrayConfig::from_json_str(&exit_cfg_json).unwrap())
        .await
        .unwrap();
    let exit_addrs = exit_srv.bound_addrs();
    let up_trojan_port = exit_addrs
        .iter()
        .find(|(t, _)| t == "up-trojan")
        .unwrap()
        .1
        .port();
    let up_ss_port = exit_addrs
        .iter()
        .find(|(t, _)| t == "up-ss2022")
        .unwrap()
        .1
        .port();
    let up_vmess_port = exit_addrs
        .iter()
        .find(|(t, _)| t == "up-vmess")
        .unwrap()
        .1
        .port();
    let (exit_tx, exit_rx) = oneshot::channel::<()>();
    let exit_task = tokio::spawn(async move {
        let _ = exit_srv
            .run_until(async move {
                let _ = exit_rx.await;
            })
            .await;
    });

    // Transit relay oxray node routing to Trojan, Shadowsocks 2022 EIH, and VMess AEAD outbounds
    let entry_uuid = Uuid::new_v4();
    let relay_cfg_json = format!(
        r#"{{
            "inbounds": [{{
                "tag": "vless-entry",
                "listen": "127.0.0.1",
                "port": 0,
                "protocol": "vless",
                "settings": {{
                    "clients": [{{ "id": "{entry_uuid}", "email": "chain@oxray.dev" }}],
                    "decryption": "none"
                }}
            }}],
            "outbounds": [
                {{
                    "tag": "via-trojan",
                    "protocol": "trojan",
                    "settings": {{
                        "servers": [{{
                            "address": "127.0.0.1",
                            "port": {up_trojan_port},
                            "password": "{trojan_pass}"
                        }}]
                    }}
                }},
                {{
                    "tag": "via-ss2022",
                    "protocol": "shadowsocks",
                    "settings": {{
                        "servers": [{{
                            "address": "127.0.0.1",
                            "port": {up_ss_port},
                            "method": "2022-blake3-aes-128-gcm",
                            "password": "{ss_server_psk}:{ss_user_psk}"
                        }}]
                    }}
                }},
                {{
                    "tag": "via-vmess",
                    "protocol": "vmess",
                    "settings": {{
                        "vnext": [{{
                            "address": "127.0.0.1",
                            "port": {up_vmess_port},
                            "users": [{{
                                "id": "{vmess_uuid}",
                                "security": "chacha20-poly1305"
                            }}]
                        }}]
                    }}
                }}
            ],
            "routing": {{
                "rules": [
                    {{ "port": {p_trojan}, "outboundTag": "via-trojan" }},
                    {{ "port": {p_ss}, "outboundTag": "via-ss2022" }},
                    {{ "port": {p_vmess}, "outboundTag": "via-vmess" }}
                ]
            }}
        }}"#,
        p_trojan = echo_trojan.port(),
        p_ss = echo_ss2022.port(),
        p_vmess = echo_vmess.port(),
    );

    let relay_srv = Server::build(XrayConfig::from_json_str(&relay_cfg_json).unwrap())
        .await
        .unwrap();
    let entry_addr = relay_srv.bound_addrs()[0].1;
    let (relay_tx, relay_rx) = oneshot::channel::<()>();
    let relay_task = tokio::spawn(async move {
        let _ = relay_srv
            .run_until(async move {
                let _ = relay_rx.await;
            })
            .await;
    });

    // Test all 3 chained outbounds end-to-end
    for (target_port, msg) in [
        (echo_trojan.port(), b"chained-via-trojan-outbound" as &[u8]),
        (echo_ss2022.port(), b"chained-via-ss2022-eih-out!"),
        (echo_vmess.port(), b"chained-via-vmess-chacha20!"),
    ] {
        let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), target_port);
        let hdr = encode_request_header(&entry_uuid, "", &VlessCommand::Tcp(dest)).unwrap();
        let mut s = TcpStream::connect(entry_addr).await.unwrap();
        s.write_all(&hdr).await.unwrap();
        s.write_all(msg).await.unwrap();
        s.flush().await.unwrap();
        let mut resp = vec![0u8; 2 + msg.len()];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[..2], &[0, 0]);
        assert_eq!(&resp[2..], msg);
    }

    let _ = relay_tx.send(());
    let _ = exit_tx.send(());
    let _ = relay_task.await;
    let _ = exit_task.await;
}

#[tokio::test]
async fn zero_downtime_hot_config_reload_via_api_e2e() {
    let echo_addr = spawn_tcp_echo().await;
    let uuid = Uuid::new_v4();

    let tmp_path = std::env::temp_dir().join(format!("oxray_hot_reload_{}.json", Uuid::new_v4()));
    let make_cfg = |block_echo: bool| {
        let rules = if block_echo {
            format!(
                r#"[{{ "port": {}, "outboundTag": "block" }}]"#,
                echo_addr.port()
            )
        } else {
            "[]".to_string()
        };
        format!(
            r#"{{
                "api": {{
                    "tag": "api",
                    "listen": "127.0.0.1:0",
                    "services": ["StatsService"]
                }},
                "inbounds": [{{
                    "tag": "vless-in",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vless",
                    "settings": {{
                        "clients": [{{ "id": "{uuid}", "email": "reload@oxray.dev" }}],
                        "decryption": "none"
                    }}
                }}],
                "outbounds": [
                    {{ "tag": "direct", "protocol": "freedom" }},
                    {{ "tag": "block", "protocol": "blackhole" }}
                ],
                "routing": {{
                    "rules": {rules}
                }}
            }}"#
        )
    };

    std::fs::write(&tmp_path, make_cfg(false)).unwrap();
    let cfg = XrayConfig::from_file(&tmp_path).unwrap();
    let server = Server::build_with_path(cfg, Some(tmp_path.clone()))
        .await
        .unwrap();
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

    // Before reload: connection succeeds
    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_addr.port());
    let hdr = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest)).unwrap();
    let mut s1 = TcpStream::connect(inbound_addr).await.unwrap();
    s1.write_all(&hdr).await.unwrap();
    s1.write_all(b"before-reload").await.unwrap();
    s1.flush().await.unwrap();
    let mut r1 = vec![0u8; 2 + 13];
    s1.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1[2..], b"before-reload");

    // Update config on disk to block echo port & trigger zero-downtime POST /api/v1/reload
    std::fs::write(&tmp_path, make_cfg(true)).unwrap();
    let (status, body) = http_request(api_addr, "POST", "/api/v1/reload").await;
    assert_eq!(status, 200, "reload body: {body}");
    assert!(body.contains("reloaded"));

    // After reload: new connection is blocked by blackhole without restarting server
    let mut s2 = TcpStream::connect(inbound_addr).await.unwrap();
    s2.write_all(&hdr).await.unwrap();
    s2.write_all(b"after-reload").await.unwrap();
    s2.flush().await.unwrap();
    let mut buf2 = [0u8; 32];
    let n2 = s2.read(&mut buf2).await.unwrap_or(0);
    assert_eq!(
        n2, 0,
        "traffic should be blocked immediately after hot reload"
    );

    let _ = std::fs::remove_file(&tmp_path);
    let _ = shut_tx.send(());
    let _ = srv_task.await;
}

// ---------- Reload syncs users and reports changes that need a restart ----------

#[tokio::test]
async fn reload_syncs_users_and_inbounds_live() {
    let echo = spawn_tcp_echo_for_reload().await;
    let keep = Uuid::new_v4();
    let dropped = Uuid::new_v4();
    let added = Uuid::new_v4();
    let later_user = Uuid::new_v4();
    let path = std::env::temp_dir().join(format!("oxray_reload_users_{}.json", Uuid::new_v4()));
    // `in_port` and `sniff` change the main inbound's shape.
    let cfg = |users: &[(Uuid, &str)], extra_inbound: bool, in_port: u16, sniff: bool| {
        let clients: Vec<_> = users
            .iter()
            .map(|(id, email)| serde_json::json!({ "id": id.to_string(), "email": email }))
            .collect();
        let mut main = serde_json::json!({
            "tag": "in", "listen": "127.0.0.1", "port": in_port, "protocol": "vless",
            "settings": { "clients": clients, "decryption": "none" }
        });
        if sniff {
            main["sniffing"] = serde_json::json!({ "enabled": true, "destOverride": ["tls"] });
        }
        let mut inbounds = vec![main];
        if extra_inbound {
            inbounds.push(serde_json::json!({
                "tag": "later", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
                "settings": { "clients": [{ "id": later_user.to_string(), "email": "later@t" }], "decryption": "none" }
            }));
        }
        serde_json::json!({
            "api": { "tag": "api", "listen": "127.0.0.1:0" },
            "inbounds": inbounds,
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        })
        .to_string()
    };
    std::fs::write(
        &path,
        cfg(&[(keep, "keep@t"), (dropped, "drop@t")], false, 0, false),
    )
    .unwrap();
    let server = Server::build_with_path(XrayConfig::from_file(&path).unwrap(), Some(path.clone()))
        .await
        .unwrap();
    let addr = server.bound_addrs()[0].1;
    let api = server.api_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run_until(async {
                let _ = rx.await;
            })
            .await;
    });

    let api_call = |method: &'static str, path: &'static str| async move {
        let mut s = TcpStream::connect(api).await.unwrap();
        s.write_all(format!("{method} {path} HTTP/1.0\r\nContent-Length: 0\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let body = String::from_utf8_lossy(&raw).to_string();
        serde_json::from_str::<serde_json::Value>(body.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    let addr_of = |list: &serde_json::Value, tag: &str| -> Option<SocketAddr> {
        list["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == tag)
            .map(|i| i["addrs"][0].as_str().unwrap().parse().unwrap())
    };

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo.port());
    let works = |at: SocketAddr, id: Uuid| {
        let dest = dest.clone();
        async move {
            let Ok(mut s) = TcpStream::connect(at).await else {
                return false;
            };
            s.write_all(&encode_request_header(&id, "", &VlessCommand::Tcp(dest)).unwrap())
                .await
                .unwrap();
            if s.write_all(b"ping").await.is_err() {
                return false;
            }
            let mut buf = [0u8; 6];
            matches!(
                tokio::time::timeout(std::time::Duration::from_secs(2), s.read_exact(&mut buf))
                    .await,
                Ok(Ok(_))
            ) && &buf[2..] == b"ping"
        }
    };
    assert!(works(addr, keep).await && works(addr, dropped).await && !works(addr, added).await);

    // 1. Users change and a new inbound appears: both apply without a restart.
    std::fs::write(
        &path,
        cfg(&[(keep, "keep@t"), (added, "add@t")], true, 0, false),
    )
    .unwrap();
    let json = api_call("POST", "/api/v1/reload").await;
    assert_eq!(json["status"], "reloaded", "{json}");
    assert_eq!(json["users_added"], serde_json::json!(["in: add@t"]));
    assert_eq!(json["users_removed"], serde_json::json!(["in: drop@t"]));
    assert_eq!(json["inbounds_added"], serde_json::json!(["later"]));
    assert_eq!(json["inbounds_restarted"], serde_json::json!([]));

    assert!(works(addr, keep).await, "unchanged user must keep working");
    assert!(
        works(addr, added).await,
        "added user must work without a restart"
    );
    assert!(!works(addr, dropped).await, "removed user must be refused");
    let list = api_call("GET", "/api/v1/inbounds").await;
    let later_addr = addr_of(&list, "later").expect("later inbound listed");
    assert!(
        works(later_addr, later_user).await,
        "added inbound must serve traffic"
    );

    // 2. Inbound removed and the other one reshaped (sniffing on): stop and restart.
    std::fs::write(&path, cfg(&[(keep, "keep@t")], false, 0, true)).unwrap();
    let json = api_call("POST", "/api/v1/reload").await;
    assert_eq!(json["status"], "reloaded", "{json}");
    assert_eq!(json["inbounds_removed"], serde_json::json!(["later"]));
    assert_eq!(json["inbounds_restarted"], serde_json::json!(["in"]));
    assert!(
        TcpStream::connect(later_addr).await.is_err(),
        "removed inbound must release its port"
    );
    let list = api_call("GET", "/api/v1/inbounds").await;
    assert!(addr_of(&list, "later").is_none());
    let addr = addr_of(&list, "in").unwrap();
    assert!(
        works(addr, keep).await,
        "restarted inbound must serve traffic"
    );

    // 3. A change that cannot be started (port taken) keeps the old inbound running.
    std::fs::write(&path, cfg(&[(keep, "keep@t")], false, echo.port(), true)).unwrap();
    let json = api_call("POST", "/api/v1/reload").await;
    assert_eq!(json["status"], "partially_reloaded", "{json}");
    assert!(json["restart_required"][0]
        .as_str()
        .unwrap()
        .contains("kept the old ones"));
    let list = api_call("GET", "/api/v1/inbounds").await;
    let addr = addr_of(&list, "in").unwrap();
    assert!(works(addr, keep).await, "old inbound must be restored");

    let _ = tx.send(());
    let _ = std::fs::remove_file(&path);
}

async fn spawn_tcp_echo_for_reload() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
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
