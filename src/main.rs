use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use oxray::config::XrayConfig;
use oxray::server::Server;
use oxray::transport::reality;

#[derive(Parser, Debug)]
#[command(
    name = "oxray",
    version,
    about = "High-performance Xray-core compatible VPN server node rewritten in Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Config file path (shorthand for `oxray run -c <path>`)
    #[arg(short = 'c', long = "config", global = true)]
    config: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the oxray server node
    Run {
        /// Path to Xray-compatible config.json
        #[arg(short = 'c', long = "config", default_value = "config.json")]
        config: PathBuf,
    },
    /// Validate configuration file without starting listeners
    Test {
        /// Path to Xray-compatible config.json
        #[arg(short = 'c', long = "config", default_value = "config.json")]
        config: PathBuf,
    },
    /// Generate a random UUIDv4 for VLESS clients
    Uuid,
    /// Generate an X25519 keypair for REALITY (compatible with `xray x25519`)
    X25519 {
        /// Optional existing private key (URL-safe base64) to derive its public key
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },
    /// Generate a base64 PSK for Shadowsocks 2022 (16 bytes for AES-128, 32 bytes for AES-256/ChaCha20)
    Ss2022Key {
        /// Key length in bytes (16 or 32)
        #[arg(short = 'l', long = "length", default_value_t = 32)]
        length: usize,
    },
    /// Generate a Curve25519 keypair in standard base64 for WireGuard outbounds
    WgKey,
    /// Query a running oxray node's management API
    Api {
        #[command(subcommand)]
        action: ApiAction,
    },
    /// Run a local loopback throughput benchmark across VLESS, Trojan, Shadowsocks 2022, and VMess AEAD
    Bench {
        /// Megabytes to transfer per protocol
        #[arg(short = 'm', long = "megabytes", default_value_t = 16)]
        megabytes: usize,
    },
    /// Print version information
    Version,
}

#[derive(Subcommand, Debug)]
enum ApiAction {
    /// Query traffic statistics from a running oxray node
    Statsquery {
        /// API server address (host:port)
        #[arg(short = 's', long = "server", default_value = "127.0.0.1:10085")]
        server: String,
        /// Substring filter pattern
        #[arg(short = 'p', long = "pattern", default_value = "")]
        pattern: String,
        /// Reset matched counters after reading
        #[arg(long = "reset", default_value_t = false)]
        reset: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Uuid) => {
            println!("{}", Uuid::new_v4());
            return Ok(());
        }
        Some(Commands::X25519 { input }) => {
            let (priv_b64, pub_b64) = match input {
                Some(pk) => reality::derive_x25519_keypair(&pk)?,
                None => reality::generate_x25519_keypair(),
            };
            println!("Private key: {priv_b64}");
            println!("Public key: {pub_b64}");
            return Ok(());
        }
        Some(Commands::Ss2022Key { length }) => {
            if length != 16 && length != 32 {
                anyhow::bail!("Shadowsocks 2022 key length must be 16 or 32 bytes, got {length}");
            }
            println!(
                "{}",
                oxray::protocol::shadowsocks::generate_ss2022_psk(length)
            );
            return Ok(());
        }
        Some(Commands::WgKey) => {
            let (priv_b64, pub_b64) = oxray::outbound::wireguard::generate_wg_keypair();
            println!("PrivateKey: {priv_b64}");
            println!("PublicKey: {pub_b64}");
            return Ok(());
        }
        Some(Commands::Api { action }) => match action {
            ApiAction::Statsquery {
                server,
                pattern,
                reset,
            } => {
                let mut stream = TcpStream::connect(&server)
                    .await
                    .with_context(|| format!("failed to connect to API server '{server}'"))?;
                let req = format!(
                    "GET /api/v1/stats?pattern={pattern}&reset={reset} HTTP/1.1\r\nHost: {server}\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(req.as_bytes()).await?;
                let mut raw = Vec::new();
                stream.read_to_end(&mut raw).await?;
                let text = String::from_utf8_lossy(&raw);
                if let Some((_, body)) = text.split_once("\r\n\r\n") {
                    println!("{body}");
                } else {
                    println!("{text}");
                }
                return Ok(());
            }
        },
        Some(Commands::Bench { megabytes }) => {
            run_benchmark(megabytes.max(1)).await?;
            return Ok(());
        }
        Some(Commands::Version) => {
            println!(
                "oxray {} (Rust Xray-core compatible server)",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }
        Some(Commands::Test { config }) => {
            let cfg = XrayConfig::from_file(&config)
                .with_context(|| format!("failed to load config from {}", config.display()))?;
            cfg.validate()?;
            println!(
                "Configuration OK: {} inbound(s), {} outbound(s)",
                cfg.inbounds.len(),
                cfg.outbounds.len()
            );
            return Ok(());
        }
        Some(Commands::Run { config }) => {
            run_server(config).await?;
        }
        None => {
            let config = cli.config.unwrap_or_else(|| PathBuf::from("config.json"));
            run_server(config).await?;
        }
    }

    Ok(())
}

async fn run_server(config_path: PathBuf) -> Result<()> {
    let cfg = XrayConfig::from_file(&config_path)
        .with_context(|| format!("failed to load config from {}", config_path.display()))?;
    cfg.validate()?;

    init_logging(cfg.log.as_ref().and_then(|l| l.loglevel.as_deref()));

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        config = %config_path.display(),
        "starting oxray server node"
    );

    let server = Server::build_with_path(cfg, Some(config_path)).await?;
    server.run().await
}

fn init_logging(loglevel: Option<&str>) {
    let default_level = match loglevel.unwrap_or("info").to_ascii_lowercase().as_str() {
        "none" => "off",
        "error" => "error",
        "warning" | "warn" => "warn",
        "debug" => "debug",
        "trace" => "trace",
        _ => "info",
    };

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("oxray={default_level},warn")));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

async fn run_benchmark(megabytes: usize) -> Result<()> {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use oxray::net::addr::{Address, Destination};
    use oxray::protocol::shadowsocks::{
        generate_ss2022_psk, spawn_ss2022_client_bridge, Ss2022Cipher,
    };
    use oxray::protocol::trojan::{encode_trojan_request, TrojanCommand};
    use oxray::protocol::vless::{encode_request_header, VlessCommand};
    use oxray::protocol::vmess::spawn_vmess_client_bridge;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    let total_bytes = megabytes * 1024 * 1024;
    let chunk = vec![0xABu8; 64 * 1024];

    // Local sink/echo TCP backend that reads everything and echoes it back
    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_port = echo_listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let uuid = Uuid::new_v4();
    let trojan_pass = "bench-trojan-pass";
    let ss_psk_b64 = generate_ss2022_psk(16);
    let ss_psk = STANDARD.decode(&ss_psk_b64)?;

    let cfg_json = format!(
        r#"{{
            "inbounds": [
                {{
                    "tag": "vless",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vless",
                    "settings": {{ "clients": [{{ "id": "{uuid}" }}], "decryption": "none" }}
                }},
                {{
                    "tag": "trojan",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "trojan",
                    "settings": {{ "clients": [{{ "password": "{trojan_pass}" }}] }}
                }},
                {{
                    "tag": "ss2022",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "shadowsocks",
                    "settings": {{ "method": "2022-blake3-aes-128-gcm", "password": "{ss_psk_b64}" }}
                }},
                {{
                    "tag": "vmess",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vmess",
                    "settings": {{ "clients": [{{ "id": "{uuid}", "alterId": 0 }}] }}
                }}
            ],
            "outbounds": [{{ "tag": "direct", "protocol": "freedom" }}]
        }}"#
    );

    let server = Server::build(XrayConfig::from_json_str(&cfg_json)?).await?;
    let addrs = server.bound_addrs();
    let find_addr = |tag: &str| addrs.iter().find(|(t, _)| t == tag).unwrap().1;
    let vless_addr = find_addr("vless");
    let trojan_addr = find_addr("trojan");
    let ss_addr = find_addr("ss2022");
    let vmess_addr = find_addr("vmess");

    let (shut_tx, shut_rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        let _ = server
            .run_until(async move {
                let _ = shut_rx.await;
            })
            .await;
    });

    let dest = Destination::tcp(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_port);
    println!(
        "oxray {} loopback throughput benchmark ({} MiB bidirectional per protocol):",
        env!("CARGO_PKG_VERSION"),
        megabytes
    );

    // 1. VLESS TCP
    {
        let start = Instant::now();
        let mut s = TcpStream::connect(vless_addr).await?;
        let _ = s.set_nodelay(true);
        let hdr = encode_request_header(&uuid, "", &VlessCommand::Tcp(dest.clone()))?;
        s.write_all(&hdr).await?;
        let (mut r, mut w) = tokio::io::split(s);
        let c = chunk.clone();
        let writer = tokio::spawn(async move {
            let mut rem = total_bytes;
            while rem > 0 {
                let n = rem.min(c.len());
                w.write_all(&c[..n]).await?;
                rem -= n;
            }
            w.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        });
        let mut resp_hdr = [0u8; 2];
        r.read_exact(&mut resp_hdr).await?;
        let mut got = 0usize;
        let mut rbuf = vec![0u8; 64 * 1024];
        while got < total_bytes {
            let n = r.read(&mut rbuf).await?;
            if n == 0 {
                break;
            }
            got += n;
        }
        writer.await??;
        print_bench_row("VLESS TCP", got, start.elapsed());
    }

    // 2. Trojan TCP
    {
        let start = Instant::now();
        let mut s = TcpStream::connect(trojan_addr).await?;
        let _ = s.set_nodelay(true);
        let hdr = encode_trojan_request(trojan_pass, &TrojanCommand::Tcp(dest.clone()));
        s.write_all(&hdr).await?;
        let (mut r, mut w) = tokio::io::split(s);
        let c = chunk.clone();
        let writer = tokio::spawn(async move {
            let mut rem = total_bytes;
            while rem > 0 {
                let n = rem.min(c.len());
                w.write_all(&c[..n]).await?;
                rem -= n;
            }
            w.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        });
        let mut got = 0usize;
        let mut rbuf = vec![0u8; 64 * 1024];
        while got < total_bytes {
            let n = r.read(&mut rbuf).await?;
            if n == 0 {
                break;
            }
            got += n;
        }
        writer.await??;
        print_bench_row("Trojan TCP", got, start.elapsed());
    }

    // 3. Shadowsocks 2022 AES-128-GCM
    {
        let start = Instant::now();
        let tcp = TcpStream::connect(ss_addr).await?;
        let _ = tcp.set_nodelay(true);
        let s =
            spawn_ss2022_client_bridge(tcp, Ss2022Cipher::Aes128Gcm, None, ss_psk, &dest).await?;
        let (mut r, mut w) = tokio::io::split(s);
        let c = chunk.clone();
        let writer = tokio::spawn(async move {
            let mut rem = total_bytes;
            while rem > 0 {
                let n = rem.min(c.len());
                w.write_all(&c[..n]).await?;
                rem -= n;
            }
            w.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        });
        let mut got = 0usize;
        let mut rbuf = vec![0u8; 64 * 1024];
        while got < total_bytes {
            let n = r.read(&mut rbuf).await?;
            if n == 0 {
                break;
            }
            got += n;
        }
        writer.await??;
        print_bench_row("SS2022 AES-128-GCM", got, start.elapsed());
    }

    // 4. VMess AEAD AES-128-GCM
    {
        let start = Instant::now();
        let tcp = TcpStream::connect(vmess_addr).await?;
        let _ = tcp.set_nodelay(true);
        let s = spawn_vmess_client_bridge(tcp, &uuid, &dest, Some("aes-128-gcm")).await?;
        let (mut r, mut w) = tokio::io::split(s);
        let c = chunk.clone();
        let writer = tokio::spawn(async move {
            let mut rem = total_bytes;
            while rem > 0 {
                let n = rem.min(c.len());
                w.write_all(&c[..n]).await?;
                rem -= n;
            }
            w.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        });
        let mut got = 0usize;
        let mut rbuf = vec![0u8; 64 * 1024];
        while got < total_bytes {
            let n = r.read(&mut rbuf).await?;
            if n == 0 {
                break;
            }
            got += n;
        }
        writer.await??;
        print_bench_row("VMess AEAD AES-128", got, start.elapsed());
    }

    let _ = shut_tx.send(());
    let _ = srv_handle.await;
    Ok(())
}

fn print_bench_row(label: &str, bytes_one_way: usize, elapsed: std::time::Duration) {
    let secs = elapsed.as_secs_f64().max(1e-6);
    let mb_s = (bytes_one_way as f64 / (1024.0 * 1024.0)) / secs;
    let gbps = (bytes_one_way as f64 * 8.0 / 1e9) / secs;
    println!(
        "  {label:<20} {:>8.1} MiB/s ({:>5.2} Gbps)  in {:>6.1} ms",
        mb_s,
        gbps,
        secs * 1000.0
    );
}
