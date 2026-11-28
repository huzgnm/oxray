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
