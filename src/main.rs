use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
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
    /// Print version information
    Version,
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

    let server = Server::build(cfg).await?;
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
