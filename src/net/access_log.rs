//! Asynchronous Xray-compatible access log writer (`log.access`).
//! Never blocks proxy data paths; uses a bounded channel to a dedicated background writer task.

use std::net::SocketAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::net::addr::Destination;

#[derive(Clone)]
pub struct AccessLogger {
    tx: mpsc::Sender<String>,
}

impl AccessLogger {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path_ref)
            .await
            .with_context(|| format!("failed to open access log '{}'", path_ref.display()))?;

        let (tx, mut rx) = mpsc::channel::<String>(4096);
        tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                if file.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                let _ = file.flush().await;
            }
        });

        Ok(Self { tx })
    }

    pub fn log_accepted(
        &self,
        peer: SocketAddr,
        dest: &Destination,
        inbound_tag: &str,
        outbound_tag: &str,
        email: &str,
    ) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let line = format!(
            "{ts} from {peer} accepted {dest} [{inbound_tag} -> {outbound_tag}] email: {email}\n"
        );
        let _ = self.tx.try_send(line);
    }
}
