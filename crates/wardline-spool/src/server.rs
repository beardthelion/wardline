//! NDJSON receipt listener: TCP loopback always, unix domain socket when a path is configured.

use std::sync::Arc;

use tokio::io::AsyncBufReadExt;
use tokio::io::BufReader;
use tokio::net::{TcpListener, UnixListener};

use crate::{SpoolError, Spooler, ToolReceipt};

async fn handle_line(spool: &Arc<Spooler>, line: &str) -> Result<(), SpoolError> {
    if line.trim().is_empty() {
        return Ok(());
    }
    let receipt: ToolReceipt = serde_json::from_str(line)
        .map_err(|e| SpoolError::BadReceipt(format!("invalid json: {e}")))?;
    spool.ingest(&receipt).await?;
    Ok(())
}

async fn handle_stream<R>(spool: Arc<Spooler>, reader: R)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if let Err(e) = handle_line(&spool, &line).await {
            eprintln!("wardline-spool: dropping receipt: {e}");
        }
    }
}

/// Serve the TCP listener until cancelled.
pub async fn serve_tcp(spool: Arc<Spooler>, listener: TcpListener) -> std::io::Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let spool = Arc::clone(&spool);
        tokio::spawn(async move {
            handle_stream(spool, stream).await;
        });
    }
}

/// Serve a unix domain socket listener until cancelled.
pub async fn serve_uds(spool: Arc<Spooler>, listener: UnixListener) -> std::io::Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let spool = Arc::clone(&spool);
        tokio::spawn(async move {
            handle_stream(spool, stream).await;
        });
    }
}
