//! Signed tool receipts: hash-linked execution evidence emitted to the spooler.

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub use wardline_core::receipt::{ToolReceipt, DECISION_ALLOW, DECISION_DENY};

/// Per-session chain state: next sequence number and CID of the previous receipt.
#[derive(Default)]
pub struct SessionTracker {
    inner: Mutex<HashMap<String, (u64, String)>>,
}

impl SessionTracker {
    /// Atomically allocate the next (seq, prev_cid) for a session and advance the chain with the
    /// CID produced by `make_cid`. Holding the lock across allocation and advance means two
    /// concurrent requests in one session can never be issued the same sequence number.
    pub fn link<F: FnOnce(u64, &str) -> String>(&self, session_id: &str, make_cid: F) -> (u64, String) {
        let mut inner = self.inner.lock().expect("tracker poisoned");
        let entry = inner.entry(session_id.to_string()).or_insert_with(|| (0, String::new()));
        let seq = entry.0;
        let cid = make_cid(seq, &entry.1);
        entry.0 += 1;
        entry.1 = cid.clone();
        (seq, cid)
    }

    /// Allocate the next (seq, prev_cid) for a session. The first receipt in a session has
    /// `seq = 0` and an empty `prev_cid`.
    pub fn next(&self, session_id: &str) -> (u64, String) {
        let inner = self.inner.lock().expect("tracker poisoned");
        inner.get(session_id).cloned().unwrap_or((0, String::new()))
    }

    /// Advance the session chain after a receipt has been emitted.
    pub fn advance(&self, session_id: &str, cid: &str) {
        let mut inner = self.inner.lock().expect("tracker poisoned");
        let entry = inner
            .entry(session_id.to_string())
            .or_insert_with(|| (0, String::new()));
        entry.0 += 1;
        entry.1 = cid.to_string();
    }
}

/// Newline-delimited JSON receipt emitter over TCP (the spooler listens locally; on unix the
/// spooler may also expose a domain socket, see wardline-spool).
pub struct ReceiptEmitter {
    addr: String,
}

impl ReceiptEmitter {
    pub fn new(addr: &str) -> Self {
        Self { addr: addr.to_string() }
    }

    pub async fn emit(&self, receipt: &ToolReceipt) -> Result<(), std::io::Error> {
        let mut line = serde_json::to_vec(receipt).expect("receipt serialization is infallible");
        line.push(b'\n');
        let mut stream = TcpStream::connect(&self.addr).await?;
        stream.write_all(&line).await?;
        stream.flush().await?;
        Ok(())
    }
}
