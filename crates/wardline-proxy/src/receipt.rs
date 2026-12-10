//! Signed tool receipts: hash-linked execution evidence emitted to the spooler.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use wardline_core::cidutil;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolReceipt {
    pub session_id: String,
    pub seq: u64,
    pub prev_cid: String,
    pub actor_did: String,
    pub auth_ucan_cid: String,
    pub capability: serde_json::Value,
    pub input_sha256: String,
    pub output_sha256: String,
    pub ts: u64,
    /// DID of the proxy key that signed this receipt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer_did: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
}

impl ToolReceipt {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut r = self.clone();
        r.sig = String::new();
        serde_json::to_vec(&r).expect("receipt serialization is infallible")
    }

    /// CIDv1 (dag-json codec, sha2-256) of the canonical receipt.
    pub fn cid(&self) -> String {
        cidutil::cid_for_bytes(cidutil::CODEC_DAG_JSON, &self.canonical_bytes())
    }

    pub fn sign(&mut self, key: &SigningKey) {
        let sig = key.sign(&self.canonical_bytes());
        self.sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    }
}

/// Per-session chain state: next sequence number and CID of the previous receipt.
#[derive(Default)]
pub struct SessionTracker {
    inner: Mutex<HashMap<String, (u64, String)>>,
}

impl SessionTracker {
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
