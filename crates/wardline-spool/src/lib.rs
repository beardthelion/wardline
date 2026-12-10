//! wardline-spool: asynchronous provenance spooler — NDJSON receipt ingestion, Merkle-DAG chain
//! linking, CARv1 file generation, and ANS-104 packaging/upload.

pub mod ans104;
pub mod car;
pub mod server;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Mutex;

use wardline_core::cidutil::{cid_v1_bytes, sha256, CODEC_DAG_JSON};
use wardline_core::keys::did_for_signing_key;

use ans104::{DataItem, SIG_TYPE_ED25519};
use car::write_car;

#[derive(Debug, Error)]
pub enum SpoolError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("bad receipt: {0}")]
    BadReceipt(String),
    #[error("chain link violation: {0}")]
    ChainLink(String),
    #[error("upload failed: {0}")]
    Upload(String),
    #[error(transparent)]
    Core(#[from] wardline_core::WardlineError),
}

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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
}

impl ToolReceipt {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut r = self.clone();
        r.sig = String::new();
        serde_json::to_vec(&r).expect("receipt serialization is infallible")
    }

    pub fn cid_bytes(&self) -> Vec<u8> {
        cid_v1_bytes(CODEC_DAG_JSON, &sha256(&self.canonical_bytes()))
    }

    pub fn cid_string(&self) -> String {
        wardline_core::cidutil::cid_bytes_to_string(&self.cid_bytes())
    }
}

#[derive(Default)]
struct SessionState {
    blocks: Vec<(Vec<u8>, Vec<u8>)>,
    tip_cid: String,
    next_seq: u64,
}

pub struct Spooler {
    pub spool_dir: PathBuf,
    pub signing_key: SigningKey,
    pub bundler_url: Option<String>,
    sessions: Mutex<HashMap<String, SessionState>>,
}

impl Spooler {
    pub fn new(spool_dir: &Path, signing_key: SigningKey, bundler_url: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            spool_dir: spool_dir.to_path_buf(),
            signing_key,
            bundler_url,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Ingest one receipt: validate chain linkage, append the IPLD block, rewrite the session CAR.
    /// Returns the new tip CID string.
    pub async fn ingest(&self, receipt: &ToolReceipt) -> Result<String, SpoolError> {
        let cid_string = receipt.cid_string();
        let cid_bytes = receipt.cid_bytes();
        let block = receipt.canonical_bytes();
        {
            let mut sessions = self.sessions.lock().await;
            let session = sessions.entry(receipt.session_id.clone()).or_default();
            if receipt.seq != session.next_seq {
                return Err(SpoolError::ChainLink(format!(
                    "session {} expected seq {} but got {}",
                    receipt.session_id, session.next_seq, receipt.seq
                )));
            }
            if receipt.prev_cid != session.tip_cid {
                return Err(SpoolError::ChainLink(format!(
                    "session {} prev_cid '{}' does not match tip '{}'",
                    receipt.session_id, receipt.prev_cid, session.tip_cid
                )));
            }
            session.blocks.push((cid_bytes, block));
            session.tip_cid = cid_string.clone();
            session.next_seq += 1;
            let car_bytes = write_car(
                &parse_cid_to_bytes(&session.tip_cid)?,
                &session.blocks,
            );
            let path = self.car_path(&receipt.session_id);
            tokio::fs::write(&path, &car_bytes).await?;
        }
        Ok(cid_string)
    }

    fn car_path(&self, session_id: &str) -> PathBuf {
        self.spool_dir.join(format!("{session_id}.car"))
    }

    fn ans104_path(&self, session_id: &str) -> PathBuf {
        self.spool_dir.join(format!("{session_id}.ans104"))
    }

    pub async fn step_count(&self, session_id: &str) -> u64 {
        self.sessions.lock().await.get(session_id).map(|s| s.next_seq).unwrap_or(0)
    }

    /// Finalize a session: package the CAR into a signed ANS-104 data item and either upload it
    /// to the configured bundler or write it to disk in dry-run mode. Returns the item id
    /// (sha256 of the serialized item, hex).
    pub async fn finalize(&self, session_id: &str) -> Result<String, SpoolError> {
        let car_bytes = tokio::fs::read(self.car_path(session_id)).await?;
        let step_count = self.step_count(session_id).await;
        let root_cid = {
            let sessions = self.sessions.lock().await;
            sessions.get(session_id).map(|s| s.tip_cid.clone()).unwrap_or_default()
        };
        let operator_did = did_for_signing_key(&self.signing_key);
        let mut item = DataItem {
            signature_type: SIG_TYPE_ED25519,
            signature: vec![],
            owner: vec![],
            target: None,
            anchor: None,
            tags: vec![
                ("Protocol".into(), "Wardline-Provenance-v1".into()),
                ("Root-CID".into(), root_cid),
                ("Operator-DID".into(), operator_did),
                ("Step-Count".into(), step_count.to_string()),
                ("Content-Type".into(), "application/vnd.ipld.car".into()),
                ("Session-Id".into(), session_id.to_string()),
            ],
            data: car_bytes,
        };
        item.sign(&self.signing_key);
        let item_bytes = item.to_bytes();
        let item_id = hex::encode(Sha256::digest(&item_bytes));

        match &self.bundler_url {
            Some(url) => {
                let client = reqwest::Client::new();
                let resp = client
                    .post(url)
                    .header("content-type", "application/octet-stream")
                    .body(item_bytes)
                    .send()
                    .await
                    .map_err(|e| SpoolError::Upload(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(SpoolError::Upload(format!("bundler returned {}", resp.status())));
                }
            }
            None => {
                // dry-run mode: write the data item alongside the CAR so it can be inspected
                tokio::fs::write(self.ans104_path(session_id), &item_bytes).await?;
            }
        }
        Ok(item_id)
    }
}

fn parse_cid_to_bytes(cid: &str) -> Result<Vec<u8>, SpoolError> {
    // reconstruct binary cid bytes from the string form
    let raw = cid.strip_prefix('b').ok_or_else(|| {
        SpoolError::BadReceipt(format!("cid '{cid}' missing multibase prefix"))
    })?;
    let bytes = wardline_core::cidutil::base32_decode(raw)?;
    wardline_core::cidutil::parse_cid_bytes(&bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_core::keys::generate_signing_key;

    fn receipt(session: &str, seq: u64, prev: &str) -> ToolReceipt {
        ToolReceipt {
            session_id: session.into(),
            seq,
            prev_cid: prev.into(),
            actor_did: "did:key:z6Mkworker".into(),
            auth_ucan_cid: "bafyucan".into(),
            capability: serde_json::json!({"with": "fs://workspace/r/x", "can": "fs/read"}),
            input_sha256: "00".into(),
            output_sha256: "11".into(),
            ts: 1000 + seq,
            sig: "c2ln".into(),
        }
    }

    #[tokio::test]
    async fn chains_and_writes_car() {
        let dir = std::env::temp_dir().join(format!("wardline-test-{}", rand::random::<u64>()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let spool = Spooler::new(&dir, generate_signing_key(), None);

        let r0 = receipt("s1", 0, "");
        let tip0 = spool.ingest(&r0).await.unwrap();
        let r1 = receipt("s1", 1, &tip0);
        let tip1 = spool.ingest(&r1).await.unwrap();

        // broken link is rejected
        let bad = receipt("s1", 2, "wrongcid");
        assert!(spool.ingest(&bad).await.is_err());
        // seq skip is rejected
        let skip = receipt("s1", 5, &tip1);
        assert!(spool.ingest(&skip).await.is_err());

        let car_bytes = tokio::fs::read(dir.join("s1.car")).await.unwrap();
        let parsed = car::read_car(&car_bytes).unwrap();
        assert_eq!(parsed.blocks.len(), 2);
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.root_cids.len(), 1);

        let item_id = spool.finalize("s1").await.unwrap();
        assert_eq!(item_id.len(), 64);
        let item_bytes = tokio::fs::read(dir.join("s1.ans104")).await.unwrap();
        let item = ans104::DataItem::parse(&item_bytes).unwrap();
        let tags: std::collections::HashMap<_, _> = item.tags.into_iter().collect();
        assert_eq!(tags.get("Protocol").unwrap(), "Wardline-Provenance-v1");
        assert_eq!(tags.get("Step-Count").unwrap(), "2");
        assert_eq!(tags.get("Root-CID").unwrap(), &tip1);
        assert_eq!(tags.get("Content-Type").unwrap(), "application/vnd.ipld.car");
        assert_eq!(item.data, car_bytes);

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
