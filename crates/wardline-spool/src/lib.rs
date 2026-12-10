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
    writer: Option<car::CarWriter>,
}

pub struct Spooler {
    pub spool_dir: PathBuf,
    pub signing_key: SigningKey,
    pub bundler_url: Option<String>,
    /// When non-empty, only receipts signed by these proxy DIDs are accepted.
    pub trusted_proxy_dids: Vec<String>,
    sessions: Mutex<HashMap<String, SessionState>>,
}

impl Spooler {
    pub fn new(spool_dir: &Path, signing_key: SigningKey, bundler_url: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            spool_dir: spool_dir.to_path_buf(),
            signing_key,
            bundler_url,
            trusted_proxy_dids: std::env::var("WARDLINE_TRUSTED_PROXY_DIDS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Ingest one receipt: verify its signature and chain linkage, append the IPLD block to the
    /// session CAR in O(1), and track the block for finalization. Returns the new tip CID string.
    pub async fn ingest(&self, receipt: &ToolReceipt) -> Result<String, SpoolError> {
        self.verify_receipt_sig(receipt)?;
        let cid_string = receipt.cid_string();
        let cid_bytes = receipt.cid_bytes();
        // the block stores the full receipt including its signature so downstream verifiers can
        // check it; the CID remains content-addressed over the canonical sig-stripped bytes,
        // which verifiers recompute by stripping `sig` from the block payload
        let block = serde_json::to_vec(receipt).expect("receipt serialization is infallible");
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
            let writer = session
                .writer
                .get_or_insert_with(|| car::CarWriter::new(self.car_path(&receipt.session_id)));
            writer.append_block(&cid_bytes, &block).await?;
            session.blocks.push((cid_bytes, block));
            session.tip_cid = cid_string.clone();
            session.next_seq += 1;
        }
        Ok(cid_string)
    }

    /// Verify a receipt's Ed25519 signature. When trusted proxy DIDs are configured the signer
    /// must be one of them; otherwise the signature is verified against `signer_did` (falling
    /// back to `actor_did` for legacy receipts).
    fn verify_receipt_sig(&self, receipt: &ToolReceipt) -> Result<(), SpoolError> {
        if receipt.sig.is_empty() {
            return Err(SpoolError::BadReceipt("receipt is unsigned".into()));
        }
        let signer = if receipt.signer_did.is_empty() {
            &receipt.actor_did
        } else {
            &receipt.signer_did
        };
        if !self.trusted_proxy_dids.is_empty() && !self.trusted_proxy_dids.contains(signer) {
            return Err(SpoolError::BadReceipt(format!(
                "receipt signer {signer} is not a trusted proxy DID"
            )));
        }
        wardline_core::chain::verify_did_signature(signer, &receipt.canonical_bytes(), &receipt.sig)
            .map_err(|e| SpoolError::BadReceipt(format!("receipt signature invalid: {e}")))?;
        Ok(())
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
        // rewrite the append-only spool file once, rooted at the chain tip, so the bundled CAR
        // header carries the true session root CID
        {
            let sessions = self.sessions.lock().await;
            if let Some(session) = sessions.get(session_id) {
                if !session.tip_cid.is_empty() {
                    let root = parse_cid_to_bytes(&session.tip_cid)?;
                    let car_bytes = write_car(&root, &session.blocks);
                    tokio::fs::write(self.car_path(session_id), &car_bytes).await?;
                }
            }
        }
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

    fn receipt(session: &str, seq: u64, prev: &str, key: &ed25519_dalek::SigningKey) -> ToolReceipt {
        use base64::Engine;
        use ed25519_dalek::Signer;
        let mut r = ToolReceipt {
            session_id: session.into(),
            seq,
            prev_cid: prev.into(),
            actor_did: "did:key:z6Mkworker".into(),
            auth_ucan_cid: "bafyucan".into(),
            capability: serde_json::json!({"with": "fs://workspace/r/x", "can": "fs/read"}),
            input_sha256: "00".into(),
            output_sha256: "11".into(),
            ts: 1000 + seq,
            signer_did: wardline_core::keys::did_for_signing_key(key),
            sig: String::new(),
        };
        let sig = key.sign(&r.canonical_bytes());
        r.sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes());
        r
    }

    #[tokio::test]
    async fn chains_and_writes_car() {
        let dir = std::env::temp_dir().join(format!("wardline-test-{}", rand::random::<u64>()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let spool = Spooler::new(&dir, generate_signing_key(), None);

        let proxy_key = generate_signing_key();
        let r0 = receipt("s1", 0, "", &proxy_key);
        let tip0 = spool.ingest(&r0).await.unwrap();
        let r1 = receipt("s1", 1, &tip0, &proxy_key);
        let tip1 = spool.ingest(&r1).await.unwrap();

        // broken link is rejected
        let bad = receipt("s1", 2, "wrongcid", &proxy_key);
        assert!(spool.ingest(&bad).await.is_err());
        // seq skip is rejected
        let skip = receipt("s1", 5, &tip1, &proxy_key);
        assert!(spool.ingest(&skip).await.is_err());
        // unsigned or wrongly-signed receipts are rejected
        let mut unsigned = receipt("s1", 2, &tip1, &proxy_key);
        unsigned.sig = String::new();
        assert!(spool.ingest(&unsigned).await.is_err());
        let wrong_key = generate_signing_key();
        let mut wrong_sig = receipt("s1", 2, &tip1, &proxy_key);
        wrong_sig.signer_did = wardline_core::keys::did_for_signing_key(&wrong_key);
        assert!(spool.ingest(&wrong_sig).await.is_err());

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
        // finalize rewrites the CAR rooted at the chain tip; the bundled bytes match the file
        let final_car = tokio::fs::read(dir.join("s1.car")).await.unwrap();
        assert_eq!(item.data, final_car);
        let parsed_final = car::read_car(&final_car).unwrap();
        assert_eq!(parsed_final.blocks.len(), 2);
        // header root is the tip CID
        let root_as_string = wardline_core::cidutil::cid_bytes_to_string(&parsed_final.root_cids[0]);
        assert_eq!(root_as_string, tip1);

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
