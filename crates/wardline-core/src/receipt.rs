//! Signed tool receipts: the single shared definition of hash-linked execution evidence.
//!
//! The proxy signs receipts and the spool verifies and archives them. Both must agree
//! byte-for-byte on the canonical encoding, so the type lives here rather than being duplicated.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

use crate::cidutil::{cid_bytes_to_string, cid_v1_bytes, sha256, CODEC_DAG_JSON};
use crate::WardlineError;

/// Allow decision marker.
pub const DECISION_ALLOW: &str = "allow";
/// Deny decision marker.
pub const DECISION_DENY: &str = "deny";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolReceipt {
    pub session_id: String,
    pub seq: u64,
    pub prev_cid: String,
    /// The worker DID that made the request. For denials that failed proof-of-possession this
    /// is the *claimed* DID and is unauthenticated.
    pub actor_did: String,
    pub auth_ucan_cid: String,
    pub capability: serde_json::Value,
    pub input_sha256: String,
    pub output_sha256: String,
    pub ts: u64,
    /// `allow` or `deny`. Empty on legacy receipts, which were only ever emitted for allows.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decision: String,
    /// Human-readable denial reason; empty for allows.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// DID of the proxy key that signed this receipt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer_did: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
}

impl ToolReceipt {
    /// Canonical signed bytes: the receipt with `sig` stripped.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut r = self.clone();
        r.sig = String::new();
        serde_json::to_vec(&r).expect("receipt serialization is infallible")
    }

    /// Binary CIDv1 (dag-json, sha2-256) over the canonical bytes.
    pub fn cid_bytes(&self) -> Vec<u8> {
        cid_v1_bytes(CODEC_DAG_JSON, &sha256(&self.canonical_bytes()))
    }

    /// Multibase (base32) CIDv1 string over the canonical bytes.
    pub fn cid_string(&self) -> String {
        cid_bytes_to_string(&self.cid_bytes())
    }

    /// Alias of [`cid_string`](Self::cid_string).
    pub fn cid(&self) -> String {
        self.cid_string()
    }

    pub fn sign(&mut self, key: &SigningKey) {
        let sig = key.sign(&self.canonical_bytes());
        self.sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    }

    /// The DID whose key signed this receipt (`signer_did`, or `actor_did` for legacy receipts).
    pub fn signer(&self) -> &str {
        if self.signer_did.is_empty() {
            &self.actor_did
        } else {
            &self.signer_did
        }
    }

    /// Verify the receipt signature against [`signer`](Self::signer).
    pub fn verify_signature(&self) -> Result<(), WardlineError> {
        if self.sig.is_empty() {
            return Err(WardlineError::InvalidSignature("receipt is unsigned".into()));
        }
        crate::chain::verify_did_signature(self.signer(), &self.canonical_bytes(), &self.sig)
    }

    /// Effective decision: legacy receipts without a decision field were allows.
    pub fn effective_decision(&self) -> &str {
        if self.decision.is_empty() {
            DECISION_ALLOW
        } else {
            &self.decision
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{did_for_signing_key, generate_signing_key};

    #[test]
    fn sign_verify_and_tamper() {
        let key = generate_signing_key();
        let mut r = ToolReceipt {
            session_id: "s".into(),
            actor_did: "did:key:z6Mkx".into(),
            capability: serde_json::json!({"with": "mcp://a/b", "can": "mcp/call"}),
            decision: DECISION_DENY.into(),
            reason: "tool_names".into(),
            signer_did: did_for_signing_key(&key),
            ..Default::default()
        };
        r.sign(&key);
        r.verify_signature().unwrap();
        let cid = r.cid();
        // decision is covered by the signature and the cid
        r.decision = DECISION_ALLOW.into();
        assert!(r.verify_signature().is_err());
        assert_ne!(r.cid(), cid);
    }

    #[test]
    fn legacy_receipt_defaults_to_allow() {
        let r = ToolReceipt::default();
        assert_eq!(r.effective_decision(), DECISION_ALLOW);
        // empty decision/reason are not serialized, keeping legacy canonical bytes stable
        let s = String::from_utf8(r.canonical_bytes()).unwrap();
        assert!(!s.contains("decision"));
    }
}
