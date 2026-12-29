//! Signed revocation (CRL) payloads, ancestry-based revocation authorization, epoch watermarks,
//! and a thread-safe in-memory store with a fail-closed sync watchdog.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use serde::{Deserialize, Serialize};

use crate::attenuation::UcanToken;
use crate::chain::{collect_ancestry, did_key_to_verifying_key};
use crate::WardlineError;

/// Delegations with a remaining TTL longer than this (seconds) require a fresh CRL sync.
pub const LONG_TTL_THRESHOLD_SECS: u64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedRevocation {
    pub iss: String,
    pub revoke_cid: String,
    pub reason: String,
    pub ts: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
}

impl SignedRevocation {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut r = self.clone();
        r.sig = String::new();
        serde_json::to_vec(&r).expect("revocation serialization is infallible")
    }

    pub fn sign(&mut self, key: &SigningKey) {
        let sig = key.sign(&self.canonical_bytes());
        self.sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    }
}

pub fn verify_revocation_signature(rev: &SignedRevocation) -> Result<(), WardlineError> {
    let key = did_key_to_verifying_key(&rev.iss)?;
    let raw = URL_SAFE_NO_PAD
        .decode(&rev.sig)
        .map_err(|e| WardlineError::InvalidSignature(format!("bad base64url: {e}")))?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| WardlineError::InvalidSignature("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&arr);
    key.verify(&rev.canonical_bytes(), &sig)
        .map_err(|_| WardlineError::InvalidSignature("revocation".into()))
}

/// A revocation for `target` is authorized iff `revoke.iss` matches the target's own issuer or
/// any issuer in its verified proof ancestry, and the signature verifies against `revoke.iss`.
pub fn verify_revocation_authorization(
    rev: &SignedRevocation,
    target: &UcanToken,
    proofs: &[UcanToken],
) -> Result<(), WardlineError> {
    verify_revocation_signature(rev)?;
    if rev.revoke_cid != target.cid() {
        return Err(WardlineError::UnauthorizedRevocation(format!(
            "revocation cid {} does not match target cid {}",
            rev.revoke_cid,
            target.cid()
        )));
    }
    let ancestry = collect_ancestry(target, proofs)?;
    if !ancestry.contains(&rev.iss) {
        return Err(WardlineError::UnauthorizedRevocation(format!(
            "revocation issuer {} is not in the target token's verified ancestry",
            rev.iss
        )));
    }
    Ok(())
}

/// A cryptographically signed epoch watermark update for `POST /epoch`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedEpochUpdate {
    /// DID signing this update — either the target DID itself or a pinned root operator.
    pub iss: String,
    /// DID whose epoch watermark is being raised.
    pub target_did: String,
    pub min_epoch: u64,
    pub ts: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
}

impl SignedEpochUpdate {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut e = self.clone();
        e.sig = String::new();
        let value = serde_json::to_value(&e).expect("epoch update serialization is infallible");
        crate::cidutil::canonical_json_bytes(&value)
    }

    pub fn sign(&mut self, key: &SigningKey) {
        let sig = key.sign(&self.canonical_bytes());
        self.sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    }
}

/// Verify a signed epoch update: signature must verify against `iss`, the timestamp must be
/// within `skew_secs` of `now`, and `iss` must equal `target_did` or be a pinned root operator.
pub fn verify_epoch_update(
    update: &SignedEpochUpdate,
    pinned_roots: &[String],
    now: u64,
    skew_secs: u64,
) -> Result<(), WardlineError> {
    let skew = now.abs_diff(update.ts);
    if skew > skew_secs {
        return Err(WardlineError::InvalidTime(format!(
            "epoch update timestamp skew {skew}s exceeds tolerance {skew_secs}s"
        )));
    }
    crate::chain::verify_did_signature(&update.iss, &update.canonical_bytes(), &update.sig)?;
    if update.iss != update.target_did && !pinned_roots.contains(&update.iss) {
        return Err(WardlineError::NotAuthorized(format!(
            "epoch update issuer {} is neither the target DID nor a pinned root operator",
            update.iss
        )));
    }
    Ok(())
}

/// Durable, serializable revocation state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrlSnapshot {
    #[serde(default)]
    pub revoked: Vec<String>,
    #[serde(default)]
    pub min_epochs: std::collections::BTreeMap<String, u64>,
}

struct StoreInner {
    revoked: HashSet<String>,
    min_epochs: HashMap<String, u64>,
    last_sync_ts: u64,
}

/// Thread-safe in-memory revocation store. Fail-closed: delegations with a remaining TTL over
/// [`LONG_TTL_THRESHOLD_SECS`] are rejected when the CRL sync is stale.
pub struct RevocationStore {
    inner: RwLock<StoreInner>,
    stale_after_secs: u64,
}

impl Default for RevocationStore {
    fn default() -> Self {
        Self::new(120)
    }
}

impl RevocationStore {
    pub fn new(stale_after_secs: u64) -> Self {
        Self {
            inner: RwLock::new(StoreInner {
                revoked: HashSet::new(),
                min_epochs: HashMap::new(),
                last_sync_ts: 0,
            }),
            stale_after_secs,
        }
    }

    pub fn revoke(&self, cid: &str) {
        self.inner.write().expect("store poisoned").revoked.insert(cid.to_string());
    }

    pub fn is_revoked(&self, cid: &str) -> bool {
        self.inner.read().expect("store poisoned").revoked.contains(cid)
    }

    /// Bump the epoch watermark for a DID. Watermarks are monotonic: a value less than or equal
    /// to the current watermark is rejected as a downgrade.
    pub fn bump_epoch(&self, did: &str, epoch: u64) -> Result<(), WardlineError> {
        let mut inner = self.inner.write().expect("store poisoned");
        let entry = inner.min_epochs.entry(did.to_string()).or_insert(0);
        if epoch <= *entry {
            return Err(WardlineError::NotAuthorized(format!(
                "epoch downgrade rejected: {epoch} <= current watermark {entry} for {did}"
            )));
        }
        *entry = epoch;
        Ok(())
    }

    pub fn min_epoch(&self, did: &str) -> u64 {
        self.inner
            .read()
            .expect("store poisoned")
            .min_epochs
            .get(did)
            .copied()
            .unwrap_or(0)
    }

    pub fn epoch_watermarks(&self) -> HashMap<String, u64> {
        self.inner.read().expect("store poisoned").min_epochs.clone()
    }

    /// Export the durable revocation state (revoked CIDs and epoch watermarks).
    pub fn snapshot(&self) -> CrlSnapshot {
        let inner = self.inner.read().expect("store poisoned");
        let mut revoked: Vec<String> = inner.revoked.iter().cloned().collect();
        revoked.sort();
        CrlSnapshot {
            revoked,
            min_epochs: inner.min_epochs.iter().map(|(k, v)| (k.clone(), *v)).collect(),
        }
    }

    /// Merge a previously exported snapshot. Merging is monotonic: CIDs are only added and
    /// watermarks only raised, so restoring stale state can never un-revoke anything.
    pub fn restore(&self, snapshot: &CrlSnapshot) {
        let mut inner = self.inner.write().expect("store poisoned");
        for cid in &snapshot.revoked {
            inner.revoked.insert(cid.clone());
        }
        for (did, epoch) in &snapshot.min_epochs {
            let entry = inner.min_epochs.entry(did.clone()).or_insert(0);
            if *epoch > *entry {
                *entry = *epoch;
            }
        }
    }

    pub fn note_sync(&self, now: u64) {
        self.inner.write().expect("store poisoned").last_sync_ts = now;
    }

    pub fn last_sync_ts(&self) -> u64 {
        self.inner.read().expect("store poisoned").last_sync_ts
    }

    /// CID revocation and epoch watermark for one token. A token without a parseable
    /// `"epoch:<N>:<uuid>"` nonce counts as epoch 0, so it fails closed once any governing
    /// watermark has been raised.
    fn check_revocation_and_epoch(
        inner: &StoreInner,
        token: &UcanToken,
        issuer_dids: &[String],
    ) -> Result<(), WardlineError> {
        let cid = token.cid();
        if inner.revoked.contains(&cid) {
            return Err(WardlineError::Revoked(format!("token cid {cid} is revoked")));
        }
        let epoch = token.nnc_epoch().unwrap_or(0);
        for did in issuer_dids {
            let min = inner.min_epochs.get(did).copied().unwrap_or(0);
            if epoch < min {
                return Err(WardlineError::Revoked(format!(
                    "token epoch {epoch} is below minimum epoch {min} for {did}"
                )));
            }
        }
        Ok(())
    }

    /// Check a delegation chain against the revocation store: CID revocation and epoch watermark
    /// for the leaf and every proof ancestor reachable through `prf`, plus the fail-closed sync
    /// watchdog on the leaf. Revoking any token in a chain therefore blocks all of its
    /// descendants. `proofs` must contain every token referenced by `token.prf` transitively
    /// (already guaranteed by chain verification); a missing proof fails closed.
    pub fn check_chain(
        &self,
        token: &UcanToken,
        proofs: &[UcanToken],
        issuer_dids: &[String],
        now: u64,
    ) -> Result<(), WardlineError> {
        self.check_token(token, issuer_dids, now)?;
        let proof_map: HashMap<String, &UcanToken> = proofs.iter().map(|t| (t.cid(), t)).collect();
        let inner = self.inner.read().expect("store poisoned");
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(token.cid());
        let mut stack: Vec<&UcanToken> = vec![token];
        while let Some(t) = stack.pop() {
            for prf_cid in &t.prf {
                let parent = proof_map.get(prf_cid).copied().ok_or_else(|| {
                    WardlineError::NotAuthorized(format!("missing proof token for cid {prf_cid}"))
                })?;
                if !visited.insert(prf_cid.clone()) {
                    continue;
                }
                Self::check_revocation_and_epoch(&inner, parent, issuer_dids)?;
                stack.push(parent);
            }
        }
        Ok(())
    }

    /// Check a token against the revocation store: CID revocation, epoch watermark, and the
    /// fail-closed sync watchdog. `issuer_dids` should include the token issuer plus any
    /// ancestor issuers whose epochs govern the chain.
    pub fn check_token(
        &self,
        token: &UcanToken,
        issuer_dids: &[String],
        now: u64,
    ) -> Result<(), WardlineError> {
        let inner = self.inner.read().expect("store poisoned");
        Self::check_revocation_and_epoch(&inner, token, issuer_dids)?;
        // fail-closed watchdog: long-lived delegations require a fresh CRL sync
        let remaining_ttl = token.exp.saturating_sub(now);
        if remaining_ttl > LONG_TTL_THRESHOLD_SECS {
            let staleness = now.saturating_sub(inner.last_sync_ts);
            if staleness > self.stale_after_secs {
                return Err(WardlineError::StaleSync(format!(
                    "CRL sync is {staleness}s stale (max {}s) and token TTL {remaining_ttl}s exceeds {LONG_TTL_THRESHOLD_SECS}s",
                    self.stale_after_secs
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attenuation::Capability;
    use crate::chain::sign_token;
    use crate::keys::{did_for_signing_key, generate_signing_key};
    use serde_json::Value;
    use std::collections::BTreeMap;

    fn cap(with: &str, can: &str) -> Capability {
        Capability { with: with.into(), can: can.into(), nb: BTreeMap::<String, Value>::new() }
    }

    fn make_signed(key: &SigningKey, aud: &str, att: Vec<Capability>, prf: Vec<String>) -> UcanToken {
        let did = did_for_signing_key(key);
        let mut t = UcanToken {
            ucv: "0.10.0".into(),
            iss: did,
            aud: aud.into(),
            nbf: 0,
            exp: 10_000,
            nnc: None,
            att,
            fct: BTreeMap::new(),
            prf,
            sig: String::new(),
        };
        sign_token(&mut t, key);
        t
    }

    fn build() -> (SigningKey, SigningKey, SigningKey, UcanToken, UcanToken, UcanToken) {
        let root_key = generate_signing_key();
        let leaf_key = generate_signing_key();
        let stray_key = generate_signing_key();
        let root_did = did_for_signing_key(&root_key);
        let leaf_did = did_for_signing_key(&leaf_key);

        let root = make_signed(&root_key, &leaf_did, vec![cap("fs://workspace/repo/", "fs/*")], vec![]);
        let leaf = make_signed(&leaf_key, &leaf_did, vec![cap("fs://workspace/repo/src/", "fs/read")], vec![root.cid()]);
        let _ = root_did;
        (root_key, leaf_key, stray_key, root, leaf.clone(), leaf)
    }

    #[test]
    fn valid_root_revocation_invalidates_leaf() {
        let (root_key, _leaf_key, _stray, root, leaf, _) = build();
        let mut rev = SignedRevocation {
            iss: did_for_signing_key(&root_key),
            revoke_cid: leaf.cid(),
            reason: "compromised".into(),
            ts: 100,
            sig: String::new(),
        };
        rev.sign(&root_key);
        verify_revocation_authorization(&rev, &leaf, std::slice::from_ref(&root)).unwrap();

        let store = RevocationStore::default();
        store.revoke(&rev.revoke_cid);
        let leaf_iss = leaf.iss.clone();
        assert!(store.check_token(&leaf, &[leaf_iss], 500).is_err());
    }

    #[test]
    fn unrelated_did_revocation_rejected() {
        let (_root_key, _leaf_key, stray_key, root, leaf, _) = build();
        let mut rev = SignedRevocation {
            iss: did_for_signing_key(&stray_key),
            revoke_cid: leaf.cid(),
            reason: "malicious".into(),
            ts: 100,
            sig: String::new(),
        };
        rev.sign(&stray_key);
        assert!(verify_revocation_authorization(&rev, &leaf, std::slice::from_ref(&root)).is_err());
    }

    #[test]
    fn epoch_bump_invalidates_older_epoch_tokens() {
        let store = RevocationStore::default();
        let key = generate_signing_key();
        let did = did_for_signing_key(&key);
        store.bump_epoch(&did, 15).unwrap();

        let mut token = make_signed(&key, &did, vec![], vec![]);
        token.nnc = Some("epoch:14:550e8400-e29b-41d4-a716-446655440000".into());
        sign_token(&mut token, &key);
        assert!(store.check_token(&token, std::slice::from_ref(&did), 100).is_err());

        let mut fresh = make_signed(&key, &did, vec![], vec![]);
        fresh.nnc = Some("epoch:15:550e8400-e29b-41d4-a716-446655440001".into());
        sign_token(&mut fresh, &key);
        // token ttl is huge so this also exercises the watchdog; sync first
        store.note_sync(100);
        assert!(store.check_token(&fresh, std::slice::from_ref(&did), 100).is_ok());
    }

    #[test]
    fn watchdog_fails_closed_on_stale_sync() {
        let store = RevocationStore::default();
        let key = generate_signing_key();
        let did = did_for_signing_key(&key);
        let token = make_signed(&key, &did, vec![], vec![]);
        // never synced: ttl ~9000 > 120 and sync age 1000s > 120s -> reject
        assert!(matches!(
            store.check_token(&token, std::slice::from_ref(&did), 1000),
            Err(WardlineError::StaleSync(_))
        ));
        // fresh sync -> accept
        store.note_sync(1000);
        assert!(store.check_token(&token, std::slice::from_ref(&did), 1000).is_ok());
    }

    #[test]
    fn short_ttl_tokens_pass_without_sync() {
        let store = RevocationStore::default();
        let key = generate_signing_key();
        let did = did_for_signing_key(&key);
        let mut token = make_signed(&key, &did, vec![], vec![]);
        token.exp = 200; // ttl 100 at now=100
        sign_token(&mut token, &key);
        assert!(store.check_token(&token, std::slice::from_ref(&did), 100).is_ok());
    }

    #[test]
    fn epoch_watermark_is_monotonic() {
        let store = RevocationStore::default();
        store.bump_epoch("did:x", 15).unwrap();
        assert!(store.bump_epoch("did:x", 12).is_err());
        assert!(store.bump_epoch("did:x", 15).is_err());
        assert_eq!(store.min_epoch("did:x"), 15);
        store.bump_epoch("did:x", 16).unwrap();
        assert_eq!(store.min_epoch("did:x"), 16);
    }

    #[test]
    fn signed_epoch_update_verification() {
        let key = generate_signing_key();
        let did = did_for_signing_key(&key);
        let root_key = generate_signing_key();
        let root_did = did_for_signing_key(&root_key);
        let now = 1_000_000u64;

        // self-signed update by the target did
        let mut upd = SignedEpochUpdate {
            iss: did.clone(),
            target_did: did.clone(),
            min_epoch: 15,
            ts: now,
            sig: String::new(),
        };
        upd.sign(&key);
        verify_epoch_update(&upd, &[], now, 60).unwrap();

        // pinned root may update another did
        let mut upd2 = SignedEpochUpdate {
            iss: root_did.clone(),
            target_did: did.clone(),
            min_epoch: 15,
            ts: now,
            sig: String::new(),
        };
        upd2.sign(&root_key);
        verify_epoch_update(&upd2, std::slice::from_ref(&root_did), now, 60).unwrap();
        // ...but not when unpinned
        assert!(verify_epoch_update(&upd2, &[], now, 60).is_err());

        // stale timestamp rejected
        let mut stale = upd.clone();
        stale.ts = now - 300;
        stale.sign(&key);
        assert!(verify_epoch_update(&stale, &[], now, 60).is_err());

        // unrelated signer rejected even with valid self-signature
        let stray = generate_signing_key();
        let mut evil = SignedEpochUpdate {
            iss: did_for_signing_key(&stray),
            target_did: did.clone(),
            min_epoch: 99,
            ts: now,
            sig: String::new(),
        };
        evil.sign(&stray);
        assert!(verify_epoch_update(&evil, &[], now, 60).is_err());
    }

    #[test]
    fn snapshot_restore_is_monotonic() {
        let a = RevocationStore::default();
        a.revoke("bafyone");
        a.bump_epoch("did:key:z6Mkroot", 7).unwrap();
        let snap = a.snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let back: CrlSnapshot = serde_json::from_str(&json).unwrap();

        let b = RevocationStore::default();
        b.bump_epoch("did:key:z6Mkroot", 9).unwrap();
        b.restore(&back);
        assert!(b.is_revoked("bafyone"));
        // restoring an older watermark never lowers it
        assert_eq!(b.min_epoch("did:key:z6Mkroot"), 9);
    }
}
