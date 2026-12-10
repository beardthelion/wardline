//! `did:key` resolution, Ed25519 token signature verification, UCAN proof-chain validation
//! against pinned root operator DIDs, and proof-of-possession verification.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::attenuation::{verify_delegation_hop, UcanToken};
use crate::base58;
use crate::WardlineError;

/// Ed25519 multicodec prefix (0xed, 0x01 as unsigned varints).
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

pub fn verifying_key_to_did(key: &VerifyingKey) -> String {
    let mut buf = Vec::with_capacity(34);
    buf.extend_from_slice(&ED25519_MULTICODEC);
    buf.extend_from_slice(key.as_bytes());
    format!("did:key:z{}", base58::encode(&buf))
}

pub fn did_key_to_verifying_key(did: &str) -> Result<VerifyingKey, WardlineError> {
    let mb = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| WardlineError::InvalidDid(format!("'{did}' is not a did:key z-multibase")))?;
    let raw = base58::decode(mb)?;
    if raw.len() != 34 || raw[..2] != ED25519_MULTICODEC {
        return Err(WardlineError::InvalidDid(format!(
            "'{did}' is not an Ed25519 multicodec key"
        )));
    }
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&raw[2..]);
    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| WardlineError::InvalidDid(format!("bad ed25519 key: {e}")))
}

pub fn sign_token(token: &mut UcanToken, key: &SigningKey) {
    let bytes = token.canonical_bytes();
    let sig = key.sign(&bytes);
    token.sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
}

/// Verify an Ed25519 signature over arbitrary message bytes against a `did:key`.
pub fn verify_did_signature(
    did: &str,
    message: &[u8],
    sig_b64: &str,
) -> Result<(), WardlineError> {
    let key = did_key_to_verifying_key(did)?;
    let sig = decode_signature(sig_b64)?;
    key.verify(message, &sig)
        .map_err(|_| WardlineError::InvalidSignature(format!("signature for {did}")))
}

fn decode_signature(sig_b64: &str) -> Result<Signature, WardlineError> {
    let raw = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| WardlineError::InvalidSignature(format!("bad base64url: {e}")))?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| WardlineError::InvalidSignature("signature must be 64 bytes".into()))?;
    Ok(Signature::from_bytes(&arr))
}

/// Verify a token's Ed25519 signature against its issuer `did:key`.
pub fn verify_token_signature(token: &UcanToken) -> Result<(), WardlineError> {
    let key = did_key_to_verifying_key(&token.iss)?;
    let sig = decode_signature(&token.sig)?;
    key.verify(&token.canonical_bytes(), &sig)
        .map_err(|_| WardlineError::InvalidSignature(format!("token issued by {}", token.iss)))
}

fn index_proofs(proofs: &[UcanToken]) -> BTreeMap<String, UcanToken> {
    proofs.iter().map(|t| (t.cid(), t.clone())).collect()
}

fn verify_chain_inner(
    token: &UcanToken,
    proof_map: &BTreeMap<String, UcanToken>,
    root_dids: &[String],
    now: u64,
    depth: usize,
    visited: &mut HashSet<String>,
) -> Result<(), WardlineError> {
    if depth > 16 {
        return Err(WardlineError::NotAuthorized("proof chain too deep".into()));
    }
    if !visited.insert(token.cid()) {
        return Err(WardlineError::NotAuthorized("proof chain contains a cycle".into()));
    }
    verify_token_signature(token)?;
    if now < token.nbf {
        return Err(WardlineError::InvalidTime(format!(
            "token not valid before {} (now {now})",
            token.nbf
        )));
    }
    if now >= token.exp {
        return Err(WardlineError::InvalidTime(format!(
            "token expired at {} (now {now})",
            token.exp
        )));
    }
    if token.prf.is_empty() {
        if root_dids.contains(&token.iss) {
            return Ok(());
        }
        return Err(WardlineError::NotAuthorized(format!(
            "chain root '{}' is not a pinned root operator DID",
            token.iss
        )));
    }
    for prf_cid in &token.prf {
        let parent = proof_map.get(prf_cid).ok_or_else(|| {
            WardlineError::NotAuthorized(format!("missing proof token for cid {prf_cid}"))
        })?;
        verify_chain_inner(parent, proof_map, root_dids, now, depth + 1, visited)?;
        verify_delegation_hop(parent, token)?;
    }
    Ok(())
}

/// Verify a full UCAN chain: every token signature, time validity, monotonic attenuation at each
/// hop, terminating at a pinned root operator DID. `proofs` must contain every token referenced
/// by `leaf.prf` transitively.
pub fn verify_chain(
    leaf: &UcanToken,
    proofs: &[UcanToken],
    root_dids: &[String],
    now: u64,
) -> Result<(), WardlineError> {
    let proof_map = index_proofs(proofs);
    let mut visited = HashSet::new();
    verify_chain_inner(leaf, &proof_map, root_dids, now, 0, &mut visited)
}

/// Collect the set of issuer DIDs for `token` plus every verified ancestor. Signatures and
/// delegation hops are validated; the chain does not need to terminate at a pinned root
/// (revocation authorization is about ancestry, not root trust).
pub fn collect_ancestry(
    token: &UcanToken,
    proofs: &[UcanToken],
) -> Result<BTreeSet<String>, WardlineError> {
    let proof_map = index_proofs(proofs);
    let mut out = BTreeSet::new();
    let mut stack = vec![(token.clone(), 0usize)];
    let mut visited = HashSet::new();
    while let Some((t, depth)) = stack.pop() {
        if depth > 16 {
            return Err(WardlineError::NotAuthorized("proof chain too deep".into()));
        }
        if !visited.insert(t.cid()) {
            continue;
        }
        verify_token_signature(&t)?;
        out.insert(t.iss.clone());
        for prf_cid in &t.prf {
            let parent = proof_map.get(prf_cid).ok_or_else(|| {
                WardlineError::NotAuthorized(format!("missing proof token for cid {prf_cid}"))
            })?;
            verify_delegation_hop(parent, &t)?;
            stack.push((parent.clone(), depth + 1));
        }
    }
    Ok(out)
}

/// Canonical proof-of-possession message over (method, resource_uri, body_sha256, timestamp_sec).
pub fn pop_message(method: &str, resource_uri: &str, body_sha256: &str, timestamp_sec: u64) -> Vec<u8> {
    format!("wardline-pop-v1\n{method}\n{resource_uri}\n{body_sha256}\n{timestamp_sec}").into_bytes()
}

pub fn sign_pop_message(
    key: &SigningKey,
    method: &str,
    resource_uri: &str,
    body_sha256: &str,
    timestamp_sec: u64,
) -> String {
    let sig = key.sign(&pop_message(method, resource_uri, body_sha256, timestamp_sec));
    URL_SAFE_NO_PAD.encode(sig.to_bytes())
}

/// Verify a proof-of-possession signature by the worker DID over the canonical PoP message,
/// with a clock-skew tolerance in seconds.
#[allow(clippy::too_many_arguments)]
pub fn verify_pop_signature(
    worker_did: &str,
    method: &str,
    resource_uri: &str,
    body_sha256: &str,
    timestamp_sec: u64,
    sig_b64: &str,
    now: u64,
    tolerance_secs: u64,
) -> Result<(), WardlineError> {
    let skew = now.abs_diff(timestamp_sec);
    if skew > tolerance_secs {
        return Err(WardlineError::InvalidTime(format!(
            "pop timestamp skew {skew}s exceeds tolerance {tolerance_secs}s"
        )));
    }
    let key = did_key_to_verifying_key(worker_did)?;
    let sig = decode_signature(sig_b64)?;
    key.verify(&pop_message(method, resource_uri, body_sha256, timestamp_sec), &sig)
        .map_err(|_| WardlineError::InvalidSignature("proof-of-possession".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attenuation::Capability;
    use crate::keys::{did_for_signing_key, generate_signing_key};
    use serde_json::Value;
    use std::collections::BTreeMap;

    fn make_token(iss: &str, aud: &str, nbf: u64, exp: u64, att: Vec<Capability>) -> UcanToken {
        UcanToken {
            ucv: "0.10.0".into(),
            iss: iss.into(),
            aud: aud.into(),
            nbf,
            exp,
            nnc: None,
            att,
            fct: BTreeMap::new(),
            prf: vec![],
            sig: String::new(),
        }
    }

    fn cap(with: &str, can: &str) -> Capability {
        Capability { with: with.into(), can: can.into(), nb: BTreeMap::<String, Value>::new() }
    }

    struct Chain {
        root_key: SigningKey,
        mid_key: SigningKey,
        leaf_key: SigningKey,
        root: UcanToken,
        mid: UcanToken,
        leaf: UcanToken,
    }

    fn build_chain(nbf: u64, exp: u64) -> Chain {
        let root_key = generate_signing_key();
        let mid_key = generate_signing_key();
        let leaf_key = generate_signing_key();
        let root_did = did_for_signing_key(&root_key);
        let mid_did = did_for_signing_key(&mid_key);
        let leaf_did = did_for_signing_key(&leaf_key);

        let mut root = make_token(&root_did, &mid_did, nbf, exp, vec![cap("fs://workspace/repo/", "fs/*")]);
        sign_token(&mut root, &root_key);

        let mut mid = make_token(&mid_did, &leaf_did, nbf, exp, vec![cap("fs://workspace/repo/src/", "fs/*")]);
        mid.prf = vec![root.cid()];
        sign_token(&mut mid, &mid_key);

        let mut leaf = make_token(&leaf_did, &leaf_did, nbf, exp, vec![cap("fs://workspace/repo/src/main/", "fs/read")]);
        leaf.prf = vec![mid.cid()];
        sign_token(&mut leaf, &leaf_key);

        Chain { root_key, mid_key, leaf_key, root, mid, leaf }
    }


    #[test]
    fn canonical_cid_ignores_nested_key_ordering() {
        // same token, two different key orderings in nested nb/fct json
        let json_a = r#"{
            "ucv":"0.10.0","iss":"ISS","aud":"AUD","nbf":0,"exp":100,
            "att":[{"with":"fs://workspace/r/x","can":"fs/write",
                    "nb":{"max_bytes":1024,"nested":{"z":1,"a":2}}}],
            "fct":{"alpha":{"y":1,"x":2},"beta":3},
            "prf":[]
        }"#;
        let json_b = r#"{
            "ucv":"0.10.0","iss":"ISS","aud":"AUD","nbf":0,"exp":100,
            "att":[{"with":"fs://workspace/r/x","can":"fs/write",
                    "nb":{"nested":{"a":2,"z":1},"max_bytes":1024}}],
            "fct":{"beta":3,"alpha":{"x":2,"y":1}},
            "prf":[]
        }"#;
        let a: UcanToken = serde_json::from_str(json_a).unwrap();
        let b: UcanToken = serde_json::from_str(json_b).unwrap();
        assert_eq!(a.compute_cid(), b.compute_cid());
        assert_eq!(a.signing_bytes(), b.signing_bytes());

        // a signature over one ordering verifies against the other ordering
        let key = generate_signing_key();
        let did = did_for_signing_key(&key);
        let mut a = a;
        a.iss = did.clone();
        let mut b = b;
        b.iss = did;
        sign_token(&mut a, &key);
        b.sig = a.sig.clone();
        verify_token_signature(&b).unwrap();
    }

    #[test]
    fn did_key_roundtrip() {
        let key = generate_signing_key();
        let did = did_for_signing_key(&key);
        assert!(did.starts_with("did:key:z6Mk"));
        let recovered = did_key_to_verifying_key(&did).unwrap();
        assert_eq!(recovered, key.verifying_key());
    }

    #[test]
    fn full_chain_verifies() {
        let c = build_chain(100, 1000);
        let root_did = did_for_signing_key(&c.root_key);
        verify_chain(&c.leaf, &[c.root.clone(), c.mid.clone()], &[root_did], 500).unwrap();
    }

    #[test]
    fn rejects_expired_token() {
        let c = build_chain(100, 1000);
        let root_did = did_for_signing_key(&c.root_key);
        assert!(verify_chain(&c.leaf, &[c.root.clone(), c.mid.clone()], &[root_did], 1001).is_err());
    }

    #[test]
    fn rejects_unpinned_root() {
        let c = build_chain(100, 1000);
        assert!(verify_chain(&c.leaf, &[c.root.clone(), c.mid.clone()], &["did:key:z6Mkother".into()], 500).is_err());
    }

    #[test]
    fn rejects_tampered_signature() {
        let c = build_chain(100, 1000);
        let root_did = did_for_signing_key(&c.root_key);
        let mut bad_mid = c.mid.clone();
        bad_mid.aud = did_for_signing_key(&generate_signing_key());
        // cid changes, so leaf.prf no longer resolves -> error either way; also test sig failure
        let mut bad_sig = c.mid.clone();
        bad_sig.sig = c.root.sig.clone();
        assert!(verify_token_signature(&bad_sig).is_err());
        assert!(verify_chain(&c.leaf, &[c.root.clone(), bad_mid], &[root_did], 500).is_err());
    }

    #[test]
    fn rejects_broken_attenuation_in_chain() {
        let root_key = generate_signing_key();
        let mid_key = generate_signing_key();
        let leaf_key = generate_signing_key();
        let root_did = did_for_signing_key(&root_key);
        let mid_did = did_for_signing_key(&mid_key);
        let leaf_did = did_for_signing_key(&leaf_key);

        let mut root = make_token(&root_did, &mid_did, 0, 1000, vec![cap("fs://workspace/repo/", "fs/read")]);
        sign_token(&mut root, &root_key);
        // mid escalates to fs/write — invalid hop
        let mut mid = make_token(&mid_did, &leaf_did, 0, 1000, vec![cap("fs://workspace/repo/src/", "fs/write")]);
        mid.prf = vec![root.cid()];
        sign_token(&mut mid, &mid_key);

        assert!(verify_chain(&mid, &[root], &[root_did], 500).is_err());
    }

    #[test]
    fn pop_sign_and_verify() {
        let key = generate_signing_key();
        let did = did_for_signing_key(&key);
        let now = 1_700_000_000u64;
        let sig = sign_pop_message(&key, "POST", "net://http/example.com/x", "abc123", now);
        verify_pop_signature(&did, "POST", "net://http/example.com/x", "abc123", now, &sig, now, 30).unwrap();
        // wrong body hash
        assert!(verify_pop_signature(&did, "POST", "net://http/example.com/x", "def456", now, &sig, now, 30).is_err());
        // stale timestamp
        assert!(verify_pop_signature(&did, "POST", "net://http/example.com/x", "abc123", now - 60, &sig, now, 30).is_err());
    }

    #[test]
    fn ancestry_collection() {
        let c = build_chain(100, 1000);
        let set = collect_ancestry(&c.leaf, &[c.root.clone(), c.mid.clone()]).unwrap();
        assert_eq!(set.len(), 3);
        assert!(set.contains(&did_for_signing_key(&c.root_key)));
        assert!(set.contains(&did_for_signing_key(&c.mid_key)));
        assert!(set.contains(&did_for_signing_key(&c.leaf_key)));
    }
}
