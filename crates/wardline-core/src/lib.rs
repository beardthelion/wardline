//! wardline-core: DID/UCAN capability tokens, monotonic attenuation verification,
//! proof-of-possession verification, and a signed CRL & epoch revocation engine.

pub mod attenuation;
pub mod base58;
pub mod chain;
pub mod cidutil;
pub mod keys;
pub mod neturi;
pub mod receipt;
pub mod revocation;

pub use attenuation::{
    ability_covers, capability_granted, caveats_narrowed, find_granting_capability,
    resource_contained, verify_delegation_hop, Capability, UcanToken,
};
pub use chain::{
    collect_ancestry, did_key_to_verifying_key, sign_pop_message, sign_token, verify_chain,
    verify_pop_signature, verify_token_signature, verifying_key_to_did,
};
pub use neturi::{mcp_uri_contained, net_uri_contained, ParsedMcpUri, ParsedNetUri};
pub use receipt::ToolReceipt;
pub use revocation::{
    verify_epoch_update, verify_revocation_signature, CrlSnapshot, RevocationStore,
    SignedEpochUpdate, SignedRevocation,
};

#[derive(Debug, thiserror::Error)]
pub enum WardlineError {
    #[error("attenuation violation: {0}")]
    Attenuation(String),
    #[error("not authorized: {0}")]
    NotAuthorized(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("invalid did: {0}")]
    InvalidDid(String),
    #[error("invalid cid: {0}")]
    InvalidCid(String),
    #[error("token expired or not yet valid: {0}")]
    InvalidTime(String),
    #[error("revoked: {0}")]
    Revoked(String),
    #[error("crl sync stale: {0}")]
    StaleSync(String),
    #[error("revocation unauthorized: {0}")]
    UnauthorizedRevocation(String),
    #[error("encoding error: {0}")]
    Encoding(String),
}
