//! Ed25519 key helpers.

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

use crate::chain::verifying_key_to_did;
use crate::WardlineError;

pub fn generate_signing_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn did_for_signing_key(key: &SigningKey) -> String {
    verifying_key_to_did(&key.verifying_key())
}

pub fn signing_key_from_seed_hex(seed_hex: &str) -> Result<SigningKey, WardlineError> {
    let bytes = hex::decode(seed_hex)
        .map_err(|e| WardlineError::Encoding(format!("bad seed hex: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| WardlineError::Encoding("seed must be 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn signing_key_to_seed_hex(key: &SigningKey) -> String {
    hex::encode(key.to_bytes())
}
