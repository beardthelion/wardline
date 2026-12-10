//! ANS-104 DataItem binary serialization, deep-hash (SHA-384) signing, and parsing.
//!
//! Self-contained implementation: ed25519 signature type (2), avro-encoded tag arrays, and the
//! recursive deep-hash construction used to produce the signing digest.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha384};
use wardline_core::cidutil::{varint_decode, varint_encode};
use wardline_core::WardlineError;

pub const SIG_TYPE_ED25519: u16 = 2;
const SIG_LEN: usize = 64;
const OWNER_LEN: usize = 32;

fn zigzag(n: u64) -> u64 {
    (n << 1) ^ ((n as i64 >> 63) as u64)
}

fn avro_long(n: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(&varint_encode(zigzag(n)));
}

fn avro_bytes(data: &[u8], out: &mut Vec<u8>) {
    avro_long(data.len() as u64, out);
    out.extend_from_slice(data);
}

/// Serialize tags as an avro array of {name: bytes, value: bytes} records.
pub fn encode_tags(tags: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    if tags.is_empty() {
        out.push(0x00);
        return out;
    }
    avro_long(tags.len() as u64, &mut out);
    for (name, value) in tags {
        avro_bytes(name.as_bytes(), &mut out);
        avro_bytes(value.as_bytes(), &mut out);
    }
    out.push(0x00); // array terminator
    out
}

fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(data);
    h.finalize().into()
}

fn deep_hash_blob(data: &[u8]) -> [u8; 48] {
    let mut tag = b"blob".to_vec();
    tag.extend_from_slice(data.len().to_string().as_bytes());
    let mut acc = sha384(&tag).to_vec();
    acc.extend_from_slice(&sha384(data));
    sha384(&acc)
}

fn deep_hash(chunks: &[&[u8]]) -> [u8; 48] {
    let mut tag = b"list".to_vec();
    tag.extend_from_slice(chunks.len().to_string().as_bytes());
    let mut acc = sha384(&tag).to_vec();
    for chunk in chunks {
        let chunk_hash = deep_hash_blob(chunk);
        let mut next = acc.clone();
        next.extend_from_slice(&chunk_hash);
        acc = sha384(&next).to_vec();
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&acc);
    out
}

pub struct DataItem {
    pub signature_type: u16,
    pub signature: Vec<u8>,
    pub owner: Vec<u8>,
    pub target: Option<[u8; 32]>,
    pub anchor: Option<[u8; 32]>,
    pub tags: Vec<(String, String)>,
    pub data: Vec<u8>,
}

impl DataItem {
    fn tags_raw(&self) -> Vec<u8> {
        encode_tags(&self.tags)
    }

    /// The deep-hash signing digest over the data item fields.
    pub fn signing_digest(&self) -> [u8; 48] {
        let empty: &[u8] = &[];
        deep_hash(&[
            b"dataitem",
            b"1",
            self.signature_type.to_string().as_bytes(),
            &self.owner,
            self.target.as_ref().map(|t| &t[..]).unwrap_or(empty),
            self.anchor.as_ref().map(|t| &t[..]).unwrap_or(empty),
            &self.tags_raw(),
            &self.data,
        ])
    }

    /// Sign the data item in place with an ed25519 key.
    pub fn sign(&mut self, key: &SigningKey) {
        self.owner = key.verifying_key().to_bytes().to_vec();
        let digest = self.signing_digest();
        let sig = key.sign(&digest);
        self.signature = sig.to_bytes().to_vec();
    }

    /// Serialize to the ANS-104 binary layout.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.signature_type.to_le_bytes());
        let mut sig = self.signature.clone();
        sig.resize(SIG_LEN, 0);
        out.extend_from_slice(&sig);
        let mut owner = self.owner.clone();
        owner.resize(OWNER_LEN, 0);
        out.extend_from_slice(&owner);
        match &self.target {
            Some(t) => {
                out.push(1);
                out.extend_from_slice(t);
            }
            None => out.push(0),
        }
        match &self.anchor {
            Some(a) => {
                out.push(1);
                out.extend_from_slice(a);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(self.tags.len() as u16).to_le_bytes());
        let tags_raw = self.tags_raw();
        out.extend_from_slice(&(tags_raw.len() as u16).to_le_bytes());
        out.extend_from_slice(&tags_raw);
        out.extend_from_slice(&self.data);
        out
    }

    /// Parse a serialized ANS-104 ed25519 data item.
    pub fn parse(data: &[u8]) -> Result<DataItem, WardlineError> {
        let err = || WardlineError::Encoding("malformed ans-104 data item".into());
        if data.len() < 2 + SIG_LEN + OWNER_LEN + 2 {
            return Err(err());
        }
        let signature_type = u16::from_le_bytes([data[0], data[1]]);
        if signature_type != SIG_TYPE_ED25519 {
            return Err(WardlineError::Encoding(format!(
                "unsupported ans-104 signature type {signature_type}"
            )));
        }
        let mut pos = 2;
        let signature = data.get(pos..pos + SIG_LEN).ok_or_else(err)?.to_vec();
        pos += SIG_LEN;
        let owner = data.get(pos..pos + OWNER_LEN).ok_or_else(err)?.to_vec();
        pos += OWNER_LEN;
        let target = if *data.get(pos).ok_or_else(err)? == 1 {
            pos += 1;
            let mut t = [0u8; 32];
            t.copy_from_slice(data.get(pos..pos + 32).ok_or_else(err)?);
            pos += 32;
            Some(t)
        } else {
            pos += 1;
            None
        };
        let anchor = if *data.get(pos).ok_or_else(err)? == 1 {
            pos += 1;
            let mut a = [0u8; 32];
            a.copy_from_slice(data.get(pos..pos + 32).ok_or_else(err)?);
            pos += 32;
            Some(a)
        } else {
            pos += 1;
            None
        };
        let tag_count = u16::from_le_bytes([*data.get(pos).ok_or_else(err)?, *data.get(pos + 1).ok_or_else(err)?]);
        pos += 2;
        let tags_len = u16::from_le_bytes([*data.get(pos).ok_or_else(err)?, *data.get(pos + 1).ok_or_else(err)?]) as usize;
        pos += 2;
        let tags_raw = data.get(pos..pos + tags_len).ok_or_else(err)?;
        pos += tags_len;
        let tags = decode_tags(tags_raw, tag_count as usize)?;
        let payload = data.get(pos..).ok_or_else(err)?.to_vec();
        Ok(DataItem { signature_type, signature, owner, target, anchor, tags, data: payload })
    }
}

fn read_zigzag_varint(data: &[u8], pos: &mut usize) -> Result<u64, WardlineError> {
    let (v, n) = varint_decode(data.get(*pos..).unwrap_or(&[]))?;
    *pos += n;
    Ok(v >> 1) // positive zigzag values: v = n << 1
}

fn decode_tags(data: &[u8], expected: usize) -> Result<Vec<(String, String)>, WardlineError> {
    let err = || WardlineError::Encoding("malformed avro tags".into());
    let mut pos = 0usize;
    let count = read_zigzag_varint(data, &mut pos)? as usize;
    if count != expected {
        return Err(err());
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = read_zigzag_varint(data, &mut pos)? as usize;
        let name = data.get(pos..pos + name_len).ok_or_else(err)?.to_vec();
        pos += name_len;
        let val_len = read_zigzag_varint(data, &mut pos)? as usize;
        let value = data.get(pos..pos + val_len).ok_or_else(err)?.to_vec();
        pos += val_len;
        out.push((
            String::from_utf8(name).map_err(|_| err())?,
            String::from_utf8(value).map_err(|_| err())?,
        ));
    }
    // terminator byte follows non-empty arrays (avro writes a lone count-0 for empty ones)
    if count > 0 && *data.get(pos).ok_or_else(err)? != 0 {
        return Err(err());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_core::keys::generate_signing_key;

    #[test]
    fn dataitem_roundtrip() {
        let key = generate_signing_key();
        let mut item = DataItem {
            signature_type: SIG_TYPE_ED25519,
            signature: vec![],
            owner: vec![],
            target: None,
            anchor: None,
            tags: vec![
                ("Protocol".into(), "Wardline-Provenance-v1".into()),
                ("Root-CID".into(), "bafytest".into()),
                ("Operator-DID".into(), "did:key:z6Mktest".into()),
                ("Step-Count".into(), "3".into()),
                ("Content-Type".into(), "application/vnd.ipld.car".into()),
            ],
            data: b"car payload bytes".to_vec(),
        };
        item.sign(&key);
        assert_eq!(item.signature.len(), 64);
        let bytes = item.to_bytes();
        let parsed = DataItem::parse(&bytes).unwrap();
        assert_eq!(parsed.signature, item.signature);
        assert_eq!(parsed.owner, item.owner);
        assert_eq!(parsed.tags, item.tags);
        assert_eq!(parsed.data, item.data);
        assert_eq!(parsed.signing_digest(), item.signing_digest());

        // signature verifies against the owner key
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let vk = VerifyingKey::from_bytes(&parsed.owner.clone().try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(&parsed.signature.clone().try_into().unwrap());
        vk.verify(&parsed.signing_digest(), &sig).unwrap();
    }

    #[test]
    fn empty_tags_roundtrip() {
        let item = DataItem {
            signature_type: SIG_TYPE_ED25519,
            signature: vec![0u8; 64],
            owner: vec![0u8; 32],
            target: Some([7u8; 32]),
            anchor: Some([9u8; 32]),
            tags: vec![],
            data: vec![],
        };
        let parsed = DataItem::parse(&item.to_bytes()).unwrap();
        assert!(parsed.tags.is_empty());
        assert_eq!(parsed.target, Some([7u8; 32]));
        assert_eq!(parsed.anchor, Some([9u8; 32]));
    }
}
