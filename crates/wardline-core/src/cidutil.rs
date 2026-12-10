//! Self-contained CIDv1 (raw / dag-json codec, sha2-256 multihash) encoding and decoding.
//!
//! Binary framing is deliberately minimal and deterministic: a CIDv1 is
//! `varint(1) || varint(codec) || varint(0x12) || varint(32) || digest`, and its string form is
//! lowercase base32 (RFC 4648, no padding) with the `b` multibase prefix.

use sha2::{Digest, Sha256};

use crate::WardlineError;

pub const CODEC_RAW: u64 = 0x55;
pub const CODEC_DAG_JSON: u64 = 0x0129;
pub const SHA2_256: u64 = 0x12;

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Unsigned LEB128 varint encoding.
pub fn varint_encode(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out
}

/// Decode an unsigned LEB128 varint from the front of `data`, returning (value, bytes consumed).
pub fn varint_decode(data: &[u8]) -> Result<(u64, usize), WardlineError> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    for (i, &byte) in data.iter().enumerate() {
        if i == 10 {
            return Err(WardlineError::InvalidCid("varint too long".into()));
        }
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err(WardlineError::InvalidCid("truncated varint".into()))
}

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | b as u64;
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            let idx = ((acc >> nbits) & 0x1f) as usize;
            out.push(B32_ALPHABET[idx] as char);
        }
    }
    if nbits > 0 {
        let idx = ((acc << (5 - nbits)) & 0x1f) as usize;
        out.push(B32_ALPHABET[idx] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, WardlineError> {
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    for c in input.chars() {
        let val = match B32_ALPHABET.iter().position(|&a| a as char == c) {
            Some(p) => p as u64,
            None => return Err(WardlineError::InvalidCid(format!("bad base32 char '{c}'"))),
        };
        acc = (acc << 5) | val;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((acc >> nbits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Binary CIDv1 for a sha2-256 digest with the given codec.
pub fn cid_v1_bytes(codec: u64, digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36 + 4);
    out.extend_from_slice(&varint_encode(1));
    out.extend_from_slice(&varint_encode(codec));
    out.extend_from_slice(&varint_encode(SHA2_256));
    out.extend_from_slice(&varint_encode(32));
    out.extend_from_slice(digest);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Compute a CIDv1 string (`b...`) over arbitrary bytes with the given codec.
pub fn cid_for_bytes(codec: u64, data: &[u8]) -> String {
    cid_bytes_to_string(&cid_v1_bytes(codec, &sha256(data)))
}

pub fn cid_bytes_to_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(1 + bytes.len() * 2);
    s.push('b');
    s.push_str(&base32_encode(bytes));
    s
}

/// Parse a CID string into (version, codec, sha2-256 digest). Only CIDv1 sha2-256 is supported.
pub fn parse_cid(cid: &str) -> Result<(u64, u64, [u8; 32]), WardlineError> {
    let raw = match cid.strip_prefix('b') {
        Some(rest) => base32_decode(rest)?,
        None => return Err(WardlineError::InvalidCid("missing 'b' multibase prefix".into())),
    };
    parse_cid_bytes(&raw)
}

pub fn parse_cid_bytes(raw: &[u8]) -> Result<(u64, u64, [u8; 32]), WardlineError> {
    let (version, n1) = varint_decode(raw)?;
    if version != 1 {
        return Err(WardlineError::InvalidCid(format!("unsupported cid version {version}")));
    }
    let (codec, n2) = varint_decode(&raw[n1..])?;
    let (mh_code, n3) = varint_decode(&raw[n1 + n2..])?;
    if mh_code != SHA2_256 {
        return Err(WardlineError::InvalidCid(format!(
            "unsupported multihash code {mh_code:#x}"
        )));
    }
    let (mh_len, n4) = varint_decode(&raw[n1 + n2 + n3..])?;
    if mh_len != 32 {
        return Err(WardlineError::InvalidCid("unsupported multihash length".into()));
    }
    let start = n1 + n2 + n3 + n4;
    if raw.len() < start + 32 {
        return Err(WardlineError::InvalidCid("truncated digest".into()));
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&raw[start..start + 32]);
    Ok((version, codec, digest))
}

/// Serialize a `serde_json::Value` into canonical JSON bytes: object keys sorted at every
/// depth, no whitespace, arrays in order. Unlike `serde_json::to_vec` this is deterministic
/// even if the `preserve_order` feature gets enabled anywhere in the dependency graph.
pub fn canonical_json_bytes(value: &serde_json::Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut Vec<u8>) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            out.push(b'{');
            let mut first = true;
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                if !first {
                    out.push(b',');
                }
                first = false;
                write_json_string(key, out);
                out.push(b':');
                write_canonical(&map[key], out);
            }
            out.push(b'}');
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out);
            }
            out.push(b']');
        }
        // scalars are already canonical under compact serde_json encoding
        other => out.extend_from_slice(
            &serde_json::to_vec(other).expect("scalar serialization is infallible"),
        ),
    }
}

fn write_json_string(s: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(&serde_json::to_vec(s).expect("string serialization is infallible"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 1, 127, 128, 300, 0x55, 0x0129, u32::MAX as u64] {
            let enc = varint_encode(v);
            let (dec, n) = varint_decode(&enc).unwrap();
            assert_eq!(dec, v);
            assert_eq!(n, enc.len());
        }
    }

    #[test]
    fn base32_roundtrip() {
        for case in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let enc = base32_encode(case);
            assert_eq!(base32_decode(&enc).unwrap(), case);
        }
    }

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let a = serde_json::json!({"z": 1, "a": {"y": 2, "b": 3}, "list": [1, {"d": 4, "c": 5}]});
        let manual = b"{\"a\":{\"b\":3,\"y\":2},\"list\":[1,{\"c\":5,\"d\":4}],\"z\":1}";
        assert_eq!(canonical_json_bytes(&a), manual);
    }

    #[test]
    fn cid_roundtrip() {
        let cid = cid_for_bytes(CODEC_RAW, b"hello");
        assert!(cid.starts_with('b'));
        let (v, codec, digest) = parse_cid(&cid).unwrap();
        assert_eq!(v, 1);
        assert_eq!(codec, CODEC_RAW);
        assert_eq!(digest, sha256(b"hello"));
    }
}
