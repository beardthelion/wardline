//! Self-contained deterministic CARv1 (Content Addressable aRchive) writer and reader.
//!
//! Layout: `varint(header_len) || header || records*` where the header is a dag-cbor encoded
//! `{version: 1, roots: [cid]}` map and each record is `varint(cid_len + block_len) || cid || block`.

use wardline_core::cidutil::{parse_cid_bytes, varint_decode, varint_encode};
use wardline_core::WardlineError;

/// dag-cbor encode the CARv1 header. Hand-rolled for a fixed shape: keys sorted ("roots" <
/// "version"), one root array, CIDs as tag-42 byte strings with a leading 0x00 multibase byte.
fn encode_header(root_cid_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0xa2); // map(2)
    out.push(0x65); // text(5)
    out.extend_from_slice(b"roots");
    out.push(0x81); // array(1)
    out.extend_from_slice(&[0xd8, 0x2a]); // tag(42) — CID
    let cid_len = root_cid_bytes.len() + 1; // + identity multibase byte
    if cid_len < 24 {
        out.push(0x40 + cid_len as u8);
    } else if cid_len < 256 {
        out.push(0x58);
        out.push(cid_len as u8);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(cid_len as u16).to_be_bytes());
    }
    out.push(0x00); // identity multibase prefix required by dag-cbor CID encoding
    out.extend_from_slice(root_cid_bytes);
    out.push(0x67); // text(7)
    out.extend_from_slice(b"version");
    out.push(0x01); // uint(1)
    out
}

/// Serialize a complete CARv1 file: a single root plus ordered (cid, block) records.
pub fn write_car(root_cid_bytes: &[u8], blocks: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let header = encode_header(root_cid_bytes);
    let mut out = varint_encode(header.len() as u64);
    out.extend_from_slice(&header);
    for (cid, block) in blocks {
        let rec_len = (cid.len() + block.len()) as u64;
        out.extend_from_slice(&varint_encode(rec_len));
        out.extend_from_slice(cid);
        out.extend_from_slice(block);
    }
    out
}

pub struct CarBlock {
    pub cid: Vec<u8>,
    pub block: Vec<u8>,
}

pub struct CarFile {
    pub version: u64,
    pub root_cids: Vec<Vec<u8>>,
    pub blocks: Vec<CarBlock>,
}

fn read_cbor_len(data: &[u8], pos: &mut usize, prefix: u8) -> Result<usize, WardlineError> {
    let err = || WardlineError::Encoding("malformed car header".into());
    let b = *data.get(*pos).ok_or_else(err)?;
    if b < prefix + 24 {
        *pos += 1;
        return Ok((b - prefix) as usize);
    }
    if b == prefix + 24 {
        let n = *data.get(*pos + 1).ok_or_else(err)?;
        *pos += 2;
        return Ok(n as usize);
    }
    if b == prefix + 25 {
        let hi = *data.get(*pos + 1).ok_or_else(err)?;
        let lo = *data.get(*pos + 2).ok_or_else(err)?;
        *pos += 3;
        return Ok(u16::from_be_bytes([hi, lo]) as usize);
    }
    Err(err())
}

/// Parse a CARv1 file. Validates structure loosely but checks version, one or more roots,
/// and record framing integrity.
pub fn read_car(data: &[u8]) -> Result<CarFile, WardlineError> {
    let err = || WardlineError::Encoding("malformed car file".into());
    let (header_len, n) = varint_decode(data)?;
    let header = data
        .get(n..n + header_len as usize)
        .ok_or_else(err)?;
    // parse header: map(2) expected
    let mut pos = 0usize;
    if *header.first().ok_or_else(err)? != 0xa2 {
        return Err(err());
    }
    pos += 1;
    if *header.get(pos).ok_or_else(err)? != 0x65 {
        return Err(err());
    }
    pos += 1;
    if header.get(pos..pos + 5).ok_or_else(err)? != b"roots" {
        return Err(err());
    }
    pos += 5;
    let array_prefix = *header.get(pos).ok_or_else(err)?;
    if !(0x80..0x98).contains(&array_prefix) {
        return Err(err());
    }
    let root_count = (array_prefix - 0x80) as usize;
    pos += 1;
    let mut root_cids = Vec::new();
    for _ in 0..root_count {
        if header.get(pos).ok_or_else(err)? != &0xd8 || header.get(pos + 1).ok_or_else(err)? != &0x2a {
            return Err(err());
        }
        pos += 2;
        let len = read_cbor_len(header, &mut pos, 0x40)?;
        // strip the identity multibase byte
        if *header.get(pos).ok_or_else(err)? != 0x00 {
            return Err(err());
        }
        pos += 1;
        let cid = header.get(pos..pos + len - 1).ok_or_else(err)?.to_vec();
        pos += len - 1;
        // validate it parses as a cidv1 sha2-256
        parse_cid_bytes(&cid)?;
        root_cids.push(cid);
    }
    if header.get(pos).ok_or_else(err)? != &0x67 {
        return Err(err());
    }
    pos += 1;
    if header.get(pos..pos + 7).ok_or_else(err)? != b"version" {
        return Err(err());
    }
    pos += 7;
    let version = *header.get(pos).ok_or_else(err)? as u64;
    if version != 1 {
        return Err(WardlineError::Encoding(format!("unsupported car version {version}")));
    }

    let mut blocks = Vec::new();
    let mut cursor = n + header_len as usize;
    while cursor < data.len() {
        let (rec_len, n) = varint_decode(&data[cursor..])?;
        cursor += n;
        let rec = data.get(cursor..cursor + rec_len as usize).ok_or_else(err)?;
        // cid is varint(1) varint(codec) varint(0x12) varint(32) digest — parse to find its length
        let (_, c1) = varint_decode(rec)?;
        let (_, c2) = varint_decode(&rec[c1..])?;
        let (_, c3) = varint_decode(&rec[c1 + c2..])?;
        let (_, c4) = varint_decode(&rec[c1 + c2 + c3..])?;
        let cid_len = c1 + c2 + c3 + c4 + 32;
        let cid = rec.get(..cid_len).ok_or_else(err)?.to_vec();
        parse_cid_bytes(&cid)?;
        let block = rec.get(cid_len..).ok_or_else(err)?.to_vec();
        blocks.push(CarBlock { cid, block });
        cursor += rec_len as usize;
    }
    Ok(CarFile { version, root_cids, blocks })
}

/// Serialize a single CARv1 block record: `varint(cid_len + block_len) || cid || block`.
pub fn encode_record(cid: &[u8], block: &[u8]) -> Vec<u8> {
    let mut out = varint_encode((cid.len() + block.len()) as u64);
    out.extend_from_slice(cid);
    out.extend_from_slice(block);
    out
}

/// Serialize just the CARv1 header section: `varint(len) || dag-cbor header`.
pub fn encode_header_section(root_cid_bytes: &[u8]) -> Vec<u8> {
    let header = encode_header(root_cid_bytes);
    let mut out = varint_encode(header.len() as u64);
    out.extend_from_slice(&header);
    out
}

/// Append-only CARv1 writer. The header is written once at creation; subsequent blocks are
/// appended in O(1) without rewriting the file. The header root is the first block's CID
/// (the chain genesis); `rewrite_with_root` is used at finalization time to produce the
/// bundling copy rooted at the chain tip.
pub struct CarWriter {
    path: std::path::PathBuf,
    initialized: bool,
}

impl CarWriter {
    pub fn new(path: std::path::PathBuf) -> Self {
        Self { path, initialized: false }
    }

    /// Append one block, creating the file (with header) on first use.
    pub async fn append_block(&mut self, cid: &[u8], block: &[u8]) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        if !self.initialized {
            // fresh file: header (rooted at this first block) + first record, truncating any stale file
            let mut bytes = encode_header_section(cid);
            bytes.extend_from_slice(&encode_record(cid, block));
            tokio::fs::write(&self.path, &bytes).await?;
            self.initialized = true;
            return Ok(());
        }
        let mut file = tokio::fs::OpenOptions::new().append(true).open(&self.path).await?;
        file.write_all(&encode_record(cid, block)).await?;
        file.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_core::cidutil::{cid_v1_bytes, sha256, CODEC_DAG_JSON};

    #[test]
    fn car_roundtrip() {
        let b1 = b"first block".to_vec();
        let b2 = b"second block".to_vec();
        let c1 = cid_v1_bytes(CODEC_DAG_JSON, &sha256(&b1));
        let c2 = cid_v1_bytes(CODEC_DAG_JSON, &sha256(&b2));
        let car = write_car(&c2, &[(c1.clone(), b1.clone()), (c2.clone(), b2.clone())]);
        let parsed = read_car(&car).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.root_cids, vec![c2]);
        assert_eq!(parsed.blocks.len(), 2);
        assert_eq!(parsed.blocks[0].block, b1);
        assert_eq!(parsed.blocks[1].block, b2);
        assert_eq!(parsed.blocks[0].cid, c1);
    }
}
