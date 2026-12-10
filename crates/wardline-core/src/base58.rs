//! Minimal base58btc encoding/decoding (Bitcoin alphabet), used for `did:key` multibase.

use crate::WardlineError;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub fn encode(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    // Convert big-endian bytes into base58 digits via repeated division.
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1);
    let mut num: Vec<u8> = data[zeros..].to_vec();
    while !num.is_empty() {
        let mut rem: u16 = 0;
        let mut next: Vec<u8> = Vec::with_capacity(num.len());
        for &byte in &num {
            let acc = (rem << 8) | byte as u16;
            let q = (acc / 58) as u8;
            rem = acc % 58;
            if !next.is_empty() || q != 0 {
                next.push(q);
            }
        }
        digits.push(ALPHABET[rem as usize]);
        num = next;
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(d as char);
    }
    out
}

pub fn decode(input: &str) -> Result<Vec<u8>, WardlineError> {
    let mut bytes: Vec<u8> = Vec::with_capacity(input.len() * 3 / 4);
    let zeros = input.chars().take_while(|&c| c == '1').count();
    for c in input.chars().skip(zeros) {
        let val = match ALPHABET.iter().position(|&a| a as char == c) {
            Some(p) => p as u16,
            None => {
                return Err(WardlineError::InvalidDid(format!(
                    "invalid base58 character '{c}'"
                )))
            }
        };
        // multiply current big-endian number by 58, add val
        let mut carry = val;
        for byte in bytes.iter_mut().rev() {
            let acc = (*byte as u16) * 58 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for case in [&b""[..], b"a", b"hello world", &[0u8, 0, 1, 2, 3][..]] {
            let enc = encode(case);
            let dec = decode(&enc).unwrap();
            assert_eq!(dec, case);
        }
    }

    #[test]
    fn rejects_bad_chars() {
        assert!(decode("0OIl").is_err());
    }
}
