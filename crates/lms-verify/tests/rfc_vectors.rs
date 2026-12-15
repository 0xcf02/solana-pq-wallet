//! RFC 8554 Appendix F and RFC 9858 Appendix A test vectors
//! (`vectors.json`, extracted by scripts/extract-lms-vectors.py).

use lms_verify::{hss_verify, LmsError};

struct V {
    name: String,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn vectors() -> Vec<V> {
    let doc: serde_json::Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| V {
            name: v["name"].as_str().unwrap().to_string(),
            public_key: hex(v["publicKey"].as_str().unwrap()),
            message: hex(v["message"].as_str().unwrap()),
            signature: hex(v["signature"].as_str().unwrap()),
        })
        .collect()
}

#[test]
fn every_rfc_vector_verifies() {
    let vs = vectors();
    assert_eq!(vs.len(), 4);
    for v in &vs {
        assert_eq!(hss_verify(&v.public_key, &v.message, &v.signature), Ok(()), "{}", v.name);
    }
}

#[test]
fn any_tampering_is_rejected() {
    for v in vectors() {
        let mut m = v.message.clone();
        m[0] ^= 1;
        assert_eq!(hss_verify(&v.public_key, &m, &v.signature), Err(LmsError::Invalid), "{} message", v.name);
        // Flip one bit in every 97th signature byte (C, y, path, embedded keys).
        for at in (8..v.signature.len()).step_by(97) {
            let mut s = v.signature.clone();
            s[at] ^= 0x10;
            assert!(hss_verify(&v.public_key, &v.message, &s).is_err(), "{} sig byte {at}", v.name);
        }
        let mut k = v.public_key.clone();
        let last = k.len() - 1;
        k[last] ^= 1;
        assert_eq!(hss_verify(&k, &v.message, &v.signature), Err(LmsError::Invalid), "{} root", v.name);
        assert!(hss_verify(&v.public_key, &v.message, &v.signature[..v.signature.len() - 1]).is_err());
    }
}

#[cfg(feature = "signer")]
mod signer {
    use super::*;
    use lms_verify::signer::{HssKey, LmsKey};

    fn be32(b: &[u8]) -> u32 {
        u32::from_be_bytes(b[..4].try_into().unwrap())
    }

    /// RFC 9858 A.1: SEED and I give the published key and signature.
    #[test]
    fn rfc9858_a1_is_reproduced_from_its_seed() {
        let v = vectors().into_iter().find(|v| v.name == "rfc9858-a1").unwrap();
        let key = LmsKey::generate(0x0a, 8, hex("202122232425262728292a2b2c2d2e2f").try_into().unwrap(), &hex("000102030405060708090a0b0c0d0e0f1011121314151617"));
        let hss = HssKey { levels: vec![key] };
        assert_eq!(hss.public_key(), v.public_key);
        let sig = &v.signature[4..];
        let (q, c) = (be32(sig), sig[8..8 + 24].to_vec());
        assert_eq!(hss.sign(&[], q, &c, &v.message), v.signature);
    }

    /// RFC 8554 Test Case 2: both levels from their seeds (Appendix A).
    #[test]
    fn rfc8554_tc2_is_reproduced_from_its_seeds() {
        let v = vectors().into_iter().find(|v| v.name == "rfc8554-tc2").unwrap();
        let top = LmsKey::generate(6, 3, hex("d08fabd4a2091ff0a8cb4ed834e74534").try_into().unwrap(), &hex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439"));
        let bottom = LmsKey::generate(5, 4, hex("215f83b7ccb9acbcd08db97b0d04dc2b").try_into().unwrap(), &hex("a1c4696e2608035a886100d05cd99945eb3370731884a8235e2fb3d4d71f2547"));
        let top_sig_len = 4 + (4 + 32 * 68) + 4 + 10 * 32;
        let hss = HssKey { levels: vec![top, bottom] };
        assert_eq!(hss.public_key(), v.public_key);
        let s0 = &v.signature[4..];
        let s1 = &v.signature[4 + top_sig_len + 56..];
        let links = vec![(be32(s0), s0[8..40].to_vec())];
        assert_eq!(hss.sign(&links, be32(s1), &s1[8..40], &v.message), v.signature);
    }
}
