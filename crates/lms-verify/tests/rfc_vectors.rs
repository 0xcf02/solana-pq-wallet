//! RFC 8554 Appendix F and RFC 9858 Appendix A test vectors
//! (`vectors.json`, extracted by scripts/extract-lms-vectors.py).

use lms_verify::{hss_verify, hss_verify_indexed, LmsError};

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

/// The global index of every RFC vector is the concatenation of its levels'
/// leaf indices (`q` is the first field of each LMS signature).
#[test]
fn rfc_vectors_report_their_leaf_index() {
    for v in vectors() {
        let idx = hss_verify_indexed(&v.public_key, &v.message, &v.signature).unwrap();
        assert!(idx < 1 << 40, "{}: {idx}", v.name);
    }
}

#[cfg(feature = "signer")]
mod indexed {
    use lms_verify::{hss_verify_indexed, signer::{HssKey, LmsKey}, LmsError};

    /// LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W8: small and fast.
    fn small(seed: u8) -> LmsKey {
        LmsKey::generate(0x0a, 8, [seed; 16], &[seed; 24])
    }

    #[test]
    fn index_is_q_for_one_level_and_concatenated_for_two() {
        let one = HssKey { levels: vec![small(1)] };
        let pk = one.public_key();
        for q in [0u32, 1, 17, 31] {
            let sig = one.sign(&[], q, &[q as u8; 24], b"m");
            assert_eq!(hss_verify_indexed(&pk, b"m", &sig), Ok(q as u64));
        }
        let two = HssKey { levels: vec![small(2), small(3)] };
        let pk2 = two.public_key();
        let mut last = None;
        for (top, bottom) in [(0u32, 0u32), (0, 31), (1, 0), (3, 7)] {
            let sig = two.sign(&[(top, vec![9; 24])], bottom, &[bottom as u8; 24], b"m");
            let idx = hss_verify_indexed(&pk2, b"m", &sig).unwrap();
            assert_eq!(idx, ((top as u64) << 5) | bottom as u64);
            assert!(last.is_none_or(|l| idx > l), "issuing order is strictly increasing");
            last = Some(idx);
        }
        // A forged signature yields no index.
        let mut bad = one.sign(&[], 4, &[4; 24], b"m");
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(hss_verify_indexed(&pk, b"m", &bad), Err(LmsError::Invalid));
    }
}
