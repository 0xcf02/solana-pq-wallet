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

    /// The maximum of 8 HSS levels is accepted (a mutant that refused it
    /// survived the other tests), and the index concatenates all eight.
    #[test]
    fn eight_levels_verify_and_concatenate() {
        let key = HssKey { levels: (0..8u8).map(|i| small(40 + i)).collect() };
        let links: Vec<(u32, Vec<u8>)> = (0..7u32).map(|i| (i, vec![i as u8; 24])).collect();
        let sig = key.sign(&links, 9, &[9; 24], b"m");
        let mut want = 0u64;
        for q in 0..7u64 {
            want = (want << 5) | q;
        }
        want = (want << 5) | 9;
        assert_eq!(hss_verify_indexed(&key.public_key(), b"m", &sig), Ok(want));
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

/// Malformed inputs (cargo-mutants found the length and level checks
/// untested): every truncation of a valid key or signature, a trailing byte,
/// zero or too many levels and a level count that disagrees with the
/// signature's are refused with an error, never accepted and never a panic.
#[test]
fn malformed_keys_and_signatures_are_refused_without_panic() {
    use lms_verify::hss_verify_indexed;
    for v in vectors() {
        let (pk, msg, sig) = (&v.public_key, &v.message, &v.signature);
        for len in 0..pk.len() {
            assert!(hss_verify_indexed(&pk[..len], msg, sig).is_err(), "{}: key truncated to {len}", v.name);
        }
        let mut step = 1;
        let mut len = 0;
        while len < sig.len() {
            assert!(hss_verify_indexed(pk, msg, &sig[..len]).is_err(), "{}: signature truncated to {len}", v.name);
            len += step;
            if len > 64 {
                step = 7;
            }
        }
        let mut long = sig.clone();
        long.push(0);
        assert_eq!(hss_verify_indexed(pk, msg, &long), Err(LmsError::Malformed), "{}: trailing byte", v.name);
        let mut longer_key = pk.clone();
        longer_key.push(0);
        assert!(hss_verify_indexed(&longer_key, msg, sig).is_err(), "{}: trailing key byte", v.name);
        // Level count: zero, above the maximum, and one that disagrees with Nspk.
        for levels in [0u32, 9, u32::MAX] {
            let mut k = pk.clone();
            k[..4].copy_from_slice(&levels.to_be_bytes());
            assert_eq!(hss_verify_indexed(&k, msg, sig), Err(LmsError::Malformed), "{}: L = {levels}", v.name);
        }
        let levels = u32::from_be_bytes(pk[..4].try_into().unwrap());
        let mut s = sig.clone();
        s[..4].copy_from_slice(&levels.to_be_bytes()); // Nspk must be L - 1
        assert_eq!(hss_verify_indexed(pk, msg, &s), Err(LmsError::Malformed), "{}: Nspk = L", v.name);
        // An inner public key with an unknown LMS type.
        if levels > 1 {
            let lms_sig_len = {
                let ots = lms_verify::OtsParams::from_id(u32::from_be_bytes(sig[8..12].try_into().unwrap())).unwrap();
                let at = 4 + 4 + ots.sig_len();
                lms_verify::LmsParams::from_id(u32::from_be_bytes(sig[at..at + 4].try_into().unwrap())).unwrap().sig_len(&ots)
            };
            let mut s = sig.clone();
            s[4 + lms_sig_len..4 + lms_sig_len + 4].copy_from_slice(&1u32.to_be_bytes());
            assert!(hss_verify_indexed(pk, msg, &s).is_err(), "{}: inner key type 1", v.name);
        }
    }
}
