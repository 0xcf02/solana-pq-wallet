//! # lms-verify
//!
//! A `no_std`, allocation-free HSS/LMS signature verifier (RFC 8554) with the
//! SHA-256/192 parameter sets of RFC 9858 (NIST SP 800-208), written for
//! Solana programs: every hash is one `sol_sha256` syscall on chain and the
//! `sha2` crate off chain.
//!
//! Status: **feasibility prototype** for the whitepaper's HSM study
//! (`docs/LMS_HSS_FEASIBILITY.md`). It is checked against the RFC 8554 and
//! RFC 9858 test vectors, but it is not used by the wallet program, is not
//! audited and has no CAVP/ACVP validation.
//!
//! Supported parameter sets (SHA-256 family only):
//! * LM-OTS: `LMOTS_SHA256_N32_W4/W8` (3, 4), `LMOTS_SHA256_N24_W4/W8` (7, 8).
//!   W1 and W2 are refused: their `z` array exceeds one SBF stack frame and
//!   their signatures (4.8-8.5 KB) do not fit a 4,096-byte v1 transaction.
//! * LMS: `LMS_SHA256_M32_H5..H25` (5-9), `LMS_SHA256_M24_H5..H25` (0x0A-0x0E).
//! * HSS with up to 8 levels.

#![cfg_attr(not(any(feature = "signer", test)), no_std)]

#[cfg(feature = "signer")]
pub mod signer;

use pq_xmss::sha256v;

/// Domain separators of RFC 8554 Section 4.1 / 5.3.
pub const D_PBLC: [u8; 2] = [0x80, 0x80];
pub const D_MESG: [u8; 2] = [0x81, 0x81];
pub const D_LEAF: [u8; 2] = [0x82, 0x82];
pub const D_INTR: [u8; 2] = [0x83, 0x83];

/// Largest `p * n` this verifier accepts (`LMOTS_SHA256_N32_W4`: 67 * 32).
pub const MAX_Z_BYTES: usize = 67 * 32;
/// Most HSS levels accepted.
pub const MAX_LEVELS: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LmsError {
    /// Wrong length, truncated input or inconsistent type codes.
    Malformed,
    /// A type code outside the supported parameter sets.
    Unsupported,
    /// Well-formed but does not verify.
    Invalid,
}

/// LM-OTS parameters (RFC 8554 Table 1, RFC 9858 Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OtsParams {
    pub id: u32,
    /// Hash output bytes (24 or 32).
    pub n: usize,
    /// Winternitz width in bits (4 or 8).
    pub w: u8,
    /// Number of chains.
    pub p: usize,
    /// Checksum left shift.
    pub ls: u8,
}

impl OtsParams {
    pub const fn from_id(id: u32) -> Option<Self> {
        Some(match id {
            3 => Self { id, n: 32, w: 4, p: 67, ls: 4 },
            4 => Self { id, n: 32, w: 8, p: 34, ls: 0 },
            7 => Self { id, n: 24, w: 4, p: 51, ls: 4 },
            8 => Self { id, n: 24, w: 8, p: 26, ls: 0 },
            _ => return None,
        })
    }
    /// LM-OTS signature length: `type || C || y[p]`.
    pub const fn sig_len(&self) -> usize {
        4 + self.n * (self.p + 1)
    }
}

/// LMS parameters (RFC 8554 Table 2, RFC 9858 Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmsParams {
    pub id: u32,
    /// Hash output bytes (24 or 32).
    pub m: usize,
    /// Tree height.
    pub h: u32,
}

impl LmsParams {
    pub const fn from_id(id: u32) -> Option<Self> {
        Some(match id {
            5..=9 => Self { id, m: 32, h: 5 * (id - 4) },
            0x0a..=0x0e => Self { id, m: 24, h: 5 * (id - 9) },
            _ => return None,
        })
    }
    /// LMS signature length: `q || ots_sig || type || path[h]`.
    pub const fn sig_len(&self, ots: &OtsParams) -> usize {
        4 + ots.sig_len() + 4 + self.h as usize * self.m
    }
    /// LMS public key length: `type || otstype || I || T[1]`.
    pub const fn pub_len(&self) -> usize {
        4 + 4 + 16 + self.m
    }
}

#[inline(always)]
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// `coef(S, i, w)` of RFC 8554 Section 3.1.3.
#[inline(always)]
pub fn coef(s: &[u8], i: usize, w: u8) -> u8 {
    let w = w as usize;
    let mask = ((1u16 << w) - 1) as u8;
    let byte = s[i * w / 8];
    let shift = 8 - (w * (i % (8 / w)) + w);
    (byte >> shift) & mask
}

/// `Cksm(S)` of RFC 8554 Algorithm 2, as a big-endian `u16`.
#[inline(always)]
pub fn checksum(q: &[u8], ots: &OtsParams) -> [u8; 2] {
    let max = (1u32 << ots.w) - 1;
    let mut sum = 0u32;
    let digits = ots.n * 8 / ots.w as usize;
    for i in 0..digits {
        sum += max - coef(q, i, ots.w) as u32;
    }
    ((sum << ots.ls) as u16).to_be_bytes()
}

/// RFC 8554 Algorithm 4b: the candidate LM-OTS public key `Kc` (first `n`
/// bytes of the returned array).
pub fn ots_candidate(ots: &OtsParams, id: &[u8; 16], q: u32, message: &[u8], sig: &[u8]) -> Result<[u8; 32], LmsError> {
    if sig.len() != ots.sig_len() || be32(sig) != ots.id {
        return Err(LmsError::Malformed);
    }
    let n = ots.n;
    let c = &sig[4..4 + n];
    let y = &sig[4 + n..];
    let qb = q.to_be_bytes();
    let digest = sha256v(&[id, &qb, &D_MESG, c, message]);
    // Q || Cksm(Q)
    let mut qc = [0u8; 34];
    qc[..n].copy_from_slice(&digest[..n]);
    let ck = checksum(&qc[..n], ots);
    qc[n..n + 2].copy_from_slice(&ck);
    let max = ((1u16 << ots.w) - 1) as u8;

    let mut z = [0u8; MAX_Z_BYTES];
    // I || u32str(q) || u16str(i) || u8str(j) || tmp, rewritten in place: one
    // SHA-256 block (47 or 55 bytes) per chain step.
    let mut buf = [0u8; 16 + 4 + 2 + 1 + 32];
    buf[..16].copy_from_slice(id);
    buf[16..20].copy_from_slice(&qb);
    for i in 0..ots.p {
        let a = coef(&qc, i, ots.w);
        buf[20..22].copy_from_slice(&(i as u16).to_be_bytes());
        buf[23..23 + n].copy_from_slice(&y[i * n..(i + 1) * n]);
        let mut j = a;
        while j < max {
            buf[22] = j;
            let h = sha256v(&[&buf[..23 + n]]);
            buf[23..23 + n].copy_from_slice(&h[..n]);
            j += 1;
        }
        z[i * n..(i + 1) * n].copy_from_slice(&buf[23..23 + n]);
    }
    Ok(sha256v(&[id, &qb, &D_PBLC, &z[..ots.p * n]]))
}

/// RFC 8554 Algorithm 6a (LMS verification). `pubkey` is
/// `type || otstype || I || T[1]`, `sig` exactly one LMS signature.
pub fn lms_verify(pubkey: &[u8], message: &[u8], sig: &[u8]) -> Result<(), LmsError> {
    if pubkey.len() < 8 {
        return Err(LmsError::Malformed);
    }
    let lms = LmsParams::from_id(be32(pubkey)).ok_or(LmsError::Unsupported)?;
    let ots = OtsParams::from_id(be32(&pubkey[4..])).ok_or(LmsError::Unsupported)?;
    if pubkey.len() != lms.pub_len() || ots.n != lms.m || sig.len() != lms.sig_len(&ots) {
        return Err(LmsError::Malformed);
    }
    let id: &[u8; 16] = pubkey[8..24].try_into().unwrap();
    let root = &pubkey[24..];
    let q = be32(sig);
    if q >= (1u32 << lms.h) {
        return Err(LmsError::Invalid);
    }
    let ots_sig = &sig[4..4 + ots.sig_len()];
    let rest = &sig[4 + ots.sig_len()..];
    if be32(rest) != lms.id {
        return Err(LmsError::Malformed);
    }
    let path = &rest[4..];
    let kc = ots_candidate(&ots, id, q, message, ots_sig)?;

    let m = lms.m;
    let mut node = (1u32 << lms.h) + q;
    let mut tmp = sha256v(&[id, &node.to_be_bytes(), &D_LEAF, &kc[..m]]);
    let mut i = 0;
    while node > 1 {
        let sib = &path[i * m..(i + 1) * m];
        let parent = (node / 2).to_be_bytes();
        tmp = if node & 1 == 1 {
            sha256v(&[id, &parent, &D_INTR, sib, &tmp[..m]])
        } else {
            sha256v(&[id, &parent, &D_INTR, &tmp[..m], sib])
        };
        node /= 2;
        i += 1;
    }
    let mut acc = 0u8;
    for k in 0..m {
        acc |= tmp[k] ^ root[k];
    }
    if acc == 0 {
        Ok(())
    } else {
        Err(LmsError::Invalid)
    }
}

/// Length of the LMS signature that starts `sig`, read from its type codes.
fn lms_sig_len_at(sig: &[u8]) -> Result<usize, LmsError> {
    if sig.len() < 8 {
        return Err(LmsError::Malformed);
    }
    let ots = OtsParams::from_id(be32(&sig[4..])).ok_or(LmsError::Unsupported)?;
    let at = 4 + ots.sig_len();
    if sig.len() < at + 4 {
        return Err(LmsError::Malformed);
    }
    let lms = LmsParams::from_id(be32(&sig[at..])).ok_or(LmsError::Unsupported)?;
    Ok(lms.sig_len(&ots))
}

/// Length of the LMS public key that starts `key`.
fn lms_pub_len_at(key: &[u8]) -> Result<usize, LmsError> {
    if key.len() < 4 {
        return Err(LmsError::Malformed);
    }
    Ok(LmsParams::from_id(be32(key)).ok_or(LmsError::Unsupported)?.pub_len())
}

/// RFC 8554 Algorithm 6a for HSS: `pubkey = u32str(L) || lms_pub[0]`,
/// `sig = u32str(L-1) || (lms_sig[i] || lms_pub[i+1])* || lms_sig[L-1]`.
pub fn hss_verify(pubkey: &[u8], message: &[u8], sig: &[u8]) -> Result<(), LmsError> {
    hss_verify_indexed(pubkey, message, sig).map(|_| ())
}

/// [`hss_verify`], returning the signature's global leaf index: the leaf
/// indices `q` of every level, top first, concatenated as
/// `q_0 || q_1 || ... || q_{L-1}` with `h_i` bits each. Signatures of one
/// HSS key in the order its signer issues them have strictly increasing
/// indices, so a verifier that requires each index to exceed the last one
/// accepted refuses any reuse of a one-time key, whatever the signer's state
/// (second review, item 15). Keys whose levels total more than 64 bits of
/// height are `Unsupported`.
pub fn hss_verify_indexed(pubkey: &[u8], message: &[u8], sig: &[u8]) -> Result<u64, LmsError> {
    if pubkey.len() < 4 || sig.len() < 4 {
        return Err(LmsError::Malformed);
    }
    let levels = be32(pubkey);
    if levels == 0 || levels > MAX_LEVELS || be32(sig) != levels - 1 {
        return Err(LmsError::Malformed);
    }
    let mut key = &pubkey[4..];
    let mut rest = &sig[4..];
    let mut index: u64 = 0;
    let mut bits: u32 = 0;
    for _ in 0..levels - 1 {
        let sl = lms_sig_len_at(rest)?;
        // The type codes promise `sl` bytes; a truncated signature must be an
        // error, not a panic in `split_at` (found by the malformed-input test).
        if rest.len() < sl {
            return Err(LmsError::Malformed);
        }
        let (lms_sig, after) = rest.split_at(sl);
        let pl = lms_pub_len_at(after)?;
        if after.len() < pl {
            return Err(LmsError::Malformed);
        }
        let (next_key, after) = after.split_at(pl);
        lms_verify(key, next_key, lms_sig)?;
        (index, bits) = push_index(index, bits, key, lms_sig)?;
        key = next_key;
        rest = after;
    }
    lms_verify(key, message, rest)?;
    let (index, _) = push_index(index, bits, key, rest)?;
    Ok(index)
}

/// Append the `q` of a verified LMS signature under `key` to `index`.
#[inline(always)]
fn push_index(index: u64, bits: u32, key: &[u8], lms_sig: &[u8]) -> Result<(u64, u32), LmsError> {
    let h = LmsParams::from_id(be32(key)).ok_or(LmsError::Unsupported)?.h;
    let total = bits + h;
    if total > 64 {
        return Err(LmsError::Unsupported);
    }
    let shifted = if h == 64 { 0 } else { index << h };
    Ok((shifted | be32(lms_sig) as u64, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The composite index: levels concatenate their q, and more than 64 bits
    /// of total height is refused. No real key reaches 64 bits (three H25
    /// levels would be needed), so this is checked on push_index directly.
    #[test]
    fn push_index_concatenates_and_refuses_more_than_64_bits() {
        let h10 = 0x0bu32.to_be_bytes(); // LMS_SHA256_M24_H10
        let h25 = 9u32.to_be_bytes(); // LMS_SHA256_M32_H25
        let q = |v: u32| v.to_be_bytes();
        assert_eq!(push_index(0, 0, &h10, &q(7)), Ok((7, 10)));
        assert_eq!(push_index(7, 10, &h10, &q(3)), Ok(((7 << 10) | 3, 20)));
        assert_eq!(push_index(1, 50, &h10, &q(1)), Ok(((1 << 10) | 1, 60)), "50 + 10 bits fit");
        assert_eq!(push_index(1, 60, &h10, &q(1)), Err(LmsError::Unsupported), "60 + 10 bits do not");
        assert_eq!(push_index(0, 40, &h25, &q(0)), Err(LmsError::Unsupported));
        assert_eq!(push_index(1, 39, &h25, &q(2)), Ok(((1 << 25) | 2, 64)), "exactly 64 bits fit");
        assert_eq!(push_index(0, 0, &1u32.to_be_bytes(), &q(0)), Err(LmsError::Unsupported));
    }

    #[test]
    fn parameter_tables() {
        // RFC 8554 Table 1 / RFC 9858 Table 1 (p, ls) and signature sizes.
        assert_eq!(OtsParams::from_id(4).unwrap().sig_len(), 4 + 32 * 35);
        assert_eq!(OtsParams::from_id(8).unwrap().sig_len(), 4 + 24 * 27);
        assert_eq!(OtsParams::from_id(7).unwrap().sig_len(), 4 + 24 * 52);
        assert_eq!(LmsParams::from_id(0x0b).unwrap().h, 10);
        assert_eq!(LmsParams::from_id(9).unwrap().h, 25);
        assert!(OtsParams::from_id(1).is_none() && OtsParams::from_id(6).is_none(), "W1/W2 refused");
        // Checksum widths: the shifted checksum of an all-zero digest.
        for id in [3u32, 4, 7, 8] {
            let o = OtsParams::from_id(id).unwrap();
            let max = (((1u32 << o.w) - 1) * (o.n as u32 * 8 / o.w as u32)) << o.ls;
            assert!(max < 1 << 16, "checksum fits u16 for {id}");
        }
    }
}
