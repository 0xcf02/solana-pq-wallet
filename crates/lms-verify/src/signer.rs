//! Reference LMS / HSS signer for tests and benchmarks (host only).
//!
//! Private keys follow RFC 8554 Appendix A:
//! `x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)`.
//! The randomizer `C` is an explicit input so the RFC test vectors can be
//! reproduced byte for byte. This is what an HSM does internally; it is not
//! a custody implementation (no state persistence, no zeroization).

use crate::*;
use std::vec::Vec;

/// One LMS tree with every node kept in memory.
pub struct LmsKey {
    pub lms: LmsParams,
    pub ots: OtsParams,
    pub id: [u8; 16],
    seed: Vec<u8>,
    /// `nodes[r]` for r in 1..2^(h+1) (index 0 unused), RFC 8554 numbering.
    nodes: Vec<Vec<u8>>,
}

fn h(parts: &[&[u8]], n: usize) -> Vec<u8> {
    sha256v(parts)[..n].to_vec()
}

impl LmsKey {
    pub fn generate(lms_id: u32, ots_id: u32, id: [u8; 16], seed: &[u8]) -> Self {
        let lms = LmsParams::from_id(lms_id).expect("LMS type");
        let ots = OtsParams::from_id(ots_id).expect("LM-OTS type");
        assert_eq!(seed.len(), lms.m, "SEED is m bytes");
        let mut key = Self { lms, ots, id, seed: seed.to_vec(), nodes: Vec::new() };
        let leaves = 1usize << lms.h;
        key.nodes = vec![Vec::new(); 2 * leaves];
        for q in 0..leaves {
            let k = key.ots_public(q as u32);
            let r = (leaves + q) as u32;
            key.nodes[leaves + q] = h(&[&id, &r.to_be_bytes(), &D_LEAF, &k], lms.m);
        }
        for r in (1..leaves).rev() {
            let (l, rr) = (key.nodes[2 * r].clone(), key.nodes[2 * r + 1].clone());
            key.nodes[r] = h(&[&id, &(r as u32).to_be_bytes(), &D_INTR, &l, &rr], lms.m);
        }
        key
    }

    fn x(&self, q: u32, i: usize) -> Vec<u8> {
        h(&[&self.id, &q.to_be_bytes(), &(i as u16).to_be_bytes(), &[0xff], &self.seed], self.ots.n)
    }

    fn chain(&self, q: u32, i: usize, mut tmp: Vec<u8>, from: u8, to: u8) -> Vec<u8> {
        for j in from..to {
            tmp = h(&[&self.id, &q.to_be_bytes(), &(i as u16).to_be_bytes(), &[j], &tmp], self.ots.n);
        }
        tmp
    }

    fn ots_public(&self, q: u32) -> Vec<u8> {
        let max = ((1u16 << self.ots.w) - 1) as u8;
        let mut y = Vec::with_capacity(self.ots.p * self.ots.n);
        for i in 0..self.ots.p {
            y.extend(self.chain(q, i, self.x(q, i), 0, max));
        }
        h(&[&self.id, &q.to_be_bytes(), &D_PBLC, &y], self.ots.n)
    }

    /// `type || otstype || I || T[1]`.
    pub fn public_key(&self) -> Vec<u8> {
        let mut k = self.lms.id.to_be_bytes().to_vec();
        k.extend(self.ots.id.to_be_bytes());
        k.extend(self.id);
        k.extend(&self.nodes[1]);
        k
    }

    /// LMS signature of `message` with leaf `q` and randomizer `c`.
    pub fn sign(&self, q: u32, c: &[u8], message: &[u8]) -> Vec<u8> {
        let n = self.ots.n;
        assert_eq!(c.len(), n);
        let digest = h(&[&self.id, &q.to_be_bytes(), &D_MESG, c, message], n);
        let mut qc = digest.clone();
        qc.extend(checksum(&digest, &self.ots));
        let mut sig = q.to_be_bytes().to_vec();
        sig.extend(self.ots.id.to_be_bytes());
        sig.extend(c);
        for i in 0..self.ots.p {
            sig.extend(self.chain(q, i, self.x(q, i), 0, coef(&qc, i, self.ots.w)));
        }
        sig.extend(self.lms.id.to_be_bytes());
        let leaves = 1u32 << self.lms.h;
        let mut r = leaves + q;
        while r > 1 {
            sig.extend(&self.nodes[(r ^ 1) as usize]);
            r /= 2;
        }
        sig
    }
}

/// An HSS key of `L` levels built from per-level keys; `sign` signs the
/// message with the bottom tree at leaf `q` and links each level with the
/// given leaves and randomizers.
pub struct HssKey {
    pub levels: Vec<LmsKey>,
}

impl HssKey {
    pub fn public_key(&self) -> Vec<u8> {
        let mut k = (self.levels.len() as u32).to_be_bytes().to_vec();
        k.extend(self.levels[0].public_key());
        k
    }

    /// `links[i] = (q, C)` used by level i to sign level i+1's public key;
    /// `(q, c)` signs the message at the bottom level.
    pub fn sign(&self, links: &[(u32, Vec<u8>)], q: u32, c: &[u8], message: &[u8]) -> Vec<u8> {
        assert_eq!(links.len() + 1, self.levels.len());
        let mut sig = (links.len() as u32).to_be_bytes().to_vec();
        for (i, (lq, lc)) in links.iter().enumerate() {
            let child = self.levels[i + 1].public_key();
            sig.extend(self.levels[i].sign(*lq, lc, &child));
            sig.extend(child);
        }
        sig.extend(self.levels.last().unwrap().sign(q, c, message));
        sig
    }
}
