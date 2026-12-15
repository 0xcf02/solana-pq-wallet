//! WOTS+ / Merkle verification on arbitrary inputs (must never panic), plus a
//! differential check: a genuine signature over a fuzzed digest verifies, and
//! flipping any single fuzzer-chosen bit of the signature, path, digest,
//! leaf index or root makes it fail.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pq_xmss::{signer::XmssKeypair, verify, Hash, TreeCtx, AUTH_PATH_BYTES, N, SIG_BYTES};
use std::sync::OnceLock;

fn keys() -> &'static XmssKeypair {
    static K: OnceLock<XmssKeypair> = OnceLock::new();
    K.get_or_init(|| XmssKeypair::from_master_seed(&[0x5a; 32], 3, &[0xc3; 32]))
}

const RAW: usize = N + N + 4 + N + SIG_BYTES + AUTH_PATH_BYTES;

fuzz_target!(|data: &[u8]| {
    // 1. Arbitrary bytes as (root, pub_seed, leaf, digest, sig, path).
    if data.len() >= RAW {
        let root: Hash = data[..N].try_into().unwrap();
        let seed: Hash = data[N..2 * N].try_into().unwrap();
        let leaf = u32::from_le_bytes(data[2 * N..2 * N + 4].try_into().unwrap());
        let digest: Hash = data[2 * N + 4..3 * N + 4].try_into().unwrap();
        let sig: [u8; SIG_BYTES] = data[3 * N + 4..3 * N + 4 + SIG_BYTES].try_into().unwrap();
        let path: [u8; AUTH_PATH_BYTES] = data[3 * N + 4 + SIG_BYTES..RAW].try_into().unwrap();
        let ctx = TreeCtx::new(&[7; 32], &seed, &seed, leaf);
        let _ = verify(&root, &ctx, leaf, &digest, &sig, &path);
    }

    // 2. Differential: genuine signature, then one flipped bit.
    if data.len() < N + 3 {
        return;
    }
    let k = keys();
    let digest: Hash = data[..N].try_into().unwrap();
    let leaf = (data[N] % 64) as u32;
    let sig = k.sign(leaf, &digest);
    let path = k.auth_path(leaf);
    let root = k.root();
    assert!(verify(&root, &k.ctx, leaf, &digest, &sig, &path), "genuine signature rejected");

    let pos = u16::from_le_bytes([data[N + 1], data[N + 2]]) as usize;
    let bit = 1u8 << (pos % 8);
    let span = SIG_BYTES + AUTH_PATH_BYTES + N + N + 1;
    let at = (pos / 8) % span;
    let (mut s, mut p, mut d, mut r, mut l) = (sig, path, digest, root, leaf);
    if at < SIG_BYTES {
        s[at] ^= bit;
    } else if at < SIG_BYTES + AUTH_PATH_BYTES {
        p[at - SIG_BYTES] ^= bit;
    } else if at < SIG_BYTES + AUTH_PATH_BYTES + N {
        d[at - SIG_BYTES - AUTH_PATH_BYTES] ^= bit;
    } else if at < SIG_BYTES + AUTH_PATH_BYTES + 2 * N {
        r[at - SIG_BYTES - AUTH_PATH_BYTES - N] ^= bit;
    } else {
        l ^= (bit as u32) & 63;
        if l == leaf {
            l ^= 1;
        }
    }
    assert!(!verify(&r, &k.ctx, l, &d, &s, &p), "mutated signature accepted");
});
