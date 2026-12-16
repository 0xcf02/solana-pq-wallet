//! Fixed cross-language vectors (`packages/sdk/test/vectors.json`, committed),
//! checked by the Rust verifier itself, without the signer.
//!
//! The crate's other tests check that signing and verifying agree with each
//! other, so a change applied to both sides (an address field, the checksum,
//! the tweak) passes them unnoticed; cargo-mutants found eight such survivors.
//! These vectors pin every intermediate value to the bytes the TypeScript SDK
//! and the deployed program agree on: the address, the tweak seed, the intent
//! digest, its base-w digits with checksum, the leaf node and the signature.
#![cfg(not(feature = "n24"))]

use pq_xmss::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn arr<const L: usize>(s: &str) -> [u8; L] {
    hex(s).try_into().unwrap()
}

#[test]
fn committed_vectors_verify_and_every_intermediate_value_matches() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../../packages/sdk/test/vectors.json")).unwrap();
    assert_eq!(doc["version"], 2);
    let program: [u8; 32] = arr(doc["programId"].as_str().unwrap());
    let state: [u8; 32] = arr(doc["state"].as_str().unwrap());
    let wallet: [u8; 32] = arr(doc["wallet"].as_str().unwrap());
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    // The wallet id comes from the epoch-0 tree.
    let genesis = cases.iter().find(|c| c["epoch"] == 0).unwrap();
    let id = vault_id(&arr(genesis["root"].as_str().unwrap()), &arr(genesis["pubSeed"].as_str().unwrap()));

    for c in cases {
        let epoch = c["epoch"].as_u64().unwrap() as u32;
        let leaf = c["leaf"].as_u64().unwrap() as u32;
        let expiry: u64 = c["expirySlot"].as_str().unwrap().parse().unwrap();
        let tag = c["tag"].as_u64().unwrap() as u8;
        let s = |k: &str| c[k].as_str().unwrap();
        let name = format!("epoch {epoch} leaf {leaf}");

        let a = adrs(adrs_type::WOTS_HASH, 7, 9, 0, epoch, leaf, 0);
        assert_eq!(a.to_vec(), hex(s("adrsChain7Step9")), "{name}: ADRS");

        let pub_seed: Hash = arr(s("pubSeed"));
        let ctx = TreeCtx::new(&program, &genesis_pub_seed(&id), &pub_seed, epoch);
        assert_eq!(ctx.seed.to_vec(), hex(s("tweakSeed")), "{name}: tweak seed");

        let randomizer: Hash = arr(s("randomizer"));
        let body = hex(s("bodyHex"));
        let digest = message_digest(&randomizer, &program, &state, &wallet, epoch, leaf, expiry, tag, &[&body]).unwrap();
        assert_eq!(digest.to_vec(), hex(s("digest")), "{name}: intent digest");

        let digits: Vec<u8> = c["digits"].as_array().unwrap().iter().map(|d| d.as_u64().unwrap() as u8).collect();
        assert_eq!(base_w_with_checksum(&digest).to_vec(), digits, "{name}: base-w digits and checksum");

        let sig: [u8; SIG_BYTES] = arr(s("signature"));
        let path: [u8; AUTH_PATH_BYTES] = arr(s("authPath"));
        let root: Hash = arr(s("root"));
        assert_eq!(leaf_from_signature(&ctx, leaf, &digest, &sig).to_vec(), hex(s("leafNode")), "{name}: leaf node");
        assert!(verify(&root, &ctx, leaf, &digest, &sig, &path), "{name}: committed signature verifies");

        // Any single-byte change of signature, path or digest is refused.
        for i in [0usize, SIG_BYTES / 2, SIG_BYTES - 1] {
            let mut bad = sig;
            bad[i] ^= 1;
            assert!(!verify(&root, &ctx, leaf, &digest, &bad, &path), "{name}: tampered signature byte {i}");
        }
        let mut bad_path = path;
        bad_path[AUTH_PATH_BYTES - 1] ^= 1;
        assert!(!verify(&root, &ctx, leaf, &digest, &sig, &bad_path), "{name}: tampered path");
        let mut bad_digest = digest;
        bad_digest[0] ^= 1;
        assert!(!verify(&root, &ctx, leaf, &bad_digest, &sig, &path), "{name}: other digest");
    }
}

/// `message_digest` accepts at most `MAX_BODY_PARTS` body parts.
#[test]
fn message_digest_refuses_more_than_max_body_parts() {
    let part: &[u8] = &[7];
    let ok: Vec<&[u8]> = vec![part; MAX_BODY_PARTS];
    let too_many: Vec<&[u8]> = vec![part; MAX_BODY_PARTS + 1];
    let z = [0u8; 32];
    assert!(message_digest(&[0; N], &z, &z, &z, 0, 0, 1, 1, &ok).is_some());
    assert!(message_digest(&[0; N], &z, &z, &z, 0, 0, 1, 1, &too_many).is_none());
}

/// The signer, from the committed master seed, reproduces the committed root,
/// leaf node, randomizer, signature and authentication path of every case
/// (cargo-mutants found signer internals untested by round trips alone).
#[cfg(feature = "signer")]
#[test]
fn signer_reproduces_the_committed_vectors() {
    use pq_xmss::signer::XmssKeypair;
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../../packages/sdk/test/vectors.json")).unwrap();
    let master: [u8; 32] = arr(doc["masterSeed"].as_str().unwrap());
    let program: [u8; 32] = arr(doc["programId"].as_str().unwrap());
    let state: [u8; 32] = arr(doc["state"].as_str().unwrap());
    let wallet: [u8; 32] = arr(doc["wallet"].as_str().unwrap());
    for c in doc["cases"].as_array().unwrap() {
        let epoch = c["epoch"].as_u64().unwrap() as u32;
        let leaf = c["leaf"].as_u64().unwrap() as u32;
        let expiry: u64 = c["expirySlot"].as_str().unwrap().parse().unwrap();
        let tag = c["tag"].as_u64().unwrap() as u8;
        let s = |k: &str| c[k].as_str().unwrap();
        let kp = XmssKeypair::from_master_seed(&master, epoch, &program);
        assert_eq!(kp.root().to_vec(), hex(s("root")), "epoch {epoch}: root");
        assert_eq!(kp.pub_seed.to_vec(), hex(s("pubSeed")), "epoch {epoch}: public seed");
        assert_eq!(kp.leaf(leaf).to_vec(), hex(s("leafNode")), "epoch {epoch} leaf {leaf}: leaf node");
        let body = hex(s("bodyHex"));
        let r = kp.randomizer(leaf, &[&program, &state, &wallet, &expiry.to_le_bytes(), &[tag], &body]);
        assert_eq!(r.to_vec(), hex(s("randomizer")), "epoch {epoch} leaf {leaf}: randomizer");
        let digest: Hash = arr(s("digest"));
        assert_eq!(kp.sign(leaf, &digest).to_vec(), hex(s("signature")), "epoch {epoch} leaf {leaf}: signature");
        assert_eq!(kp.auth_path(leaf).to_vec(), hex(s("authPath")), "epoch {epoch} leaf {leaf}: path");
    }
}
