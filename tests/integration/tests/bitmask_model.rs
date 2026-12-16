//! Stateful property test (SR-24): random action sequences against the real
//! SBF program in LiteSVM, checked step by step against a reference model of
//! the spent bitmask, the epoch and the pending rotation. It also replays
//! every landed transaction's instruction later in the sequence, which must
//! always fail, and (protocol v4) sends rotation stages without an expiry or
//! after their expiry, which must fail without burning their leaf.
//!
//! PROPTEST_CASES overrides the number of sequences (default 24; CI runs 256;
//! the long campaign in docs/assurance runs 4,096).

use pq_wallet_tests::pq_xmss::signer::XmssKeypair;
use pq_wallet_tests::*;
use proptest::prelude::*;
use solana_instruction::Instruction;
use solana_signer::Signer;

#[derive(Clone, Debug)]
enum Op {
    Transfer(u32),
    Revoke(u32, u64),
    Stage(u32),
    /// A stage signed with expiry 0 (protocol v4: leaf 63 only).
    StageNoExpiry(u32),
    /// A stage signed with a 5-slot expiry, landed 6 slots later.
    StageExpired(u32),
    Confirm(u32),
    ReplayLanded(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0u32..64).prop_map(Op::Transfer),
        2 => (0u32..64, any::<u64>()).prop_map(|(l, m)| Op::Revoke(l, m & !(1 << (l % 64)))),
        1 => prop_oneof![Just(63u32), 58u32..63].prop_map(Op::Stage),
        1 => prop_oneof![Just(63u32), 0u32..63].prop_map(Op::StageNoExpiry),
        1 => prop_oneof![Just(63u32), 0u32..63].prop_map(Op::StageExpired),
        1 => (0u32..64).prop_map(Op::Confirm),
        2 => (0usize..1000).prop_map(Op::ReplayLanded),
    ]
}

#[derive(Default)]
struct Model {
    epoch: u32,
    spent: u64,
    staged: bool,
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(24),
        ..ProptestConfig::default()
    })]

    #[test]
    fn program_matches_the_bitmask_model(ops in proptest::collection::vec(op(), 1..40)) {
        let (mut svm, payer) = setup();
        let mut vault = Vault::new([77; 32]);
        send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
        svm.airdrop(&vault.wallet, 1_000_000_000_000).unwrap();
        let dest = det_keypair(77).pubkey();
        let mut model = Model::default();
        let mut staged_keys: Option<XmssKeypair> = None;
        let mut landed: Vec<Instruction> = Vec::new();

        for op in ops {
            let (ix, expect_ok): (Instruction, bool) = match op.clone() {
                Op::Transfer(leaf) => (
                    vault.transfer_sol_ix(leaf, EXP, &dest, 1_000_000 + leaf as u64),
                    leaf != 63 && model.spent & (1 << leaf) == 0,
                ),
                Op::Revoke(leaf, mask) => (
                    vault.revoke_leaves_ix(leaf, EXP, mask),
                    leaf != 63 && model.spent & (1 << leaf) == 0 && mask != 0 && mask & (1 << 63) == 0,
                ),
                Op::Stage(leaf) | Op::StageNoExpiry(leaf) => {
                    let no_expiry = matches!(op, Op::StageNoExpiry(_));
                    let (ix, next) = vault.rotate_root_ix(leaf, if no_expiry { 0 } else { EXP });
                    let after = model.spent | (1 << leaf);
                    // I5: only leaf 63 may omit the expiry. I7: leaf 63 replaces
                    // a pending rotation only as the last unspent leaf.
                    let ok = model.spent & (1 << leaf) == 0
                        && (!no_expiry || leaf == 63)
                        && (leaf != 63 || !model.staged || after == u64::MAX);
                    if ok {
                        staged_keys = Some(next);
                    }
                    (ix, ok)
                }
                Op::StageExpired(leaf) => {
                    let ix = vault.rotate_root_ix(leaf, slot(&svm) + 5).0;
                    let s = slot(&svm);
                    svm.warp_to_slot(s + 6);
                    (ix, false)
                }
                Op::Confirm(leaf) => match &staged_keys {
                    Some(next) if model.staged => (vault.confirm_rotation_ix(next, leaf, 0), leaf != 63),
                    _ => {
                        let next = XmssKeypair::from_master_seed(&vault.master, model.epoch + 1, PROGRAM_ID.as_array());
                        (vault.confirm_rotation_ix(&next, leaf % 63, 0), false)
                    }
                },
                Op::ReplayLanded(i) => {
                    if landed.is_empty() {
                        continue;
                    }
                    (landed[i % landed.len()].clone(), false)
                }
            };
            let res = send(&mut svm, &payer, &[ix.clone()]);
            prop_assert_eq!(res.is_ok(), expect_ok, "op {:?}: {:?}", op, res.err().map(|e| e.err));
            if expect_ok {
                landed.push(ix);
                match op {
                    Op::Transfer(leaf) => model.spent |= 1 << leaf,
                    Op::Revoke(leaf, mask) => model.spent |= (1 << leaf) | mask,
                    Op::Stage(leaf) | Op::StageNoExpiry(leaf) => {
                        model.spent |= 1 << leaf;
                        model.staged = true;
                    }
                    Op::Confirm(leaf) => {
                        model.epoch += 1;
                        model.spent = 1 << leaf;
                        model.staged = false;
                        vault.keys = staged_keys.take().unwrap();
                    }
                    Op::ReplayLanded(_) | Op::StageExpired(_) => unreachable!(),
                }
            }
            let st = read_state(&svm, &vault.state);
            prop_assert_eq!(st.spent, model.spent, "bitmask after {:?}", op);
            prop_assert_eq!(st.epoch, model.epoch);
            prop_assert_eq!(st.root, vault.keys.root());
            let pending_live = svm.get_account(&vault.pending).is_some_and(|a| a.lamports > 0 && a.owner == PROGRAM_ID);
            prop_assert_eq!(pending_live, model.staged);
        }
    }
}
