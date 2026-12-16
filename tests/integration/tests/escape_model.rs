//! Stateful property test of the guardian escape (protocol v4, invariant I6):
//! random sequences of opt-in, opt-out, guardian changes, escape attempts,
//! guardian co-signed actions and clock moves against the real SBF program in
//! LiteSVM, checked step by step against a reference model of the guardian,
//! the opted-in delay (bound to its guardian) and the escape timer.
//!
//! PROPTEST_CASES overrides the number of sequences (default 24; CI runs 256;
//! the long campaign in docs/assurance runs 4,096).

use pq_wallet_tests::*;
use proptest::prelude::*;
use solana_keypair::Keypair;
use solana_signer::Signer;

#[derive(Clone, Debug)]
enum Op {
    /// Owner + current guardian opt in with this delay (seconds; may be out of range).
    OptIn(u64),
    /// Owner + current guardian turn the escape off.
    OptOut,
    /// Owner + both guardians move to guardian `0` or `1`.
    SwitchGuardian(usize),
    /// PQ alone calls `GuardianEscape`.
    Escape,
    /// A guardian co-signed transfer.
    GuardianAction,
    /// The cluster clock moves forward by this many seconds.
    Wait(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => prop_oneof![
            Just(MIN_ESCAPE_DELAY_SECS),
            Just(MAX_ESCAPE_DELAY_SECS),
            MIN_ESCAPE_DELAY_SECS..3 * MIN_ESCAPE_DELAY_SECS,
            1u64..MIN_ESCAPE_DELAY_SECS,
            MAX_ESCAPE_DELAY_SECS + 1..u64::MAX / 2,
        ].prop_map(Op::OptIn),
        1 => Just(Op::OptOut),
        1 => (0usize..2).prop_map(Op::SwitchGuardian),
        4 => Just(Op::Escape),
        1 => Just(Op::GuardianAction),
        3 => prop_oneof![1u64..3_600, 86_000u64..90_000, 200_000u64..400_000].prop_map(Op::Wait),
    ]
}

#[derive(Debug)]
struct Model {
    /// Index of the current guardian, `None` once escaped.
    guardian: Option<usize>,
    /// Opted-in delay and the guardian it was made with.
    policy: Option<(u64, usize)>,
    escape_after: u64,
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(24),
        ..ProptestConfig::default()
    })]

    #[test]
    fn program_matches_the_escape_model(ops in proptest::collection::vec(op(), 1..40)) {
        let (mut svm, payer) = setup();
        let mut vault = Vault::new([91; 32]);
        send(&mut svm, &payer, &[vault.initialize_ix(&payer.pubkey())]).unwrap();
        svm.airdrop(&vault.wallet, 1_000_000_000_000).unwrap();
        let dest = det_keypair(91).pubkey();
        let guardians = [det_keypair(92), det_keypair(93)];
        let gix = with_signer(vault.set_guardian_ix(0, EXP, guardians[0].pubkey().as_array()), &guardians[0].pubkey());
        send_with_signers(&mut svm, &payer, &[gix], &[&guardians[0]]).unwrap();
        let mut model = Model { guardian: Some(0), policy: None, escape_after: 0 };
        let mut leaf = 1u32;
        let mut now = BASE_UNIX as u64;

        for op in ops {
            if leaf >= 60 {
                // Fresh tree for long sequences (guardian co-signs if present).
                let g: Option<&Keypair> = model.guardian.map(|i| &guardians[i]);
                vault.rotate(&mut svm, &payer, 63, g).unwrap();
                if model.guardian.is_some() {
                    model.escape_after = 0;
                }
                leaf = 1;
            }
            let exp = slot(&svm) + 1_000;
            let cur: Option<&Keypair> = model.guardian.map(|i| &guardians[i]);
            let (res, expect_ok) = match op.clone() {
                Op::OptIn(_) | Op::OptOut if cur.is_none() => {
                    let d = if let Op::OptIn(d) = op { d } else { 0 };
                    (send(&mut svm, &payer, &[vault.set_escape_delay_ix(leaf, exp, d)]), false)
                }
                Op::OptIn(delay) => {
                    let g = cur.unwrap();
                    let ix = with_signer(vault.set_escape_delay_ix(leaf, exp, delay), &g.pubkey());
                    let ok = (MIN_ESCAPE_DELAY_SECS..=MAX_ESCAPE_DELAY_SECS).contains(&delay);
                    (send_with_signers(&mut svm, &payer, &[ix], &[g]), ok)
                }
                Op::OptOut => {
                    let g = cur.unwrap();
                    let ix = with_signer(vault.set_escape_delay_ix(leaf, exp, 0), &g.pubkey());
                    (send_with_signers(&mut svm, &payer, &[ix], &[g]), true)
                }
                Op::SwitchGuardian(i) => {
                    let new = &guardians[i];
                    let mut ix = vault.set_guardian_ix(leaf, exp, new.pubkey().as_array());
                    let mut signers: Vec<&Keypair> = vec![new];
                    ix = with_signer(ix, &new.pubkey());
                    if let Some(g) = cur {
                        if g.pubkey() != new.pubkey() {
                            ix = with_signer(ix, &g.pubkey());
                            signers.push(g);
                        }
                    }
                    (send_with_signers(&mut svm, &payer, &[ix], &signers), true)
                }
                Op::Escape => {
                    let gk = cur.map(|g| g.pubkey()).unwrap_or_default();
                    let ix = vault.guardian_escape_ix(leaf, exp, &gk);
                    let ok = match (model.guardian, model.policy) {
                        (Some(g), Some((_, pg))) if pg == g => model.escape_after == 0 || now >= model.escape_after,
                        _ => false,
                    };
                    (send(&mut svm, &payer, &[ix]), ok)
                }
                Op::GuardianAction => {
                    let ix = vault.transfer_sol_ix(leaf, exp, &dest, 1_000_000 + leaf as u64);
                    match cur {
                        Some(g) => (send_with_signers(&mut svm, &payer, &[with_signer(ix, &g.pubkey())], &[g]), true),
                        None => (send(&mut svm, &payer, &[ix]), true),
                    }
                }
                Op::Wait(secs) => {
                    now += secs;
                    set_unix_time(&mut svm, now as i64);
                    continue;
                }
            };
            prop_assert_eq!(res.is_ok(), expect_ok, "op {:?}, model {:?}: {:?}", op, model, res.as_ref().err().map(|e| &e.err));
            if expect_ok {
                leaf += 1;
                match op {
                    Op::OptIn(delay) => {
                        model.policy = Some((delay, model.guardian.unwrap()));
                        model.escape_after = 0;
                    }
                    Op::OptOut => {
                        model.policy = None;
                        model.escape_after = 0;
                    }
                    Op::SwitchGuardian(i) => {
                        model.guardian = Some(i);
                        model.escape_after = 0;
                    }
                    Op::Escape => {
                        if model.escape_after == 0 {
                            model.escape_after = now + model.policy.unwrap().0;
                        } else {
                            model.guardian = None;
                            model.escape_after = 0;
                        }
                    }
                    Op::GuardianAction => {
                        if model.guardian.is_some() {
                            model.escape_after = 0;
                        }
                    }
                    Op::Wait(_) => unreachable!(),
                }
            }
            let st = read_state(&svm, &vault.state);
            let want_guardian = model.guardian.map(|i| *guardians[i].pubkey().as_array()).unwrap_or([0u8; 32]);
            prop_assert_eq!(st.guardian, want_guardian, "guardian after {:?}", op);
            prop_assert_eq!(st.escape_after, model.escape_after, "timer after {:?}", op);
            let policy_live = svm.get_account(&vault.escape).is_some_and(|a| a.lamports > 0 && a.owner == PROGRAM_ID);
            prop_assert_eq!(policy_live, model.policy.is_some(), "policy account after {:?}", op);
        }
    }
}
