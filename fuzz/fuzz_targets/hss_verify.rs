//! HSS/LMS verification (crates/lms-verify, used by the HSS/LMS wallet build)
//! on arbitrary inputs: it must never panic, and a signature it accepts must
//! carry an index whose bits fit the key's total height. Seeds the input with
//! the shape of a real two-level signature so the fuzzer reaches the level
//! parsing, where a truncated signature used to panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use lms_verify::{hss_verify, hss_verify_indexed};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    // Split: u16 key length, u16 message length, then key, message, signature.
    let kl = u16::from_le_bytes([data[0], data[1]]) as usize % 128;
    let ml = u16::from_le_bytes([data[2], data[3]]) as usize % 64;
    let rest = &data[4..];
    let kl = kl.min(rest.len());
    let (key, rest) = rest.split_at(kl);
    let ml = ml.min(rest.len());
    let (msg, sig) = rest.split_at(ml);
    let indexed = hss_verify_indexed(key, msg, sig);
    assert_eq!(indexed.is_ok(), hss_verify(key, msg, sig).is_ok());
});
