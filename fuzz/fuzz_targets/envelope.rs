//! No input makes the envelope reader panic, accept two encodings of one
//! envelope, or return a value other than the encrypted one.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use nix_seal_fuzz::edit;
use seal_core::{Envelope, MAX_RECIPIENTS, Secret, TargetIdentity};

const VALID: &[u8] = include_bytes!("../../crates/seal-core/tests/golden/envelope.cms");
const KEY: &[u8] = include_bytes!("../../crates/seal-core/tests/golden/TEST-ONLY-target.key.pem");
const VALUE: &[u8] = b"This value is public. It must decrypt forever.\n";

static IDENTITY: LazyLock<TargetIdentity> =
    LazyLock::new(|| TargetIdentity::from_pem(&Secret::new(KEY.to_vec())).unwrap());

fuzz_target!(|data: &[u8]| {
    check(data);
    check(&edit(VALID, data));
});

fn check(bytes: &[u8]) {
    // `parse` compares its own encoding with the input. What can be observed
    // from outside is that the parts are in order and that nothing may follow.
    let Ok(envelope) = Envelope::parse(bytes) else {
        return;
    };
    assert!((1..=MAX_RECIPIENTS).contains(&envelope.key_ids().len()));
    assert!(envelope.key_ids().is_sorted_by(|a, b| a < b));
    assert!(Envelope::parse(&[bytes, &[0]].concat()).is_err());
    if let Ok(value) = envelope.open(envelope.name(), &IDENTITY) {
        assert!(value.matches(VALUE));
    }
}
