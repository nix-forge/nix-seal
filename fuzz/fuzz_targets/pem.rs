//! Every accepted key file is exactly what we would write for that key.
//!
//! Encrypted keys are left out: each accepted container costs 600,000 PBKDF2
//! rounds, and its outer layers use the same readers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nix_seal_fuzz::edit;
use seal_core::{RecipientKey, Secret, SignerKey, SigningIdentity, TargetIdentity};

const PARTY: &[u8] = include_bytes!("../../crates/seal-core/tests/golden/laptop.pem");
const PRIVATE: &[u8] =
    include_bytes!("../../crates/seal-core/tests/golden/TEST-ONLY-target.key.pem");

fuzz_target!(|data: &[u8]| {
    check_public(data);
    check_public(&edit(PARTY, data));
    check_private(data);
    check_private(&edit(PRIVATE, data));
});

fn check_public(text: &[u8]) {
    if let Ok(key) = RecipientKey::from_pem(text) {
        assert_eq!(key.to_pem().as_bytes(), text);
    }
    if let Ok(key) = SignerKey::from_pem(text) {
        assert_eq!(key.to_pem().as_bytes(), text);
    }
    if let (Ok(recipient), Ok(signer)) = (
        RecipientKey::from_party_pem(text),
        SignerKey::from_party_pem(text),
    ) {
        assert_eq!((recipient.to_pem() + &signer.to_pem()).as_bytes(), text);
    }
}

fn check_private(text: &[u8]) {
    let secret = Secret::new(text.to_vec());
    match (
        TargetIdentity::from_pem(&secret),
        SigningIdentity::from_pem(&secret),
    ) {
        (Ok(first), Ok(last)) => {
            let both = [
                first.to_pem().unwrap().expose(),
                last.to_pem().unwrap().expose(),
            ]
            .concat();
            assert_eq!(both, text);
        }
        (Ok(key), Err(_)) => assert!(text.starts_with(key.to_pem().unwrap().expose())),
        (Err(_), Ok(key)) => assert!(text.ends_with(key.to_pem().unwrap().expose())),
        (Err(_), Err(_)) => {}
    }
}
