//! Every accepted manifest is exactly what `sign` writes for its content.
//!
//! The parser runs only behind a valid signature, and the public API signs only
//! valid manifests. So this target signs the raw input itself.
#![no_main]

use std::sync::LazyLock;

use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};
use libfuzzer_sys::fuzz_target;
use nix_seal_fuzz::edit;
use seal_core::{Manifest, SigningIdentity};

const VALID: &[u8] = include_bytes!("../../crates/seal-core/tests/golden/seal.json");

static KEYS: LazyLock<(SigningIdentity, PqdsaKeyPair)> = LazyLock::new(|| {
    let identity = SigningIdentity::generate().unwrap();
    let der = pem_content(identity.to_pem().unwrap().expose());
    let raw = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &der).unwrap();
    (identity, raw)
});

fuzz_target!(|data: &[u8]| {
    check(data);
    check(&edit(VALID, data));
});

fn check(bytes: &[u8]) {
    let (identity, raw) = &*KEYS;
    let mut signature = vec![0; ML_DSA_87_SIGNING.signature_len()];
    let message = [b"nix-seal/manifest/v1\n", bytes].concat();
    raw.sign(&message, &mut signature).unwrap();
    let trusted = [identity.signer().clone()];
    if let Ok(manifest) = Manifest::verify(bytes, &signature, &trusted) {
        assert_eq!(manifest.sign(identity).unwrap().0, bytes);
        for name in manifest.secrets.keys() {
            assert!(manifest.expected_key_ids(name).is_ok());
        }
    }
}

/// Decode the base64 lines of a PEM block whose length is a multiple of three.
fn pem_content(pem: &[u8]) -> Vec<u8> {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = std::str::from_utf8(pem).unwrap();
    let digits: Vec<usize> = text
        .lines()
        .filter(|line| !line.starts_with('-'))
        .flat_map(str::chars)
        .map(|digit| ALPHABET.find(digit).unwrap())
        .collect();
    digits
        .chunks(4)
        .map(|group| group.iter().fold(0, |bits, digit| bits << 6 | digit))
        .flat_map(|bits| [bits >> 16, bits >> 8, bits].map(|byte| (byte & 0xff) as u8))
        .collect()
}
