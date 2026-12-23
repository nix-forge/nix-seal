//! What an attacker with an admin key, or a mistake in the program, can write.
#![expect(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "shared by integration tests that change files on purpose"
)]

use std::fs;

use seal_core::{Manifest, Secret, SignerKey, SigningIdentity};

use crate::common::Lab;

pub(crate) fn admin_key(lab: &Lab) -> SigningIdentity {
    let pem = fs::read(lab.admin_file()).unwrap();
    SigningIdentity::from_pem(&Secret::new(pem)).unwrap()
}

pub(crate) fn manifest(lab: &Lab, key: &SigningIdentity) -> Manifest {
    let signer = SignerKey::from_pem(key.signer().to_pem().as_bytes()).unwrap();
    let signature = lab.read("seal.json.sig");
    Manifest::verify(&lab.read("seal.json"), &signature, &[signer]).unwrap()
}

pub(crate) fn sign(lab: &Lab, manifest: &Manifest, key: &SigningIdentity) {
    let (bytes, signature) = manifest.sign(key).unwrap();
    lab.write("seal.json", bytes);
    lab.write("seal.json.sig", signature);
}
