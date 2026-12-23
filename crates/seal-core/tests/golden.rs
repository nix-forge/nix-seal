//! Files written by the first version. They must stay readable forever: a
//! failure here means that real repositories would stop working too.
//!
//! The private keys in `golden/` were made for this test and protect nothing.
//!
//! Only before the first release may the manifest change. After editing
//! `expected_manifest`, write it and its signature with
//! `SEAL_WRITE_GOLDEN=1 cargo test -p seal-core --test golden manifest`,
//! then run the tests again.
#![expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test with checked-in vectors"
)]

use std::{env, fs};

use seal_core::{
    Admin, Digest, Envelope, Manifest, PartyName, RecipientKey, Recovery, RecoveryCode,
    RepositoryId, Secret, SecretEntry, SecretName, SignerKey, SigningIdentity, TargetIdentity,
};

const ENVELOPE: &[u8] = include_bytes!("golden/envelope.cms");
const MANIFEST: &[u8] = include_bytes!("golden/seal.json");
const SIGNATURE: &[u8] = include_bytes!("golden/seal.json.sig");
const ADMIN: &[u8] = include_bytes!("golden/laptop.pem");
const ADMIN_KEY: &[u8] = include_bytes!("golden/TEST-ONLY-admin-signing.key.pem");
const TARGET_KEY: &[u8] = include_bytes!("golden/TEST-ONLY-target.key.pem");
const RECOVERY_KEY: &[u8] = include_bytes!("golden/TEST-ONLY-recovery.key.pem");
const RECOVERY_CODE: &[u8] = include_bytes!("golden/TEST-ONLY-recovery-code.txt");
const VALUE: &[u8] = b"This value is public. It must decrypt forever.\n";

fn name() -> SecretName {
    SecretName::parse("golden/secret").unwrap()
}

fn target() -> TargetIdentity {
    TargetIdentity::from_pem(&Secret::new(TARGET_KEY.to_vec())).unwrap()
}

fn recovery() -> TargetIdentity {
    let code = RecoveryCode::parse(&Secret::new(RECOVERY_CODE.to_vec())).unwrap();
    TargetIdentity::from_encrypted_pem(RECOVERY_KEY, code.as_password()).unwrap()
}

fn expected_manifest() -> Manifest {
    let admin = Admin {
        encryption: RecipientKey::from_party_pem(ADMIN).unwrap().fingerprint(),
        signing: SignerKey::from_party_pem(ADMIN).unwrap().fingerprint(),
    };
    let desktop = PartyName::parse("alice@desktop").unwrap();
    let entry = SecretEntry {
        rotate: Some("example reason".to_owned()),
        sha512: Digest::of(ENVELOPE),
        targets: [desktop.clone()].into(),
        updated: "2026-12-21".to_owned(),
    };
    Manifest {
        admins: [(PartyName::parse("laptop").unwrap(), admin)].into(),
        recovery: Recovery {
            encryption: recovery().recipient().fingerprint(),
            file: Digest::of(RECOVERY_KEY),
        },
        repository: RepositoryId::parse("5a4eb663b650c690230319ba451bc9c5").unwrap(),
        serial: 42,
        targets: [(desktop, target().recipient().fingerprint())].into(),
        secrets: [(name(), entry)].into(),
    }
}

#[test]
fn target_key_opens_the_envelope() {
    let envelope = Envelope::parse(ENVELOPE).unwrap();
    assert!(envelope.open(&name(), &target()).unwrap().matches(VALUE));
}

#[test]
fn recovery_code_opens_the_envelope() {
    let envelope = Envelope::parse(ENVELOPE).unwrap();
    assert!(envelope.open(&name(), &recovery()).unwrap().matches(VALUE));
}

#[test]
fn manifest_verifies_and_is_written_the_same_way() {
    let key = SigningIdentity::from_pem(&Secret::new(ADMIN_KEY.to_vec())).unwrap();
    let expected = expected_manifest();
    let (bytes, signature) = expected.sign(&key).unwrap();
    if env::var_os("SEAL_WRITE_GOLDEN").is_some() {
        let golden = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden");
        fs::write(format!("{golden}/seal.json"), bytes).unwrap();
        fs::write(format!("{golden}/seal.json.sig"), signature).unwrap();
        return;
    }
    assert_eq!(bytes, MANIFEST);
    let signer = SignerKey::from_party_pem(ADMIN).unwrap();
    let manifest = Manifest::verify(MANIFEST, SIGNATURE, &[signer]).unwrap();
    assert_eq!(manifest, expected);
    let envelope = Envelope::parse(ENVELOPE).unwrap();
    assert_eq!(
        *envelope.key_ids(),
        manifest.expected_key_ids(&name()).unwrap()
    );
}
