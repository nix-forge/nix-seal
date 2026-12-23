//! Interoperability with the OpenSSL command line: it opens our envelopes, which
//! is the recovery path that needs none of our code. Key files and signatures
//! are tested in both directions. Envelopes made by OpenSSL are not, because the
//! strict reader accepts only what `seal` writes.
//!
//! Set `SEAL_OPENSSL` to an `openssl` program, version 3.6 or later, and run
//! with `--run-ignored all`.
#![expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that runs a program on files"
)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use seal_core::{
    Admin, Digest, Envelope, MAX_SECRET, Manifest, PartyName, RecipientKey, Recovery, RecoveryCode,
    RepositoryId, Secret, SecretName, SignerKey, SigningIdentity, TargetIdentity, seal,
};

/// PBES2 options that match this crate's fixed profile.
const PROFILE: [&str; 8] = [
    "-v2",
    "aes-256-cbc",
    "-v2prf",
    "hmacWithSHA512",
    "-iter",
    "600000",
    "-saltlen",
    "16",
];

/// A directory of its own for each test, where OpenSSL runs.
struct Files(PathBuf);

impl Files {
    fn new(test: &str) -> Self {
        let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
        fs::create_dir_all(&directory).unwrap();
        Self(directory)
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), bytes).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    /// Run OpenSSL with space-separated arguments.
    fn run(&self, arguments: &str) -> Output {
        Command::new(env::var_os("SEAL_OPENSSL").unwrap())
            .args(arguments.split(' '))
            .current_dir(&self.0)
            .output()
            .unwrap()
    }

    /// The same for a command that must succeed; gives its standard output.
    fn openssl(&self, arguments: &str) -> Vec<u8> {
        let output = self.run(arguments);
        assert!(
            output.status.success(),
            "{:?}",
            String::from_utf8(output.stderr)
        );
        output.stdout
    }
}

/// Write the blocks of a PEM file to files of their own, because OpenSSL reads
/// only the first one: `<name>.0.pem`, `<name>.1.pem`.
fn write_blocks(files: &Files, name: &str, pem: &[u8]) {
    let mut lines = str::from_utf8(pem).unwrap().split_inclusive('\n');
    for index in 0..2 {
        let mut block = String::new();
        while !block.contains("-----END") {
            block.push_str(lines.next().unwrap());
        }
        files.write(&format!("{name}.{index}.pem"), block);
    }
    assert_eq!(lines.next(), None);
}

/// Open both layers, the way README.md describes.
fn decrypt(files: &Files, envelope: &str, key: &str, options: &str) -> Vec<u8> {
    let command = "cms -decrypt -binary -inform DER";
    files.openssl(&format!(
        "{command} -in {envelope} -inkey {key}.0.pem -out inner.cms{options}"
    ));
    files.openssl(&format!(
        "{command} -in inner.cms -inkey {key}.1.pem{options}"
    ))
}

fn name() -> SecretName {
    SecretName::parse("mail/smtp").unwrap()
}

#[test]
#[ignore = "needs SEAL_OPENSSL"]
fn openssl_decrypts_our_envelopes() {
    let files = Files::new("decrypt");
    let keys = [0; 3].map(|_| TargetIdentity::generate().unwrap());
    let public = keys.each_ref().map(|key| key.recipient().clone());
    for (index, key) in keys.iter().enumerate() {
        write_blocks(&files, &index.to_string(), key.to_pem().unwrap().expose());
    }
    for size in [0, 1, 127, 128, 255, 256, 65535, MAX_SECRET] {
        let value = vec![b'\n'; size];
        for recipients in [1, 3] {
            let secret = Secret::new(value.clone());
            files.write(
                "envelope.cms",
                seal(&name(), &secret, &public[..recipients]).unwrap(),
            );
            for index in 0..recipients {
                let out = decrypt(&files, "envelope.cms", &index.to_string(), "");
                assert!(
                    out == value,
                    "{size} bytes, recipient {index} of {recipients}"
                );
            }
        }
    }
}

#[test]
#[ignore = "needs SEAL_OPENSSL"]
fn openssl_uses_the_recovery_code() {
    let files = Files::new("recovery");
    let (recovery, code) = (
        TargetIdentity::generate().unwrap(),
        RecoveryCode::generate().unwrap(),
    );
    let pem = recovery.to_encrypted_pem(code.as_password()).unwrap();
    write_blocks(&files, "key", &pem);
    files.write("code.txt", code.as_password().expose());
    let secret = Secret::new(b"value".to_vec());
    let recipients = [recovery.recipient().clone()];
    files.write("envelope.cms", seal(&name(), &secret, &recipients).unwrap());
    let value = decrypt(&files, "envelope.cms", "key", " -passin file:code.txt");
    assert_eq!(value, b"value");
    // The first layer needs no second key. Use the whole file here, as in README.md.
    files.write("key.pem", &pem);
    files.write("wrong.txt", "0000");
    for (code, success) in [("code.txt", true), ("wrong.txt", false)] {
        let output = files.run(&format!(
            "cms -decrypt -binary -inform DER -in envelope.cms -inkey key.pem -passin file:{code}"
        ));
        assert_eq!(output.status.success(), success, "{code}");
    }
}

/// One of the two keys must not open a file, whatever the other one is.
#[test]
#[ignore = "needs SEAL_OPENSSL"]
fn openssl_needs_both_keys() {
    let files = Files::new("both");
    let [reader, other] = [0; 2].map(|_| TargetIdentity::generate().unwrap());
    write_blocks(&files, "reader", reader.to_pem().unwrap().expose());
    write_blocks(&files, "other", other.to_pem().unwrap().expose());
    let secret = Secret::new(b"value".to_vec());
    let recipients = [reader.recipient().clone()];
    files.write("envelope.cms", seal(&name(), &secret, &recipients).unwrap());
    let run = |input: &str, key: &str| {
        files.run(&format!(
            "cms -decrypt -binary -inform DER -in {input} -inkey {key}.pem -out out"
        ))
    };
    for key in ["other.0", "other.1", "reader.1"] {
        assert!(!run("envelope.cms", key).status.success(), "{key}");
    }
    assert!(run("envelope.cms", "reader.0").status.success());
    fs::rename(files.0.join("out"), files.0.join("inner.cms")).unwrap();
    for key in ["other.0", "other.1", "reader.0"] {
        assert!(!run("inner.cms", key).status.success(), "{key}");
    }
    assert!(run("inner.cms", "reader.1").status.success());
    assert_eq!(files.read("out"), b"value");
}

#[test]
#[ignore = "needs SEAL_OPENSSL"]
fn openssl_reads_and_writes_our_key_files() {
    let files = Files::new("keys");
    let password = Secret::new(b"correct horse".to_vec());
    files.write("password.txt", password.expose());
    let (kem, signing) = (
        TargetIdentity::generate().unwrap(),
        SigningIdentity::generate().unwrap(),
    );
    let public = kem.recipient().to_pem() + &signing.signer().to_pem();
    let blocks: Vec<&str> = public
        .split_inclusive("-----END PUBLIC KEY-----\n")
        .collect();
    write_blocks(&files, "plain", kem.to_pem().unwrap().expose());
    let encrypted = kem.to_encrypted_pem(&password).unwrap();
    write_blocks(&files, "encrypted", &encrypted);
    files.write("plain.2.pem", signing.to_pem().unwrap().expose());
    files.write(
        "encrypted.2.pem",
        signing.to_encrypted_pem(&password).unwrap(),
    );
    for (index, public) in blocks.iter().enumerate() {
        let from_plain = files.openssl(&format!("pkey -pubout -in plain.{index}.pem"));
        assert_eq!(from_plain, public.as_bytes(), "{index}");
        let from_encrypted = files.openssl(&format!(
            "pkey -pubout -in encrypted.{index}.pem -passin file:password.txt"
        ));
        assert_eq!(from_encrypted, public.as_bytes(), "{index}");
    }
    // OpenSSL encrypts the same key with the same profile. It would write a
    // signing key in another form (RFC 9881 `both`), which we do not read.
    let theirs = [0, 1].map(|index| {
        files.openssl(&format!(
            "pkcs8 -topk8 {} -in plain.{index}.pem -passout file:password.txt",
            PROFILE.join(" ")
        ))
    });
    let read = TargetIdentity::from_encrypted_pem(&theirs.concat(), &password).unwrap();
    assert_eq!(read.recipient(), kem.recipient());
}

#[test]
#[ignore = "needs SEAL_OPENSSL"]
fn keys_made_by_openssl_work() {
    let files = Files::new("genpkey");
    files.openssl(
        "genpkey -algorithm ML-KEM-1024 -provparam ml-kem.output_formats=priv-only -out kem.pem",
    );
    files.openssl("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pem");
    files.openssl(
        "genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only -out sign.pem",
    );
    let public = |kind| files.openssl(&format!("pkey -pubout -in {kind}.pem"));
    let recipient = [public("kem"), public("p384")].concat();
    let recipient = RecipientKey::from_pem(&recipient).unwrap();
    let identity = Secret::new([files.read("kem.pem"), files.read("p384.pem")].concat());
    let identity = TargetIdentity::from_pem(&identity).unwrap();
    assert_eq!(*identity.recipient(), recipient);
    let bytes = seal(&name(), &Secret::new(b"value".to_vec()), &[recipient]).unwrap();
    let value = Envelope::parse(&bytes)
        .unwrap()
        .open(&name(), &identity)
        .unwrap();
    assert!(value.matches(b"value"));

    let signing = SigningIdentity::from_pem(&Secret::new(files.read("sign.pem"))).unwrap();
    assert_eq!(
        *signing.signer(),
        SignerKey::from_pem(&public("sign")).unwrap()
    );
}

#[test]
#[ignore = "needs SEAL_OPENSSL"]
fn manifest_signatures_agree() {
    let files = Files::new("sign");
    let (kem, signing) = (
        TargetIdentity::generate().unwrap(),
        SigningIdentity::generate().unwrap(),
    );
    let admin = Admin {
        encryption: kem.recipient().fingerprint(),
        signing: signing.signer().fingerprint(),
    };
    let manifest = Manifest {
        admins: [(PartyName::parse("laptop").unwrap(), admin)].into(),
        recovery: Recovery {
            encryption: Digest::of(b"recovery"),
            file: Digest::of(b"file"),
        },
        repository: RepositoryId::generate().unwrap(),
        serial: 1,
        targets: [].into(),
        secrets: [].into(),
    };
    let (bytes, signature) = manifest.sign(&signing).unwrap();
    files.write(
        "message",
        [b"nix-seal/manifest/v1\n", bytes.as_slice()].concat(),
    );
    files.write("signature", signature);
    files.write("public.pem", signing.signer().to_pem());
    files.write("private.pem", signing.to_pem().unwrap().expose());
    files.openssl("pkeyutl -verify -rawin -pubin -inkey public.pem -in message -sigfile signature");
    files.openssl("pkeyutl -sign -rawin -inkey private.pem -in message -out theirs");
    let trusted = [signing.signer().clone()];
    assert_eq!(
        Manifest::verify(&bytes, &files.read("theirs"), &trusted),
        Ok(manifest)
    );
}
