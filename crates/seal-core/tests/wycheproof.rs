//! Project Wycheproof vectors for every primitive this crate uses.
//!
//! Set `SEAL_WYCHEPROOF` to the directory `testvectors_v1` of
//! <https://github.com/C2SP/wycheproof> and run with `--run-ignored all`. Each
//! test asserts how many cases it ran, so a changed file cannot pass unread. The
//! counts are those of commit cb2308fa39a7451e03405ef4796d62dc9924d82d.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::disallowed_methods,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that reads vector files"
)]

use std::env;
use std::fs;
use std::path::Path;

use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use aws_lc_rs::agreement::{ECDH_P384, PrivateKey, UnparsedPublicKey as UnparsedPoint, agree};
use aws_lc_rs::hkdf;
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
use aws_lc_rs::key_wrap::{AES_256, AesKek, KeyWrap};
use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};
use seal_core::{RecipientKey, Secret, TargetIdentity};
use serde_json::Value;

/// `SubjectPublicKeyInfo` up to the raw ML-KEM-1024 key.
const PUBLIC_HEADER: &str = "30820632300b06096086480165030404030382062100";
/// `OneAsymmetricKey` up to the raw ML-KEM-1024 key.
const PRIVATE_HEADER: &str = "30820c78020100300b060960864801650304040304820c6404820c60";
/// `SubjectPublicKeyInfo` up to the raw P-384 point.
const P384_HEADER: &str = "3076301006072a8648ce3d020106052b81040022036200";

/// Run `check` on every case it accepts (`Some`) and compare its verdict with
/// the expected one. Returns the number of cases run.
fn run(file: &str, check: impl Fn(&Value, &Value) -> Option<bool>) -> usize {
    let directory = env::var("SEAL_WYCHEPROOF").unwrap();
    let text = fs::read(Path::new(&directory).join(file)).unwrap();
    let vectors: Value = serde_json::from_slice(&text).unwrap();
    let mut count = 0;
    for group in vectors["testGroups"].as_array().unwrap() {
        for case in group["tests"].as_array().unwrap() {
            let Some(accepted) = check(group, case) else {
                continue;
            };
            let expected = match case["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                "acceptable" => accepted, // implementations may differ
                other => panic!("unexpected result {other}"),
            };
            assert_eq!(accepted, expected, "{file} case {}", case["tcId"]);
            count += 1;
        }
    }
    count
}

fn hex(value: &Value) -> Vec<u8> {
    let digits: Vec<u32> = value
        .as_str()
        .unwrap()
        .chars()
        .map(|digit| digit.to_digit(16).unwrap())
        .collect();
    digits
        .chunks(2)
        .map(|pair| u8::try_from(pair[0] * 16 + pair[1]).unwrap())
        .collect()
}

/// Independent PEM writer, so that vectors go through this crate's own reader.
fn pem(label: &str, header: &str, raw: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let der = [hex(&header.into()).as_slice(), raw].concat();
    let mut text = String::new();
    for group in der.chunks(3) {
        let bits = (0..3).fold(0, |bits, at| {
            (bits << 8) | usize::from(group.get(at).copied().unwrap_or(0))
        });
        for at in 0..4 {
            let digit = (bits >> (18 - 6 * at)) & 63;
            text.push(if at > group.len() {
                '='
            } else {
                char::from(ALPHABET[digit])
            });
        }
    }
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|l| str::from_utf8(l).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// The PEM blocks of the ML-KEM-1024 key and the P-384 key.
fn split(pem: &str) -> (String, String) {
    // The first piece is the BEGIN line, the second the rest of the block.
    let pieces: Vec<&str> = pem.split_inclusive("-----\n").collect();
    let (first, second) = pieces.split_at(2);
    (first.concat(), second.concat())
}

/// The same for the public half of a new key.
fn recipient_blocks() -> (String, String) {
    split(&TargetIdentity::generate().unwrap().recipient().to_pem())
}

#[test]
#[ignore = "needs SEAL_WYCHEPROOF"]
fn p_384_key_agreement() {
    let (ml_kem, _) = recipient_blocks();
    let count = run("ecdh_secp384r1_ecpoint_test.json", |_, case| {
        let point = hex(&case["public"]);
        // Other lengths are another encoding, which our format cannot hold.
        (point.len() == 97).then(|| {
            let pem = ml_kem.clone() + &pem("PUBLIC KEY", P384_HEADER, &point);
            let scalar = hex(&case["private"]);
            // The file writes a number of any length; the library wants 48 bytes.
            let start = scalar.iter().position(|byte| *byte != 0).unwrap();
            let scalar = [&vec![0; 48 - (scalar.len() - start)][..], &scalar[start..]].concat();
            let private = PrivateKey::from_private_key(&ECDH_P384, &scalar).unwrap();
            let shared = agree(
                &private,
                UnparsedPoint::new(&ECDH_P384, &point),
                (),
                |shared| Ok(shared.to_vec()),
            );
            let accepted = RecipientKey::from_pem(pem.as_bytes()).is_ok();
            assert_eq!(accepted, shared.is_ok());
            shared.is_ok_and(|shared| shared == hex(&case["shared"]))
        })
    });
    assert_eq!(count, 787);
}

#[test]
#[ignore = "needs SEAL_WYCHEPROOF"]
fn ml_kem_1024_public_keys() {
    let (_, p384) = recipient_blocks();
    let count = run("mlkem_1024_encaps_test.json", |_, case| {
        let pem = pem("PUBLIC KEY", PUBLIC_HEADER, &hex(&case["ek"])) + &p384;
        Some(RecipientKey::from_pem(pem.as_bytes()).is_ok())
    });
    assert_eq!(count, 269);
}

#[test]
#[ignore = "needs SEAL_WYCHEPROOF"]
fn ml_kem_1024_decapsulation() {
    let other = TargetIdentity::generate().unwrap().to_pem().unwrap();
    let (_, p384) = split(str::from_utf8(other.expose()).unwrap());
    let count = run("mlkem_1024_semi_expanded_decaps_test.json", |_, case| {
        let raw = hex(&case["dk"]);
        let pem = pem("PRIVATE KEY", PRIVATE_HEADER, &raw) + &p384;
        let pem = Secret::new(pem.into_bytes());
        let loaded = TargetIdentity::from_pem(&pem).is_ok();
        let secret = DecapsulationKey::new(&ML_KEM_1024, &raw)
            .ok()
            .and_then(|key| key.decapsulate(hex(&case["c"]).as_slice().into()).ok());
        Some(loaded && secret.is_some_and(|secret| secret.as_ref() == hex(&case["K"])))
    });
    assert_eq!(count, 9);
}

#[test]
#[ignore = "needs SEAL_WYCHEPROOF"]
fn ml_dsa_87_verification() {
    let count = run("mldsa_87_verify_test.json", |group, case| {
        // This crate uses the empty context only.
        let empty = case
            .get("ctx")
            .is_none_or(|context| hex(context).is_empty());
        let key = UnparsedPublicKey::new(&ML_DSA_87, hex(&group["publicKey"]));
        empty.then(|| key.verify(&hex(&case["msg"]), &hex(&case["sig"])).is_ok())
    });
    assert_eq!(count, 234);
}

#[test]
#[ignore = "needs SEAL_WYCHEPROOF"]
fn aes_256_key_wrap() {
    let count = run("aes_wrap_test.json", |group, case| {
        (group["keySize"] == 256).then(|| {
            let (message, wrapped) = (hex(&case["msg"]), hex(&case["ct"]));
            let mut out = vec![0; wrapped.len()];
            let key = AesKek::new(&AES_256, &hex(&case["key"])).unwrap();
            key.unwrap(&wrapped, &mut out)
                .is_ok_and(|found| *found == message)
        })
    });
    assert_eq!(count, 68);
}

#[test]
#[ignore = "needs SEAL_WYCHEPROOF"]
fn hkdf_sha_384() {
    struct Length(usize);
    impl hkdf::KeyType for Length {
        fn len(&self) -> usize {
            self.0
        }
    }
    let count = run("hkdf_sha384_test.json", |_, case| {
        let size = usize::try_from(case["size"].as_u64().unwrap()).unwrap();
        let mut out = vec![0; size];
        let key =
            hkdf::Salt::new(hkdf::HKDF_SHA384, &hex(&case["salt"])).extract(&hex(&case["ikm"]));
        let filled = key
            .expand(&[&hex(&case["info"])], Length(size))
            .and_then(|okm| okm.fill(&mut out));
        Some(filled.is_ok() && out == hex(&case["okm"]))
    });
    assert_eq!(count, 83);
}

#[test]
#[ignore = "needs SEAL_WYCHEPROOF"]
fn aes_256_gcm() {
    let count = run("aes_gcm_test.json", |group, case| {
        // The envelope fixes a 256-bit key, 96-bit nonce and 128-bit tag.
        let ours = group["keySize"] == 256 && group["ivSize"] == 96 && group["tagSize"] == 128;
        ours.then(|| {
            let key = RandomizedNonceKey::new(&AES_256_GCM, &hex(&case["key"])).unwrap();
            let nonce = Nonce::try_assume_unique_for_key(&hex(&case["iv"])).unwrap();
            let mut data = [hex(&case["ct"]), hex(&case["tag"])].concat();
            key.open_in_place(nonce, Aad::from(hex(&case["aad"])), &mut data)
                .is_ok_and(|found| *found == hex(&case["msg"]))
        })
    });
    assert_eq!(count, 66);
}
