use std::sync::LazyLock;

use aws_lc_rs::agreement::{self, ECDH_P384, ParsedPublicKey, PrivateKey};
use aws_lc_rs::encoding::{AsBigEndian, EcPrivateKeyBin};

use super::{SigningIdentity, TargetIdentity, is_encrypted_pem};
use crate::error::Error;
use crate::keys::{P384_KEY_LEN, RecipientKey, SignerKey};
use crate::pkcs8::KEM_KEY_LEN;
use crate::secret::Secret;
use crate::{der, pem, pkcs8};

static KEM: LazyLock<TargetIdentity> = LazyLock::new(|| TargetIdentity::generate().unwrap());
static SIGNING: LazyLock<SigningIdentity> = LazyLock::new(|| SigningIdentity::generate().unwrap());

#[expect(clippy::disallowed_methods, reason = "inspects a test key")]
fn bytes(secret: &Secret) -> &[u8] {
    secret.expose()
}

fn join(parts: &[&[u8]]) -> Secret {
    Secret::new(parts.concat())
}

fn password(text: &str) -> Secret {
    Secret::new(text.as_bytes().to_vec())
}

#[test]
fn plain_round_trip() {
    let (kem, signing) = (KEM.to_pem().unwrap(), SIGNING.to_pem().unwrap());
    assert!(!is_encrypted_pem(bytes(&kem)));
    let again = TargetIdentity::from_pem(&kem).unwrap();
    assert_eq!(again.recipient(), KEM.recipient());
    assert!(again.to_pem().unwrap().matches(bytes(&kem)));
    let again = SigningIdentity::from_pem(&signing).unwrap();
    assert_eq!(again.signer(), SIGNING.signer());
    assert!(again.to_pem().unwrap().matches(bytes(&signing)));

    let signature = again.sign(b"message").unwrap();
    assert!(SIGNING.signer().accepts(b"message", &signature));
    assert!(!SIGNING.signer().accepts(b"messagf", &signature));
    assert_ne!(
        signature,
        again.sign(b"message").unwrap(),
        "signing is hedged"
    );
}

#[test]
fn an_admin_file_holds_both_keys_in_order() {
    let (kem, signing) = (KEM.to_pem().unwrap(), SIGNING.to_pem().unwrap());
    let admin = join(&[bytes(&kem), bytes(&signing)]);
    let recipient = TargetIdentity::from_pem(&admin).unwrap();
    assert_eq!(recipient.recipient(), KEM.recipient());
    let signer = SigningIdentity::from_pem(&admin).unwrap();
    assert_eq!(signer.signer(), SIGNING.signer());

    let swapped = join(&[bytes(&signing), bytes(&kem)]);
    assert_eq!(
        TargetIdentity::from_pem(&swapped).err(),
        Some(Error::PrivateKey)
    );
    assert_eq!(
        SigningIdentity::from_pem(&swapped).err(),
        Some(Error::PrivateKey)
    );
    assert_eq!(TargetIdentity::from_pem(&signing).err(), Some(Error::Pem));
    assert_eq!(
        SigningIdentity::from_pem(&kem).err(),
        Some(Error::PrivateKey)
    );
    let four = join(&[bytes(&kem), bytes(&signing), bytes(&signing)]);
    assert_eq!(TargetIdentity::from_pem(&four).err(), Some(Error::Pem));
    assert_eq!(SigningIdentity::from_pem(&four).err(), Some(Error::Pem));
    let public = Secret::new(KEM.recipient().to_pem().into_bytes());
    assert_eq!(TargetIdentity::from_pem(&public).err(), Some(Error::Pem));
}

#[test]
fn encrypted_round_trip() {
    let code = password("correct");
    let kem = KEM.to_encrypted_pem(&code).unwrap();
    let signing = SIGNING.to_encrypted_pem(&code).unwrap();
    let admin = [kem.as_slice(), &signing].concat();
    for file in [&kem, &admin] {
        assert!(is_encrypted_pem(file));
        let key = TargetIdentity::from_encrypted_pem(file, &code).unwrap();
        assert_eq!(key.recipient(), KEM.recipient());
    }
    for file in [&signing, &admin] {
        let key = SigningIdentity::from_encrypted_pem(file, &code).unwrap();
        assert_eq!(key.signer(), SIGNING.signer());
    }
    for wrong in ["", "Correct", "correct "] {
        let wrong = password(wrong);
        let key = TargetIdentity::from_encrypted_pem(&admin, &wrong);
        assert_eq!(key.err(), Some(Error::Decrypt));
        let key = SigningIdentity::from_encrypted_pem(&admin, &wrong);
        assert_eq!(key.err(), Some(Error::Decrypt));
    }
    assert_eq!(
        KEM.to_encrypted_pem(&password("")),
        Err(Error::EmptyPassword)
    );
    assert_eq!(
        SIGNING.to_encrypted_pem(&password("")),
        Err(Error::EmptyPassword)
    );
    let plain = KEM.to_pem().unwrap();
    assert_eq!(
        TargetIdentity::from_encrypted_pem(bytes(&plain), &code).err(),
        Some(Error::Pem)
    );
}

/// CBC does not authenticate, so a changed ciphertext can decrypt to a changed
/// key. The checks on the key itself must catch that.
#[test]
fn damaged_encrypted_keys_give_one_error() {
    let code = password("correct");
    let open = |ml_kem: &[u8], p384: &[u8]| {
        let blocks = [ml_kem, p384].map(|der| pem::encode(pem::ENCRYPTED_PRIVATE_KEY, der));
        TargetIdentity::from_encrypted_pem(&[blocks[0].as_slice(), &blocks[1]].concat(), &code)
            .err()
    };
    let pem = KEM.to_encrypted_pem(&code).unwrap();
    let [container, p384] = pem::decode(&pem, pem::ENCRYPTED_PRIVATE_KEY)
        .unwrap()
        .try_into()
        .unwrap();
    let data = container.len() - 3200;
    // Header, salt, IV, and blocks that hold the private vector, the public
    // key, its hash and the padding.
    for at in [
        0,
        40,
        90,
        data + 100,
        data + 1700,
        data + 3140,
        container.len() - 1,
    ] {
        let mut bad = container.to_vec();
        bad[at] ^= 0x10;
        assert_eq!(open(&bad, &p384), Some(Error::Decrypt), "{at}");
    }
    for at in [0, p384.len() - 100, p384.len() - 1] {
        let mut bad = p384.to_vec();
        bad[at] ^= 0x10;
        assert_eq!(open(&container, &bad), Some(Error::Decrypt), "{at}");
    }
}

/// Every block of 16 bytes: the scalar, the public point and the padding.
#[test]
fn damage_to_an_encrypted_p384_key_is_noticed() {
    let code = password("correct");
    let (ml_kem, p384) = KEM.to_der().unwrap();
    let container = pkcs8::encrypt(&p384, &code).unwrap();
    let open = |der: &[u8]| {
        let p384 = pkcs8::decrypt(der, &code)?;
        TargetIdentity::from_der(&ml_kem, &p384).ok()
    };
    assert!(open(&container).is_some());
    for at in (0..container.len()).step_by(16) {
        let mut bad = container.to_vec();
        bad[at] ^= 0x10;
        assert!(open(&bad).is_none(), "{at}");
    }
}

fn kem_pem(raw: &[u8]) -> Secret {
    private_pem(&pkcs8::write_kem_key(raw), &p384_der(&KEM))
}

fn private_pem(ml_kem: &[u8], p384: &[u8]) -> Secret {
    let blocks = [ml_kem, p384].map(|der| pem::encode(pem::PRIVATE_KEY, der));
    join(&[&blocks[0], &blocks[1]])
}

/// The lower half of the order of P-384 (SP 800-186 section 3.2.1.4).
const ORDER_LOW: [u8; 24] = [
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a,
    0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

fn p384_der(key: &TargetIdentity) -> Vec<u8> {
    key.to_der().unwrap().1.to_vec()
}

#[test]
fn a_p384_key_has_one_encoding_and_matching_halves() {
    let ml_kem = KEM.to_der().unwrap().0;
    let good = p384_der(&KEM);
    let read = |p384: &[u8]| TargetIdentity::from_pem(&private_pem(&ml_kem, p384));
    assert_eq!(read(&good).unwrap().recipient(), KEM.recipient());
    // The structure ends with the public point.
    let (head, point) = good.split_at(good.len() - P384_KEY_LEN);
    assert_eq!(point, KEM.recipient().p384());
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert_eq!(read(&bad).err(), Some(Error::PrivateKey), "{at}");
    }
    let other = TargetIdentity::generate().unwrap();
    let mixed = [head, other.recipient().p384()].concat();
    assert_eq!(read(&mixed).err(), Some(Error::PrivateKey));
    assert_eq!(read(&good[1..]).err(), Some(Error::PrivateKey));
    let longer = [good.as_slice(), &[0]].concat();
    assert_eq!(read(&longer).err(), Some(Error::PrivateKey));
    // Without the public half, which RFC 5915 allows.
    let raw: EcPrivateKeyBin<'_> = KEM.p384().as_be_bytes().unwrap();
    let raw = der::write(der::OCTET_STRING, &[raw.as_ref()]);
    let private = der::write(der::SEQUENCE, &[&[0x02, 1, 1], &raw]);
    let private = der::write(der::OCTET_STRING, &[&private]);
    let short = der::write(der::SEQUENCE, &[der::VERSION_0, &good[6..24], &private]);
    assert!(PrivateKey::from_private_key_der(&ECDH_P384, &short).is_ok());
    assert_eq!(read(&short).err(), Some(Error::PrivateKey));
    // Private keys are 1 to n - 1, where n is the order of the curve. With the point
    // of 1, only the range is wrong with n + 1.
    let mut one = vec![0; 48];
    one[47] = 1;
    let key = PrivateKey::from_private_key(&ECDH_P384, &one).unwrap();
    let point = key.compute_public_key().unwrap();
    let with_point = |scalar: &[u8]| read(&pkcs8::write_p384_key(scalar, point.as_ref()));
    assert!(with_point(&one).is_ok());
    let order: Vec<u8> = [0xff; 24].iter().chain(&ORDER_LOW).copied().collect();
    let mut order_plus_one = order.clone();
    order_plus_one[47] += 1;
    for scalar in [vec![0; 48], order, order_plus_one] {
        assert_eq!(with_point(&scalar).err(), Some(Error::PrivateKey));
    }
}

#[test]
fn halves_of_a_private_key_must_match() {
    let raw = KEM.ml_kem.key_bytes().unwrap();
    let other = TargetIdentity::generate().unwrap();
    let other = other.ml_kem.key_bytes().unwrap();
    assert!(TargetIdentity::from_pem(&kem_pem(raw.as_ref())).is_ok());

    // The private vector of one key with the public half and hash of another.
    let mixed = [&raw.as_ref()[..1536], &other.as_ref()[1536..]].concat();
    assert_eq!(mixed.len(), KEM_KEY_LEN);
    assert_eq!(
        TargetIdentity::from_pem(&kem_pem(&mixed)).err(),
        Some(Error::PrivateKey)
    );

    for (part, at) in [("private vector", 0), ("public key", 1536), ("hash", 3104)] {
        let mut bad = raw.as_ref().to_vec();
        bad[at] ^= 1;
        let result = TargetIdentity::from_pem(&kem_pem(&bad));
        assert_eq!(result.err(), Some(Error::PrivateKey), "{part}");
    }
}

/// See the comment on `TargetIdentity::new`.
#[test]
fn harmless_changes_of_a_private_key() {
    let raw = KEM.ml_kem.key_bytes().unwrap();
    // Two coefficients of 12 bits are three bytes, the lowest bits first. Below
    // 4096 - q there is room for another q.
    let at = (0..1536)
        .step_by(3)
        .find(|at| coefficient(&raw.as_ref()[*at..]) < 767)
        .unwrap();
    let larger = coefficient(&raw.as_ref()[at..]) + 3329;
    let mut coefficient_plus_q = raw.as_ref().to_vec();
    let [low, high] = larger.to_le_bytes();
    coefficient_plus_q[at] = low;
    coefficient_plus_q[at + 1] = (coefficient_plus_q[at + 1] & 0xf0) | high;
    let mut other_z = raw.as_ref().to_vec();
    other_z[KEM_KEY_LEN - 1] ^= 1;

    for changed in [coefficient_plus_q, other_z] {
        assert_ne!(changed, raw.as_ref());
        let key = TargetIdentity::from_pem(&kem_pem(&changed)).unwrap();
        assert_eq!(key.recipient(), KEM.recipient());
        let (ciphertext, sent) = KEM.recipient().encapsulate().unwrap();
        let received = key.decapsulate(ciphertext.as_ref()).unwrap();
        assert_eq!(received.as_ref(), sent.as_ref());
    }
}

fn coefficient(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1] & 0x0f])
}

#[test]
fn generated_keys_differ() {
    let other = TargetIdentity::generate().unwrap();
    assert_ne!(other.recipient(), KEM.recipient());
    let other = SigningIdentity::generate().unwrap();
    assert_ne!(other.signer(), SIGNING.signer());
}

#[test]
fn a_changed_signing_key_is_refused_or_another_key() {
    let der = SIGNING.key.to_pkcs8v1().unwrap();
    let seed = der.as_ref().len() - 32;
    for at in 0..der.as_ref().len() {
        let mut bad = der.as_ref().to_vec();
        bad[at] ^= 1;
        match SigningIdentity::from_der(&bad) {
            Ok(other) => assert!(at >= seed && other.signer() != SIGNING.signer(), "{at}"),
            Err(error) => assert_eq!((error, at < seed), (Error::PrivateKey, true), "{at}"),
        }
    }
}

#[test]
fn other_forms_of_a_signing_key_are_refused() {
    use aws_lc_rs::encoding::AsRawBytes;

    let expanded = SIGNING.key.private_key().as_raw_bytes().unwrap();
    let seed = SIGNING.key.seed().unwrap();
    let octets = |bytes: &[u8]| der::write(der::OCTET_STRING, &[bytes]);
    let both = der::write(
        der::SEQUENCE,
        &[&octets(seed.as_ref()), &octets(expanded.as_ref())],
    );
    // Take version and algorithm from the canonical form.
    let canonical = SIGNING.key.to_pkcs8v1().unwrap();
    let head = &canonical.as_ref()[2..18];
    for key in [octets(expanded.as_ref()), both] {
        let info = der::write(der::SEQUENCE, &[head, &octets(&key)]);
        assert_eq!(
            SigningIdentity::from_der(&info).err(),
            Some(Error::PrivateKey)
        );
    }
}

#[test]
fn public_keys_round_trip() {
    let (kem, signer) = (KEM.recipient(), SIGNING.signer());
    let party = kem.to_pem() + &signer.to_pem();
    let party = party.as_bytes();
    assert_eq!(
        RecipientKey::from_pem(kem.to_pem().as_bytes()).as_ref(),
        Ok(kem)
    );
    assert_eq!(
        SignerKey::from_pem(signer.to_pem().as_bytes()).as_ref(),
        Ok(signer)
    );
    assert_eq!(RecipientKey::from_party_pem(party).as_ref(), Ok(kem));
    assert_eq!(
        RecipientKey::from_party_pem(kem.to_pem().as_bytes()).as_ref(),
        Ok(kem)
    );
    assert_eq!(SignerKey::from_party_pem(party).as_ref(), Ok(signer));

    assert_eq!(kem.fingerprint().as_bytes()[..20], *kem.key_id().as_bytes());
    assert_ne!(kem.fingerprint(), signer.fingerprint());
}

#[test]
fn other_public_key_files_are_refused() {
    let (kem, signer) = (KEM.recipient().to_pem(), SIGNING.signer().to_pem());
    let refused = |text: &str, recipient, party_recipient, signing, party_signing| {
        let text = text.as_bytes();
        assert_eq!(RecipientKey::from_pem(text).err(), Some(recipient));
        assert_eq!(
            RecipientKey::from_party_pem(text).err(),
            Some(party_recipient)
        );
        assert_eq!(SignerKey::from_pem(text).err(), Some(signing));
        assert_eq!(SignerKey::from_party_pem(text).err(), Some(party_signing));
    };
    let (pem, key) = (Error::Pem, Error::PublicKey);
    let swapped = signer.clone() + &kem;
    refused(&swapped, pem.clone(), key.clone(), pem.clone(), key);
    let four = kem.clone() + &signer + &signer;
    for text in [&four, "", "text", &kem.replace("PUBLIC", "PRIVATE")] {
        refused(text, pem.clone(), pem.clone(), pem.clone(), pem.clone());
    }
    assert_eq!(RecipientKey::from_pem(signer.as_bytes()), Err(Error::Pem));
    assert_eq!(SignerKey::from_pem(kem.as_bytes()), Err(Error::Pem));
    assert_eq!(SignerKey::from_party_pem(kem.as_bytes()), Err(Error::Pem));
}

#[test]
fn invalid_recipient_keys_are_refused() {
    let good = KEM.recipient();
    let ml_kem = KEM.ml_kem.key_bytes().unwrap();
    let ml_kem = &ml_kem.as_ref()[1536..3104];
    assert_eq!(
        RecipientKey::from_raw(ml_kem, good.p384()).as_ref(),
        Ok(good)
    );
    // Twelve set bits encode 4095, which is not below q = 3329.
    let result = RecipientKey::from_raw(&[0xff; 1568], good.p384());
    assert_eq!(result, Err(Error::PublicKey));

    let mut off_curve = *good.p384();
    off_curve[96] ^= 1;
    // X9.62 "hybrid": the same point, and the sign of y in the first byte.
    let mut hybrid = *good.p384();
    hybrid[0] = 6 | (hybrid[96] & 1);
    let compressed = [&[2 | (hybrid[96] & 1)], &hybrid[1..49]].concat();
    for bad in [&off_curve[..], &hybrid, &compressed, &[0; 97], &[0], &[]] {
        let result = RecipientKey::from_raw(ml_kem, bad);
        assert_eq!(result, Err(Error::PublicKey), "{bad:?}");
    }
    // The library alone would accept two of them.
    for form in [&hybrid[..], &compressed] {
        let point = agreement::UnparsedPublicKey::new(&ECDH_P384, form);
        assert!(ParsedPublicKey::try_from(point).is_ok());
    }
}

/// The fingerprint covers both keys, so neither can be exchanged alone.
#[test]
fn the_fingerprint_covers_both_keys() {
    let other = TargetIdentity::generate().unwrap();
    let (a, b) = (KEM.to_der().unwrap(), other.to_der().unwrap());
    for (ml_kem, p384) in [(&a.0, &b.1), (&b.0, &a.1)] {
        let mixed = TargetIdentity::from_pem(&private_pem(ml_kem, p384)).unwrap();
        for key in [&*KEM, &other] {
            assert_ne!(
                mixed.recipient().fingerprint(),
                key.recipient().fingerprint()
            );
            assert_ne!(mixed.recipient().key_id(), key.recipient().key_id());
        }
    }
}
