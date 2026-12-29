use std::sync::LazyLock;

use super::agreement::AgreementEntry;
use super::kem::{KEM_CIPHERTEXT, KemEntry};
use super::layer::{Entry, Layer, WrappedKey, write_ukm};
use super::{Envelope, MAX_ENVELOPE, MAX_RECIPIENTS, seal};
use crate::error::Error;
use crate::identity::TargetIdentity;
use crate::keys::{KeyId, RecipientKey};
use crate::name::SecretName;
use crate::secret::{MAX_SECRET, Secret};
use crate::{der, pem};

static KEYS: LazyLock<Vec<TargetIdentity>> = LazyLock::new(|| {
    (0..=MAX_RECIPIENTS)
        .map(|_| TargetIdentity::generate().unwrap())
        .collect()
});

fn public(count: usize) -> Vec<RecipientKey> {
    KEYS.iter()
        .take(count)
        .map(|key| key.recipient().clone())
        .collect()
}

fn name(text: &str) -> SecretName {
    SecretName::parse(text).unwrap()
}

fn seal_value(value: &[u8], recipients: usize) -> Vec<u8> {
    seal(
        &name("wifi"),
        &Secret::new(value.to_vec()),
        &public(recipients),
    )
    .unwrap()
}

#[test]
fn round_trip_for_all_sizes_and_recipients() {
    let value: Vec<u8> = (0..MAX_SECRET)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect();
    for size in [0, 1, 127, 128, 255, 256, 65535, 65536] {
        for recipients in [1, 2, 3, MAX_RECIPIENTS] {
            let bytes = seal_value(&value[..size], recipients);
            let envelope = Envelope::parse(&bytes).unwrap();
            assert_eq!(*envelope.outer.write(), bytes);
            assert_eq!(*envelope.name(), name("wifi"));
            let mut ids: Vec<KeyId> = public(recipients)
                .iter()
                .map(RecipientKey::key_id)
                .collect();
            ids.sort_unstable();
            assert_eq!(envelope.key_ids(), ids);
            for key in KEYS.iter().take(recipients) {
                assert!(
                    envelope
                        .open(&name("wifi"), key)
                        .unwrap()
                        .matches(&value[..size])
                );
            }
        }
    }
}

#[test]
fn largest_envelope_fits_the_limit() {
    let secret = Secret::new(vec![0; MAX_SECRET]);
    let bytes = seal(&name(&"n".repeat(128)), &secret, &public(MAX_RECIPIENTS)).unwrap();
    assert!(bytes.len() <= MAX_ENVELOPE);
    assert!(Envelope::parse(&bytes).is_ok());
    assert_eq!(
        Envelope::parse(&vec![0; MAX_ENVELOPE + 1]),
        Err(Error::Envelope)
    );
}

#[test]
fn seal_refuses_bad_input() {
    let value = || Secret::new(b"x".to_vec());
    let refused = |value, keys: &[RecipientKey]| seal(&name("wifi"), &value, keys).err();
    assert_eq!(refused(value(), &[]), Some(Error::RecipientCount));
    assert_eq!(
        refused(value(), &public(MAX_RECIPIENTS + 1)),
        Some(Error::RecipientCount)
    );
    let twice = [public(1), public(1)].concat();
    assert_eq!(refused(value(), &twice), Some(Error::DuplicateRecipient));
    let large = Secret::new(vec![0; MAX_SECRET + 1]);
    assert_eq!(refused(large, &public(1)), Some(Error::SecretTooLarge));
}

fn outer(bytes: &[u8]) -> Layer<KemEntry> {
    Layer::parse(bytes).unwrap()
}

/// Decrypt the outer layer only.
fn inner(outer: &Layer<KemEntry>, key: &TargetIdentity) -> Layer<AgreementEntry> {
    Layer::parse(&outer.open(outer.name(), key).unwrap()).unwrap()
}

#[test]
fn two_envelopes_share_nothing() {
    let [a, b] = [0; 2].map(|_| outer(&seal_value(b"same", 1)));
    let (inner_a, inner_b) = (inner(&a, &KEYS[0]), inner(&b, &KEYS[0]));
    // The content keys: everything else would differ even if they were constant.
    let outer_keys = [&a, &b].map(content_key);
    let inner_keys = [&inner_a, &inner_b].map(content_key);
    let mut keys = [outer_keys, inner_keys].concat();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), 4);
    differ(&a, &b);
    differ(&inner_a, &inner_b);
    let [a, b] = [a, b].map(|layer| layer.entries.into_values().next().unwrap());
    assert_ne!(a.kem_ciphertext, b.kem_ciphertext);
    assert_ne!(a.wrapped_key, b.wrapped_key);
    let [a, b] = [inner_a, inner_b].map(|layer| layer.entries.into_values().next().unwrap());
    assert_ne!(a.ephemeral, b.ephemeral);
    assert_ne!(a.wrapped_key, b.wrapped_key);
}

fn content_key<E: Entry>(layer: &Layer<E>) -> [u8; 32] {
    let entry = layer.entries.values().next().unwrap();
    *entry.unwrap(&KEYS[0], layer.name()).unwrap()
}

fn differ<E>(a: &Layer<E>, b: &Layer<E>) {
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ciphertext, b.ciphertext);
    assert_ne!(a.tag, b.tag);
}

#[test]
fn every_recipient_has_an_ephemeral_key_of_its_own() {
    let layer = inner(&outer(&seal_value(b"value", 3)), &KEYS[0]);
    let mut keys: Vec<_> = layer
        .entries
        .values()
        .map(|entry| entry.ephemeral)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), 3);
}

#[test]
fn a_wrong_name_or_identity_is_refused() {
    let envelope = Envelope::parse(&seal_value(b"value", 1)).unwrap();
    assert_eq!(
        envelope.open(&name("wifj"), &KEYS[0]).err(),
        Some(Error::WrongName)
    );
    assert_eq!(
        envelope.open(&name("wifi"), &KEYS[1]).err(),
        Some(Error::NotARecipient)
    );
    renamed_or_claimed(&envelope.outer);
    renamed_or_claimed(&inner(&envelope.outer, &KEYS[0]));
}

/// Both layers bind the name and the recipient by themselves.
fn renamed_or_claimed<E: Entry + Clone>(layer: &Layer<E>) {
    // Renaming the layer itself is a valid encoding, but the key encryption key
    // depends on the name.
    let renamed = Layer {
        name: name("wifj"),
        ..layer.clone()
    };
    let renamed = Layer::<E>::parse(&renamed.write()).unwrap();
    assert_eq!(
        renamed.open(&name("wifj"), &KEYS[0]).err(),
        Some(Error::EnvelopeDamaged)
    );
    // Claiming another recipient's entry does not help either.
    let mut claimed = layer.clone();
    let entry = claimed.entries.pop_first().unwrap().1;
    claimed.entries.insert(KEYS[1].recipient().key_id(), entry);
    assert_eq!(
        claimed.open(&name("wifi"), &KEYS[1]).err(),
        Some(Error::EnvelopeDamaged)
    );
}

/// The point of two layers: an attacker who has broken one of the algorithms,
/// and so has one of the private keys, still has to break the other.
#[test]
fn one_of_the_two_keys_is_not_enough() {
    let bytes = seal_value(b"value", 1);
    let (victim, attacker) = (blocks(&KEYS[0]), blocks(&KEYS[1]));
    let only_ml_kem = identity(&victim[0], &attacker[1]);
    let only_p384 = identity(&attacker[0], &victim[1]);

    // With the ML-KEM key the outer layer opens, but not the one inside.
    let mut layer = outer(&bytes);
    rename_recipient(&mut layer, &only_ml_kem);
    let mut inside = inner(&layer, &only_ml_kem);
    rename_recipient(&mut inside, &only_ml_kem);
    let result = inside.open(&name("wifi"), &only_ml_kem);
    assert_eq!(result.err(), Some(Error::EnvelopeDamaged));

    // With the P-384 key alone not even the outer layer opens.
    let mut layer = outer(&bytes);
    rename_recipient(&mut layer, &only_p384);
    let result = layer.open(&name("wifi"), &only_p384);
    assert_eq!(result.err(), Some(Error::EnvelopeDamaged));
}

fn blocks(key: &TargetIdentity) -> [Vec<u8>; 2] {
    let pem = key.to_pem().unwrap();
    #[expect(clippy::disallowed_methods, reason = "splits a test key")]
    let blocks = pem::decode(pem.expose(), pem::PRIVATE_KEY).unwrap();
    [blocks[0].to_vec(), blocks[1].to_vec()]
}

fn identity(ml_kem: &[u8], p384: &[u8]) -> TargetIdentity {
    let blocks = [ml_kem, p384].map(|der| pem::encode(pem::PRIVATE_KEY, der));
    let pem = [blocks[0].as_slice(), &blocks[1]].concat();
    TargetIdentity::from_pem(&Secret::new(pem)).unwrap()
}

/// Give the only entry the key ID of `key`, which nothing authenticates.
fn rename_recipient<E>(layer: &mut Layer<E>, key: &TargetIdentity) {
    let entry = layer.entries.pop_first().unwrap().1;
    layer.entries.insert(key.recipient().key_id(), entry);
}

/// Whoever signs could also write such a file, so `open` must not rely on `seal`.
#[test]
fn a_wrong_inner_layer_is_refused() {
    let keys = public(2);
    let wifi = name("wifi");
    let layer = |name: &SecretName, value: &[u8], keys: &[RecipientKey]| {
        let layer = Layer::<AgreementEntry>::seal(name, value, keys).unwrap();
        layer.write().to_vec()
    };
    let open = |content: &[u8]| {
        let outer = Layer::<KemEntry>::seal(&wifi, content, &keys).unwrap();
        let envelope = Envelope::parse(&outer.write()).unwrap();
        envelope.open(&wifi, &KEYS[0]).map(|value| value.len())
    };
    let good = layer(&wifi, b"value", &keys);
    assert_eq!(open(&good), Ok(5));
    assert_eq!(
        open(&layer(&wifi, &vec![0; MAX_SECRET], &keys)),
        Ok(MAX_SECRET)
    );
    let bad = [
        // No second layer: a value that only ML-KEM protects.
        b"value".to_vec(),
        Vec::new(),
        // A second layer of the other kind.
        seal_value(b"value", 2),
        [good.as_slice(), &[0]].concat(),
        layer(&name("wifj"), b"value", &keys),
        layer(&wifi, b"value", &keys[..1]),
        layer(&wifi, b"value", &public(3)),
        layer(&wifi, &vec![0; MAX_SECRET + 1], &keys),
    ];
    for (index, content) in bad.iter().enumerate() {
        assert_eq!(open(content), Err(Error::EnvelopeDamaged), "{index}");
    }
}

#[test]
fn an_ephemeral_key_has_one_encoding() {
    let layer = inner(&outer(&seal_value(b"value", 1)), &KEYS[0]);
    let point = layer.entries.values().next().unwrap().ephemeral;
    let with_first_byte = |first: u8| {
        let mut layer = layer.clone();
        layer.entries.values_mut().next().unwrap().ephemeral[0] = first;
        Layer::<AgreementEntry>::parse(&layer.write()).is_some()
    };
    assert!(with_first_byte(4));
    assert!(!with_first_byte(6 | (point[96] & 1)));
}

/// `Ok(true)` if the value is intact, `Ok(false)` if it is not.
fn open_with_first_key(bytes: &[u8]) -> Result<bool, Error> {
    let value = Envelope::parse(bytes)?.open(&name("wifi"), &KEYS[0])?;
    Ok(value.matches(b"value"))
}

#[test]
fn every_flipped_bit_is_refused_for_a_single_recipient() {
    let good = seal_value(b"value", 1);
    assert_eq!(open_with_first_key(&good), Ok(true));
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 1 << (at % 8);
        assert!(open_with_first_key(&bad).is_err(), "byte {at}");
    }
}

/// The envelope does not authenticate other recipients' entries; the hash in
/// the signed manifest does. A change there must not change the value.
#[test]
fn a_flipped_bit_never_changes_the_value() {
    let good = seal_value(b"value", 2);
    let mut unnoticed = 0;
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 1 << (at % 8);
        match open_with_first_key(&bad) {
            Ok(intact) => {
                assert!(intact, "byte {at}");
                unnoticed += 1;
            }
            Err(_) => assert_ne!(bad, good),
        }
    }
    let other_entry = KEM_CIPHERTEXT + size_of::<WrappedKey>();
    // Changes to the other key ID also pass while the order stays the same.
    assert!(
        (other_entry..=other_entry + 20).contains(&unnoticed),
        "{unnoticed}"
    );
}

#[test]
fn truncated_and_extended_input_is_refused() {
    let good = seal_value(b"value", 2);
    for end in 0..good.len() {
        assert_eq!(Envelope::parse(&good[..end]), Err(Error::Envelope), "{end}");
    }
    for extra in [&[0][..], &[0x05, 0], &good] {
        assert_eq!(
            Envelope::parse(&[&good, extra].concat()),
            Err(Error::Envelope)
        );
    }
}

/// The DER of each recipient's entry.
fn entries(bytes: &[u8]) -> Vec<Vec<u8>> {
    let layer = outer(bytes);
    let ukm = write_ukm(layer.name());
    let write = |(id, entry): (&KeyId, &KemEntry)| entry.write(id, &ukm).to_vec();
    layer.entries.iter().map(write).collect()
}

/// Replace the whole recipient set, keeping all lengths.
fn replace_entries(bytes: &[u8], new: &[&[u8]]) -> Vec<u8> {
    let (old, new) = (entries(bytes).concat(), new.concat());
    assert_eq!(old.len(), new.len());
    let at = bytes
        .windows(old.len())
        .position(|part| part == old)
        .unwrap();
    let (before, rest) = bytes.split_at(at);
    [before, &new, &rest[old.len()..]].concat()
}

#[test]
fn recipients_must_be_sorted_unique_and_of_one_name() {
    let good = seal_value(b"value", 2);
    let [first, second] = entries(&good).try_into().unwrap();
    assert_eq!(replace_entries(&good, &[&first, &second]), good);
    let other = seal(&name("wifj"), &Secret::new(Vec::new()), &public(2)).unwrap();
    let foreign = entries(&other);
    let bad: [[&[u8]; 2]; 4] = [
        [&second, &first],
        [&first, &first],
        [&foreign[0], &second],
        [&first, &foreign[1]],
    ];
    for entries in bad {
        let bytes = replace_entries(&good, &entries);
        assert_eq!(Envelope::parse(&bytes), Err(Error::Envelope));
    }
}

#[test]
fn limits_also_hold_when_reading() {
    let template = outer(&seal_value(b"value", 1));
    let entry = template.entries.values().next().unwrap().clone();
    for (count, valid) in [(0, false), (1, true), (32, true), (33, false)] {
        let layer = Layer {
            entries: (0..count)
                .map(|id| (KeyId::from_bytes([id; 20]), entry.clone()))
                .collect(),
            ..template.clone()
        };
        let parsed = Envelope::parse(&layer.write());
        assert_eq!(parsed.is_ok(), valid, "{count} recipients");
    }
}

/// Both sizes are otherwise valid, so only the limit can tell them apart.
#[test]
fn the_size_limit_is_exact() {
    let mut layer = outer(&seal_value(&vec![0; MAX_SECRET], 1));
    let missing = MAX_ENVELOPE - layer.write().len();
    layer.ciphertext.resize(layer.ciphertext.len() + missing, 0);
    let largest = layer.write();
    assert_eq!(largest.len(), MAX_ENVELOPE);
    assert!(Envelope::parse(&largest).is_ok());
    layer.ciphertext.push(0);
    let too_large = layer.write();
    assert_eq!(too_large.len(), MAX_ENVELOPE + 1);
    assert!(Layer::<KemEntry>::parse(&too_large).is_some());
    assert_eq!(Envelope::parse(&too_large), Err(Error::Envelope));
}

/// Every change inside the outer layer, as if its authentication had failed.
#[test]
fn every_flipped_bit_of_the_inner_layer_is_refused() {
    let good = inner(&outer(&seal_value(b"value", 1)), &KEYS[0]).write();
    let open = |bytes: &[u8]| {
        let layer = Layer::<AgreementEntry>::parse(bytes)?;
        layer.open(&name("wifi"), &KEYS[0]).ok()
    };
    assert_eq!(open(&good).unwrap().as_slice(), b"value");
    for at in 0..good.len() {
        for bit in 0..8 {
            let mut bad = good.to_vec();
            bad[at] ^= 1 << bit;
            assert_eq!(open(&bad), None, "byte {at}");
        }
    }
}

#[test]
fn other_encodings_are_refused() {
    let good = seal_value(b"value", 1);
    let [0x30, 0x82, high, low, content @ ..] = good.as_slice() else {
        panic!("unexpected header");
    };
    let bad = [
        [&[0x30, 0x83, 0, *high, *low][..], content].concat(),
        [&[0x30, 0x84, 0, 0, *high, *low][..], content].concat(),
        [&[0x30, 0x80][..], content, &[0, 0]].concat(),
        [&[0x31, 0x82, *high, *low][..], content].concat(),
        der::write(der::SEQUENCE, &[content, &[0x05, 0]]).to_vec(),
        der::write(der::SEQUENCE, &[&good]).to_vec(),
    ];
    for bytes in bad {
        assert_eq!(Envelope::parse(&bytes), Err(Error::Envelope));
    }
}
