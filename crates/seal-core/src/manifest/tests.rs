use super::{
    Admin, DOMAIN, MAX_MANIFEST, Manifest, Recovery, SecretEntry, is_date, signed_message,
};
use crate::digest::Digest;
use crate::error::Error;
use crate::identity::SigningIdentity;
use crate::keys::{KeyId, SignerKey};
use crate::name::{PartyName, SecretName};
use crate::repository::RepositoryId;

fn party(name: &str) -> PartyName {
    PartyName::parse(name).unwrap()
}

fn secret(name: &str) -> SecretName {
    SecretName::parse(name).unwrap()
}

fn entry(targets: &[&str]) -> SecretEntry {
    SecretEntry {
        rotate: None,
        sha512: Digest::of(b"envelope"),
        targets: targets.iter().map(|name| party(name)).collect(),
        updated: "2026-12-21".to_owned(),
    }
}

fn admin(name: &str) -> Admin {
    Admin {
        encryption: Digest::of(format!("{name} encryption").as_bytes()),
        signing: Digest::of(format!("{name} signing").as_bytes()),
    }
}

fn sample() -> Manifest {
    Manifest {
        admins: [(party("laptop"), admin("laptop"))].into(),
        recovery: Recovery {
            encryption: Digest::of(b"recovery"),
            file: Digest::of(b"recovery file"),
        },
        repository: RepositoryId::parse("00112233445566778899aabbccddeeff").unwrap(),
        serial: 7,
        targets: ["alice@desktop", "desktop"]
            .map(|name| (party(name), Digest::of(name.as_bytes())))
            .into(),
        secrets: [
            (secret("mail/smtp"), entry(&["alice@desktop", "desktop"])),
            (secret("wifi"), entry(&["desktop"])),
        ]
        .into(),
    }
}

/// Sign bytes that [`Manifest::sign`] would not produce.
fn sign_raw(bytes: &[u8]) -> (Vec<u8>, [SignerKey; 1]) {
    let signer = SigningIdentity::generate().unwrap();
    let signature = signer.sign(&signed_message(bytes)).unwrap();
    (signature, [signer.signer().clone()])
}

fn read_signed(text: &str) -> Result<Manifest, Error> {
    let (signature, trusted) = sign_raw(text.as_bytes());
    Manifest::verify(text.as_bytes(), &signature, &trusted)
}

fn sample_text() -> String {
    String::from_utf8(sample().encode().unwrap()).unwrap()
}

#[test]
fn round_trip_with_any_trusted_key() {
    let (signer, other) = (
        SigningIdentity::generate().unwrap(),
        SigningIdentity::generate().unwrap(),
    );
    let (bytes, signature) = sample().sign(&signer).unwrap();
    let trusted = [other.signer().clone(), signer.signer().clone()];
    assert_eq!(Manifest::verify(&bytes, &signature, &trusted), Ok(sample()));
    for keys in [&trusted[..1], &[]] {
        assert_eq!(
            Manifest::verify(&bytes, &signature, keys),
            Err(Error::ManifestSignature)
        );
    }
}

#[test]
fn every_changed_byte_is_refused() {
    let signer = SigningIdentity::generate().unwrap();
    let trusted = [signer.signer().clone()];
    let (bytes, signature) = sample().sign(&signer).unwrap();
    let split = bytes.len();
    let whole = [bytes, signature].concat();
    for at in 0..whole.len() {
        let mut bad = whole.clone();
        bad[at] ^= 1 << (at % 8);
        let (bytes, signature) = bad.split_at(split);
        assert_eq!(
            Manifest::verify(bytes, signature, &trusted),
            Err(Error::ManifestSignature),
            "{at}"
        );
    }
}

#[test]
fn signature_covers_the_domain_and_the_exact_length() {
    let signer = SigningIdentity::generate().unwrap();
    let trusted = [signer.signer().clone()];
    let (bytes, signature) = sample().sign(&signer).unwrap();
    let undomained = signer.sign(&bytes).unwrap();
    let longer = [signature.as_slice(), &[0]].concat();
    for signature in [undomained.as_slice(), &longer, &signature[1..], &[]] {
        assert_eq!(
            Manifest::verify(&bytes, signature, &trusted),
            Err(Error::ManifestSignature)
        );
    }
    assert_eq!(DOMAIN, b"nix-seal/manifest/v1\n");
}

#[test]
fn signature_is_checked_before_parsing() {
    let trusted = [SigningIdentity::generate().unwrap().signer().clone()];
    let result = Manifest::verify(b"not json", &[0; 4627], &trusted);
    assert_eq!(result, Err(Error::ManifestSignature));
}

#[test]
fn size_is_limited() {
    assert_eq!(MAX_MANIFEST, 4_194_304);
    let text = " ".repeat(MAX_MANIFEST + 1);
    assert_eq!(read_signed(&text), Err(Error::ManifestTooLarge));
    assert_eq!(
        read_signed(&" ".repeat(MAX_MANIFEST)),
        Err(Error::ManifestSyntax {
            line: 1,
            column: MAX_MANIFEST
        })
    );
    let mut large = sample();
    for index in 0..20_000 {
        large
            .secrets
            .insert(secret(&format!("s{index}")), entry(&[]));
    }
    let signer = SigningIdentity::generate().unwrap();
    assert_eq!(large.sign(&signer), Err(Error::ManifestTooLarge));
}

#[test]
fn encoding_is_sorted_pretty_json() {
    let text = sample_text();
    // `serde_json::Value` sorts its keys, so this is `jq --sort-keys`.
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(text, serde_json::to_string_pretty(&value).unwrap() + "\n");
    assert!(text.starts_with("{\n  \"admins\": {\n    \"laptop\": {\n"));
    assert_eq!(read_signed(&text), Ok(sample()));
}

#[test]
fn other_encodings_are_refused() {
    let text = sample_text();
    let listed_twice = {
        let start = text.find("    \"wifi\"").unwrap();
        let end = text.find("  \"serial\"").unwrap();
        // Two identical `wifi` entries; the JSON parser keeps the last one.
        let entry = text
            .get(start..end)
            .unwrap()
            .strip_suffix("\n  },\n")
            .unwrap();
        text.replace(entry, &format!("{entry},\n{entry}"))
    };
    let bad = [
        listed_twice,
        text.replace(
            "        \"alice@desktop\",\n",
            "        \"alice@desktop\",\n        \"alice@desktop\",\n",
        ),
        text.replace(
            "        \"alice@desktop\",\n        \"desktop\"\n",
            "        \"desktop\",\n        \"alice@desktop\"\n",
        ),
        text.replace("      \"rotate\": null,\n", ""),
        text.replace("wifi", "\\u0077ifi"),
        text.replace("  ", "\t"),
        text.replace('\n', "\r\n"),
        text.trim_end().to_owned(),
        format!("{text}\n"),
        format!(" {text}"),
    ];
    for text in bad {
        assert_ne!(text, sample_text());
        assert_eq!(read_signed(&text), Err(Error::ManifestEncoding), "{text}");
    }
}

#[test]
fn other_documents_are_refused() {
    let text = sample_text();
    let suite = [
        text.replace("manifest/v1", "manifest/v2"),
        text.replace("mlkem1024", "mlkem768"),
    ];
    for text in suite {
        assert_eq!(read_signed(&text), Err(Error::ManifestSuite));
    }
    let digest = Digest::of(b"recovery").to_string();
    let syntax = [
        String::new(),
        "[]".to_owned(),
        text.replacen('{', "{\"extra\": 1,", 1),
        text.replace("\"laptop\": {", "\"laptop\": {\"extra\": 1,"),
        text.replace("\"wifi\": {", "\"wifi\": {\"extra\": 1,"),
        text.replace("\"recovery\": {", "\"recovery\": {\"extra\": 1,"),
        text.replace("\"file\"", "\"sha512\""),
        text.replace("\"rotate\": null", "\"rotate\": null, \"rotate\": null"),
        text.replacen("\"format\"", "\"suite\"", 1),
        text.replace("\"wifi\"", "\"../wifi\""),
        text.replace("\"laptop\"", "\"Laptop\""),
        text.replace(&digest, &digest.to_uppercase()),
        text.replace("null", "1"),
        text.replace("00112233", "0011223"),
        text.replace("00112233", "0011223G"),
        text.replace("\"serial\": 7", "\"serial\": -7"),
        text.replace("\"serial\": 7", "\"serial\": 7.0"),
        text.replace("\"serial\": 7", "\"serial\": \"7\""),
        text.replace("\"serial\": 7", "\"serial\": 18446744073709551616"),
        text.replace("  \"serial\": 7,\n", ""),
        format!("{text}{{}}"),
    ];
    for text in syntax {
        let result = read_signed(&text);
        assert!(
            matches!(result, Err(Error::ManifestSyntax { .. })),
            "{text}: {result:?}"
        );
    }
}

/// One change that breaks one rule, and the error it must give.
type Rule = (fn(&mut Manifest), Error);

fn assert_refused(rules: impl IntoIterator<Item = Rule>) {
    let signer = SigningIdentity::generate().unwrap();
    for (change, error) in rules {
        let mut manifest = sample();
        change(&mut manifest);
        assert_eq!(manifest.sign(&signer), Err(error.clone()));
        let text = String::from_utf8(manifest.encode().unwrap()).unwrap();
        assert_eq!(read_signed(&text), Err(error));
    }
}

fn add_admin(manifest: &mut Manifest, name: &str, keys: &str) {
    manifest.admins.extend([(party(name), admin(keys))]);
}

fn add_target(manifest: &mut Manifest, name: &str, key: &str) {
    manifest
        .targets
        .extend([(party(name), Digest::of(key.as_bytes()))]);
}

fn add_secret(manifest: &mut Manifest, name: &str, targets: &[&str]) {
    manifest.secrets.extend([(secret(name), entry(targets))]);
}

fn wifi(manifest: &mut Manifest) -> &mut SecretEntry {
    manifest.secrets.get_mut("wifi").unwrap()
}

#[test]
fn party_rules_hold_when_signing_and_verifying() {
    let reserved = |name| Error::ReservedName(party(name));
    let rules: [Rule; 8] = [
        (|m| m.serial = 0, Error::Serial),
        (|m| m.admins.clear(), Error::NoAdmin),
        (|m| add_admin(m, "recovery", "x"), reserved("recovery")),
        (|m| add_target(m, "recovery", "x"), reserved("recovery")),
        (
            |m| add_target(m, "recovery.key", "x"),
            reserved("recovery.key"),
        ),
        (|m| add_admin(m, "a@b", "x"), Error::AdminName(party("a@b"))),
        (
            |m| add_admin(m, "desktop", "x"),
            Error::SharedName(party("desktop")),
        ),
        (
            |m| add_target(m, "laptop", "x"),
            Error::SharedName(party("laptop")),
        ),
    ];
    assert_refused(rules);
    let shared: [fn(&mut Manifest); 7] = [
        |m| m.recovery.encryption = Digest::of(b"desktop"),
        |m| m.recovery.encryption = admin("laptop").encryption,
        |m| m.recovery.encryption = admin("laptop").signing,
        |m| add_target(m, "x", "desktop"),
        |m| add_target(m, "x", "laptop signing"),
        |m| add_admin(m, "x", "laptop"),
        |m| m.admins.get_mut("laptop").unwrap().signing = admin("laptop").encryption,
    ];
    assert_refused(shared.map(|change| (change, Error::SharedKey)));
}

#[test]
fn secret_rules_hold_when_signing_and_verifying() {
    let conflict = |name| Error::NameConflict(secret(name));
    let unknown = |target| Error::UnknownTarget(secret("x"), party(target));
    let rules: [Rule; 8] = [
        (|m| add_secret(m, "wifi/home", &[]), conflict("wifi/home")),
        (|m| add_secret(m, "wifi/a/b", &[]), conflict("wifi/a/b")),
        (|m| add_secret(m, "x", &["nobody"]), unknown("nobody")),
        (|m| add_secret(m, "x", &["laptop"]), unknown("laptop")),
        (
            |m| add_targets(m, 31),
            Error::TooManyReaders(secret("many")),
        ),
        (
            |m| wifi(m).updated = "2026-02-29".to_owned(),
            Error::Date(secret("wifi")),
        ),
        (
            |m| wifi(m).rotate = Some(String::new()),
            Error::RotateReason(secret("wifi")),
        ),
        (
            |m| wifi(m).rotate = Some("\u{1b}[2J".to_owned()),
            Error::RotateReason(secret("wifi")),
        ),
    ];
    assert_refused(rules);
}

fn add_targets(manifest: &mut Manifest, count: usize) {
    let names: Vec<_> = (0..count).map(|index| format!("t{index}")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    for name in &names {
        manifest
            .targets
            .insert(party(name), Digest::of(name.as_bytes()));
    }
    manifest.secrets.insert(secret("many"), entry(&names));
}

#[test]
fn limits_are_inclusive() {
    let mut manifest = sample();
    // One admin and the recovery key leave 30 places.
    add_targets(&mut manifest, 30);
    wifi(&mut manifest).rotate = Some(" ~".repeat(100));
    manifest.validate().unwrap();
    let ids = manifest.expected_key_ids(&secret("many")).unwrap();
    assert_eq!(ids.len(), 32);

    wifi(&mut manifest).rotate = Some("a".repeat(201));
    assert_eq!(
        manifest.validate(),
        Err(Error::RotateReason(secret("wifi")))
    );
}

#[test]
fn serial_never_wraps() {
    let mut manifest = sample();
    manifest.advance().unwrap();
    assert_eq!(manifest.serial, 8);
    manifest.serial = u64::MAX;
    let text = String::from_utf8(manifest.encode().unwrap()).unwrap();
    assert_eq!(read_signed(&text), Ok(manifest.clone()));
    assert_eq!(manifest.advance(), Err(Error::Serial));
    assert_eq!(manifest.serial, u64::MAX);
}

#[test]
fn expected_key_ids_are_the_readers_in_order() {
    let mut expected = [
        Digest::of(b"desktop"),
        Digest::of(b"recovery"),
        admin("laptop").encryption,
    ]
    .map(|digest| KeyId::of(&digest));
    expected.sort_unstable();
    assert_eq!(
        sample().expected_key_ids(&secret("wifi")).unwrap(),
        expected
    );
    assert_eq!(
        sample().expected_key_ids(&secret("none")),
        Err(Error::UnknownSecret(secret("none")))
    );
}

#[test]
fn dates() {
    for date in [
        "2026-12-21",
        "2024-02-29",
        "2000-02-29",
        "2026-01-31",
        "2026-02-28",
        "2026-04-30",
    ] {
        assert!(is_date(date), "{date}");
    }
    let bad = [
        "",
        "2026-02-29",
        "2100-02-29",
        "2024-02-30",
        "2026-04-31",
        "2026-01-32",
        "2026-13-01",
        "2026-00-01",
        "2026-01-00",
        "2026-1-1",
        "26-01-01",
        "2026/01/01",
        "2026-01-01 ",
        "+026-01-01",
        "2026-+1-01",
        "2026-01-0a",
        "20260-1-01",
    ];
    for date in bad {
        assert!(!is_date(date), "{date}");
    }
}
