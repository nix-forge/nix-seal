//! The signed list of parties, secrets, grants and envelope hashes.
//!
//! Order of checks when reading: size, signature, JSON, canonical form, rules.
//! Unsigned bytes reach only the signature check, never the JSON parser.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::digest::Digest;
use crate::envelope::MAX_RECIPIENTS;
use crate::error::{Error, Result};
use crate::identity::SigningIdentity;
use crate::keys::{KeyId, SignerKey};
use crate::name::{PartyName, SecretName};
use crate::repository::RepositoryId;
use crate::secret::same_bytes;

/// Largest manifest in bytes.
pub const MAX_MANIFEST: usize = 4 * 1024 * 1024;

const FORMAT: &str = "nix-seal/manifest/v1";
const SUITE: &str = "cms-mlkem1024-p384-aes256gcm/mldsa87/v1";
/// Precedes the file in the signed message, so that a signature over a manifest
/// is never valid for anything else signed with the same key.
const DOMAIN: &[u8] = b"nix-seal/manifest/v1\n";
/// Longest rotation reason in bytes.
const MAX_REASON: usize = 200;

/// The keys of one admin.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admin {
    /// Fingerprint of the encryption key.
    pub encryption: Digest,
    /// Fingerprint of the signing key.
    pub signing: Digest,
}

/// The recovery key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    /// Fingerprint of the encryption key.
    pub encryption: Digest,
    /// Hash of `keys/recovery.key.pem`. Without it, damage to the only backup
    /// would show only when somebody needs it.
    pub file: Digest,
}

/// One secret and who may read it, besides the admins and the recovery key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretEntry {
    /// Why the value must be replaced, if it must: 1 to 200 printable ASCII
    /// characters.
    pub rotate: Option<String>,
    /// Hash of the envelope file.
    pub sha512: Digest,
    /// Targets that may read the secret.
    pub targets: BTreeSet<PartyName>,
    /// Date of the last change as `YYYY-MM-DD`.
    pub updated: String,
}

/// The content of `seal.json`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Manifest {
    /// Who may edit and sign.
    pub admins: BTreeMap<PartyName, Admin>,
    /// The key that the recovery code opens.
    pub recovery: Recovery,
    /// Which secrets directory this is. Never changes.
    pub repository: RepositoryId,
    /// Counts the signed versions from 1; see [`Self::advance`]. The CLI compares
    /// it with the last one it saw. Hosts ignore it, because a rollback of the
    /// system legitimately brings back an older manifest.
    pub serial: u64,
    /// Machines and users, with the fingerprint of their key.
    pub targets: BTreeMap<PartyName, Digest>,
    /// Every secret.
    pub secrets: BTreeMap<SecretName, SecretEntry>,
}

/// The JSON form. Fields are in alphabetical order here and in the types above,
/// because `serde_json` writes them in declaration order.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    admins: BTreeMap<PartyName, Admin>,
    format: String,
    recovery: Recovery,
    repository: RepositoryId,
    secrets: BTreeMap<SecretName, SecretEntry>,
    serial: u64,
    suite: String,
    targets: BTreeMap<PartyName, Digest>,
}

impl Manifest {
    /// Check the signature against every trusted key, then read the manifest.
    ///
    /// # Errors
    /// Refuses a manifest that no key in `trusted` signed, that is not in
    /// canonical form, or that breaks a rule of `docs/design.md`.
    pub fn verify(bytes: &[u8], signature: &[u8], trusted: &[SignerKey]) -> Result<Self> {
        check_size(bytes)?;
        let message = signed_message(bytes);
        if !trusted.iter().any(|key| key.accepts(&message, signature)) {
            return Err(Error::ManifestSignature);
        }
        let manifest = Self::parse(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Write and sign the manifest. Gives the file content and the signature.
    ///
    /// # Errors
    /// Refuses a manifest that [`Self::verify`] would refuse.
    pub fn sign(&self, signer: &SigningIdentity) -> Result<(Vec<u8>, Vec<u8>)> {
        self.validate()?;
        let bytes = self.encode()?;
        check_size(&bytes)?;
        let signature = signer.sign(&signed_message(&bytes))?;
        Ok((bytes, signature))
    }

    /// Count a new version. Call it once before each [`Self::sign`] that
    /// replaces a signed manifest.
    ///
    /// # Errors
    /// Refuses to go past the largest number, and then changes nothing.
    pub fn advance(&mut self) -> Result<()> {
        self.serial = self.serial.checked_add(1).ok_or(Error::Serial)?;
        Ok(())
    }

    /// The recipients the envelope of `name` must have: every admin, the
    /// recovery key and the granted targets, in ascending order.
    ///
    /// # Errors
    /// Refuses an unknown secret, and one that is granted to an unknown target.
    pub fn expected_key_ids(&self, name: &SecretName) -> Result<Vec<KeyId>> {
        let entry = self
            .secrets
            .get(name)
            .ok_or_else(|| Error::UnknownSecret(name.clone()))?;
        let mut ids = vec![KeyId::of(&self.recovery.encryption)];
        ids.extend(
            self.admins
                .values()
                .map(|admin| KeyId::of(&admin.encryption)),
        );
        for target in &entry.targets {
            let key = self
                .targets
                .get(target)
                .ok_or_else(|| Error::UnknownTarget(name.clone(), target.clone()))?;
            ids.push(KeyId::of(key));
        }
        ids.sort_unstable();
        Ok(ids)
    }

    /// Two-space pretty JSON with sorted keys and a final newline: the output
    /// of `jq --sort-keys .`.
    fn encode(&self) -> Result<Vec<u8>> {
        let document = Document {
            admins: self.admins.clone(),
            format: FORMAT.to_owned(),
            recovery: self.recovery.clone(),
            repository: self.repository,
            secrets: self.secrets.clone(),
            serial: self.serial,
            suite: SUITE.to_owned(),
            targets: self.targets.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&document).map_err(|error| syntax(&error))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Read only what [`Self::encode`] writes. The comparison rejects duplicate
    /// keys and list entries, other orders, escapes and spacing.
    fn parse(bytes: &[u8]) -> Result<Self> {
        let document: Document = serde_json::from_slice(bytes).map_err(|error| syntax(&error))?;
        if document.format != FORMAT || document.suite != SUITE {
            return Err(Error::ManifestSuite);
        }
        let manifest = Self {
            admins: document.admins,
            recovery: document.recovery,
            repository: document.repository,
            serial: document.serial,
            targets: document.targets,
            secrets: document.secrets,
        };
        if !same_bytes(&manifest.encode()?, bytes) {
            return Err(Error::ManifestEncoding);
        }
        Ok(manifest)
    }

    fn validate(&self) -> Result<()> {
        if self.serial == 0 {
            return Err(Error::Serial);
        }
        self.check_party_names()?;
        self.check_keys_differ()?;
        for (name, entry) in &self.secrets {
            self.check_location(name)?;
            check_entry(name, entry)?;
            if self.expected_key_ids(name)?.len() > MAX_RECIPIENTS {
                return Err(Error::TooManyReaders(name.clone()));
            }
        }
        Ok(())
    }

    /// Admins and targets share the directory `keys/`.
    fn check_party_names(&self) -> Result<()> {
        if self.admins.is_empty() {
            return Err(Error::NoAdmin);
        }
        for name in self.admins.keys() {
            if self.targets.contains_key(name) {
                return Err(Error::SharedName(name.clone()));
            }
            if name.as_str().contains('@') {
                return Err(Error::AdminName(name.clone()));
            }
        }
        match self
            .admins
            .keys()
            .chain(self.targets.keys())
            .find(|name| name.is_reserved())
        {
            Some(name) => Err(Error::ReservedName(name.clone())),
            None => Ok(()),
        }
    }

    /// Compares key IDs, which are prefixes of fingerprints: if they differ, so
    /// do the fingerprints, and envelopes can tell all recipients apart.
    fn check_keys_differ(&self) -> Result<()> {
        let admins = self
            .admins
            .values()
            .flat_map(|admin| [&admin.encryption, &admin.signing]);
        let others = self.targets.values().chain([&self.recovery.encryption]);
        let mut all = admins.chain(others);
        let mut seen = BTreeSet::new();
        if all.all(|key| seen.insert(KeyId::of(key))) {
            Ok(())
        } else {
            Err(Error::SharedKey)
        }
    }

    /// A name is a path, so `a` and `a/b` cannot both exist.
    fn check_location(&self, name: &SecretName) -> Result<()> {
        if name
            .directories()
            .any(|directory| self.secrets.contains_key(directory))
        {
            return Err(Error::NameConflict(name.clone()));
        }
        Ok(())
    }
}

fn check_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_MANIFEST {
        return Err(Error::ManifestTooLarge);
    }
    Ok(())
}

fn check_entry(name: &SecretName, entry: &SecretEntry) -> Result<()> {
    if !is_date(&entry.updated) {
        return Err(Error::Date(name.clone()));
    }
    // ASCII only, because the reason is printed to terminals.
    let printable = |text: &String| {
        (1..=MAX_REASON).contains(&text.len()) && text.bytes().all(|c| matches!(c, b' '..=b'~'))
    };
    if !entry.rotate.as_ref().is_none_or(printable) {
        return Err(Error::RotateReason(name.clone()));
    }
    Ok(())
}

/// Whether `text` is a Gregorian calendar date in the form `YYYY-MM-DD`.
fn is_date(text: &str) -> bool {
    let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = text.as_bytes() else {
        return false;
    };
    let number = |digits: &[u8]| {
        digits.iter().try_fold(0_u16, |sum, digit| match digit {
            b'0'..=b'9' => sum
                .checked_mul(10)?
                .checked_add(u16::from(digit.wrapping_sub(b'0'))),
            _ => None,
        })
    };
    let (Some(year), Some(month), Some(day)) = (
        number(&[*y1, *y2, *y3, *y4]),
        number(&[*m1, *m2]),
        number(&[*d1, *d2]),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    (1..=days).contains(&day)
}

fn signed_message(bytes: &[u8]) -> Vec<u8> {
    [DOMAIN, bytes].concat()
}

/// Keeps the position only: `serde_json` messages quote the input.
fn syntax(error: &serde_json::Error) -> Error {
    Error::ManifestSyntax {
        line: error.line(),
        column: error.column(),
    }
}

#[cfg(test)]
mod tests;
