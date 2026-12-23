//! What both layers have in common: CMS `AuthEnvelopedData` (RFC 5083) with
//! AES-256-GCM (RFC 5084) and one entry for each recipient.
//!
//! ```text
//! ContentInfo { authEnvelopedData,
//!   AuthEnvelopedData { version 0,
//!     SET OF entry,
//!     { data, { AES-256-GCM, { nonce, tag length 16 } }, [0] ciphertext },
//!     tag } }
//! ```

use std::collections::BTreeMap;

use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use aws_lc_rs::key_wrap::{AES_256, AesKek, KeyWrap};
use zeroize::Zeroizing;

use super::MAX_RECIPIENTS;
use crate::der;
use crate::error::{Error, Result};
use crate::identity::TargetIdentity;
use crate::keys::{KeyId, RecipientKey};
use crate::name::SecretName;
use crate::pem::Bytes;
use crate::random;
use crate::secret::same_bytes;

/// OID 1.2.840.113549.1.9.16.1.23, id-ct-authEnvelopedData (RFC 5083 section 2.1).
const AUTH_ENVELOPED_DATA: &[u8] = &[
    0x06, 11, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
];
/// OID 1.2.840.113549.1.7.1, id-data (RFC 5652 section 4).
const DATA: &[u8] = &[
    0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
];
/// OID 2.16.840.1.101.3.4.1.46, id-aes256-GCM (RFC 5084 section 3.2).
const AES_256_GCM_OID: &[u8] = &[
    0x06, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e,
];
/// `AlgorithmIdentifier` of id-aes256-wrap, OID 2.16.840.1.101.3.4.1.45,
/// without parameters (RFC 3565 section 2.3.2).
pub(super) const AES_256_WRAP_ID: &[u8] = &[
    0x30, 11, 0x06, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d,
];
/// `INTEGER 16`, the length of the GCM tag.
const TAG_LENGTH: &[u8] = &[0x02, 1, 16];

/// First part of the user keying material; the secret name follows.
const UKM_PREFIX: &[u8] = b"nix-seal/envelope/v1\0";

/// How a layer hands its content key to one recipient.
pub(super) trait Entry: Sized {
    /// Encrypt the content key for `key`.
    fn wrap(key: &RecipientKey, name: &SecretName, content_key: &Key) -> Result<Self>;
    /// Decrypt the content key.
    fn unwrap(&self, identity: &TargetIdentity, name: &SecretName) -> Result<Key>;
    /// Write the `RecipientInfo`; `ukm` is the output of [`write_ukm`].
    fn write(&self, id: &KeyId, ukm: &[u8]) -> Bytes;
    /// Extract the key ID, the element `ukm` and the other variable fields.
    fn read<'a>(input: &mut &'a [u8]) -> Option<(KeyId, &'a [u8], Self)>;
}

/// One `AuthEnvelopedData`. Holds public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Layer<E> {
    pub(super) name: SecretName,
    pub(super) entries: BTreeMap<KeyId, E>,
    pub(super) nonce: [u8; 12],
    pub(super) ciphertext: Vec<u8>,
    pub(super) tag: [u8; 16],
}

impl<E: Entry> Layer<E> {
    /// Encrypt `content` under a fresh content key.
    pub(super) fn seal(name: &SecretName, content: &[u8], keys: &[RecipientKey]) -> Result<Self> {
        // A fresh key for every layer: no nonce can repeat under one key.
        let content_key = random::bytes::<32>()?;
        let mut entries = BTreeMap::new();
        for key in keys {
            let entry = E::wrap(key, name, &content_key)?;
            if entries.insert(key.key_id(), entry).is_some() {
                return Err(Error::DuplicateRecipient);
            }
        }
        let mut data = Zeroizing::new(content.to_vec());
        // The key type draws the random nonce itself. No associated data: RFC 5083
        // section 2.2 defines it from `authAttrs`, which this profile omits.
        let (nonce, tag) = RandomizedNonceKey::new(&AES_256_GCM, content_key.as_slice())?
            .seal_in_place_separate_tag(Aad::empty(), &mut data)?;
        Ok(Self {
            name: name.clone(),
            entries,
            nonce: *nonce.as_ref(),
            ciphertext: data.to_vec(),
            tag: tag.as_ref().try_into().or(Err(Error::Crypto))?,
        })
    }

    /// Decrypt the content.
    pub(super) fn open(&self, name: &SecretName, identity: &TargetIdentity) -> Result<Bytes> {
        if self.name != *name {
            return Err(Error::WrongName);
        }
        let entry = self
            .entries
            .get(&identity.recipient().key_id())
            .ok_or(Error::NotARecipient)?;
        let content_key = entry
            .unwrap(identity, name)
            .or(Err(Error::EnvelopeDamaged))?;
        // The library takes ciphertext and tag together. Built at its final
        // size, because it will hold the plaintext.
        let mut data = Zeroizing::new([self.ciphertext.as_slice(), &self.tag].concat());
        RandomizedNonceKey::new(&AES_256_GCM, content_key.as_slice())?
            .open_in_place(Nonce::from(&self.nonce), Aad::empty(), &mut data)
            .or(Err(Error::EnvelopeDamaged))?;
        data.truncate(self.ciphertext.len());
        Ok(data)
    }

    /// Accept exactly what [`Self::write`] writes for a valid layer.
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let layer = Self::read(bytes)?;
        let valid = (1..=MAX_RECIPIENTS).contains(&layer.entries.len())
            && same_bytes(&layer.write(), bytes);
        valid.then_some(layer)
    }

    pub(super) fn name(&self) -> &SecretName {
        &self.name
    }

    /// The recipients, in ascending order.
    pub(super) fn key_ids(&self) -> impl Iterator<Item = KeyId> {
        self.entries.keys().copied()
    }

    pub(super) fn write(&self) -> Bytes {
        let ukm = write_ukm(&self.name);
        let entries: Vec<Bytes> = self
            .entries
            .iter()
            .map(|(id, entry)| entry.write(id, &ukm))
            .collect();
        let mut entries: Vec<&[u8]> = entries.iter().map(|entry| entry.as_slice()).collect();
        // The DER order of a `SET OF` (X.690 11.6), as all have the same size.
        entries.sort_unstable();
        let recipient_infos = der::write(der::SET, &entries);
        let nonce = der::write(der::OCTET_STRING, &[&self.nonce]);
        let gcm_parameters = der::write(der::SEQUENCE, &[&nonce, TAG_LENGTH]);
        let algorithm = der::write(der::SEQUENCE, &[AES_256_GCM_OID, &gcm_parameters]);
        let ciphertext = der::write(der::CONTEXT_0, &[&self.ciphertext]);
        let content = der::write(der::SEQUENCE, &[DATA, &algorithm, &ciphertext]);
        let tag = der::write(der::OCTET_STRING, &[&self.tag]);
        let body = der::write(
            der::SEQUENCE,
            &[der::VERSION_0, &recipient_infos, &content, &tag],
        );
        let body = der::write(der::CONTEXT_0_CONSTRUCTED, &[&body]);
        der::write(der::SEQUENCE, &[AUTH_ENVELOPED_DATA, &body])
    }

    /// Extract the variable fields. [`Self::parse`] checks everything else.
    fn read(mut der: &[u8]) -> Option<Self> {
        let mut info = der::read(&mut der, der::SEQUENCE)?;
        der::read(&mut info, der::OID)?;
        let mut body = der::read(&mut info, der::CONTEXT_0_CONSTRUCTED)?;
        let mut body = der::read(&mut body, der::SEQUENCE)?;
        der::read(&mut body, der::INTEGER)?;
        let mut recipient_infos = der::read(&mut body, der::SET)?;
        let mut content = der::read(&mut body, der::SEQUENCE)?;
        let tag = der::read(&mut body, der::OCTET_STRING)?;

        der::read(&mut content, der::OID)?;
        let mut algorithm = der::read(&mut content, der::SEQUENCE)?;
        let ciphertext = der::read(&mut content, der::CONTEXT_0)?;
        der::read(&mut algorithm, der::OID)?;
        let mut gcm_parameters = der::read(&mut algorithm, der::SEQUENCE)?;
        let nonce = der::read(&mut gcm_parameters, der::OCTET_STRING)?;

        let (mut name, mut entries) = (None, BTreeMap::new());
        while !recipient_infos.is_empty() {
            let (id, ukm, entry) = E::read(&mut recipient_infos)?;
            // A second, different name fails the comparison in `parse`.
            name = Some(read_ukm(ukm)?);
            entries.insert(id, entry);
        }
        Some(Self {
            name: name?,
            entries,
            nonce: nonce.try_into().ok()?,
            ciphertext: ciphertext.to_vec(),
            tag: tag.try_into().ok()?,
        })
    }
}

/// The user keying material, an `OCTET STRING`. It enters the key derivation of
/// both layers, so a file moved to another secret name derives wrong keys.
pub(super) fn write_ukm(name: &SecretName) -> Bytes {
    der::write(der::OCTET_STRING, &[UKM_PREFIX, name.as_str().as_bytes()])
}

fn read_ukm(mut element: &[u8]) -> Option<SecretName> {
    let value = der::read(&mut element, der::OCTET_STRING)?;
    let name = value.strip_prefix(UKM_PREFIX)?;
    SecretName::parse(str::from_utf8(name).ok()?).ok()
}

/// A 256-bit key of ours, wiped on drop.
pub(super) type Key = Zeroizing<[u8; 32]>;
/// A [`Key`] wrapped by RFC 3394, which adds 8 bytes.
pub(super) type WrappedKey = [u8; 40];

pub(super) fn wrap(key_encryption_key: &Key, content_key: &Key) -> Result<WrappedKey> {
    let mut wrapped = [0; 40];
    AesKek::new(&AES_256, key_encryption_key.as_slice())?
        .wrap(content_key.as_slice(), &mut wrapped)?;
    Ok(wrapped)
}

pub(super) fn unwrap(key_encryption_key: &Key, wrapped: &WrappedKey) -> Result<Key> {
    let mut content_key = Key::default();
    AesKek::new(&AES_256, key_encryption_key.as_slice())?
        .unwrap(wrapped, content_key.as_mut_slice())?;
    Ok(content_key)
}
