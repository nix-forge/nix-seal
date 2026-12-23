//! The outer layer's entries: `KEMRecipientInfo` (RFC 9629) with ML-KEM-1024, as
//! RFC 9936 describes.
//!
//! ```text
//! [4] { id-ori-kem,
//!   KEMRecipientInfo { version 0, rid [0], ML-KEM-1024, kemct,
//!                      HKDF-SHA-384, kekLength 32, ukm [0], AES-256-KW, encryptedKey } }
//! ```

use aws_lc_rs::hkdf;
use aws_lc_rs::kem::SharedSecret;

use super::layer::{self, AES_256_WRAP_ID, Entry, Key, WrappedKey, write_ukm};
use crate::der;
use crate::error::{Error, Result};
use crate::identity::TargetIdentity;
use crate::keys::{KeyId, ML_KEM_1024_ID, RecipientKey};
use crate::name::SecretName;
use crate::pem::Bytes;

/// OID 1.2.840.113549.1.9.16.13.3, id-ori-kem (RFC 9629 section 3).
const ORI_KEM: &[u8] = &[
    0x06, 11, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x0d, 0x03,
];
/// `AlgorithmIdentifier` of id-alg-hkdf-with-sha384, OID
/// 1.2.840.113549.1.9.16.3.29, without parameters (RFC 8619 section 2).
const HKDF_SHA_384_ID: &[u8] = &[
    0x30, 13, 0x06, 11, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x1d,
];
/// `INTEGER 32`, the length of the key-encryption key.
const KEK_LENGTH: &[u8] = &[0x02, 1, 32];

/// Size of an ML-KEM-1024 ciphertext (FIPS 203, table 3).
pub(super) const KEM_CIPHERTEXT: usize = 1568;

/// The content key as encrypted for one ML-KEM-1024 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct KemEntry {
    pub(super) kem_ciphertext: [u8; KEM_CIPHERTEXT],
    pub(super) wrapped_key: WrappedKey,
}

impl Entry for KemEntry {
    /// RFC 9629 section 2, step 2.
    fn wrap(key: &RecipientKey, name: &SecretName, content_key: &Key) -> Result<Self> {
        let (kem_ciphertext, shared) = key.encapsulate()?;
        Ok(Self {
            kem_ciphertext: kem_ciphertext.as_ref().try_into().or(Err(Error::Crypto))?,
            wrapped_key: layer::wrap(&key_encryption_key(&shared, name)?, content_key)?,
        })
    }

    fn unwrap(&self, identity: &TargetIdentity, name: &SecretName) -> Result<Key> {
        let shared = identity.decapsulate(&self.kem_ciphertext)?;
        layer::unwrap(&key_encryption_key(&shared, name)?, &self.wrapped_key)
    }

    /// `[4] OtherRecipientInfo { id-ori-kem, KEMRecipientInfo }` (RFC 5652
    /// section 6.2.5, RFC 9629 section 3).
    fn write(&self, id: &KeyId, ukm: &[u8]) -> Bytes {
        let id = der::write(der::CONTEXT_0, &[id.as_bytes()]);
        let kem_ciphertext = der::write(der::OCTET_STRING, &[&self.kem_ciphertext]);
        let ukm = der::write(der::CONTEXT_0_CONSTRUCTED, &[ukm]);
        let wrapped_key = der::write(der::OCTET_STRING, &[&self.wrapped_key]);
        let info = der::write(
            der::SEQUENCE,
            &[
                der::VERSION_0,
                &id,
                ML_KEM_1024_ID,
                &kem_ciphertext,
                HKDF_SHA_384_ID,
                KEK_LENGTH,
                &ukm,
                AES_256_WRAP_ID,
                &wrapped_key,
            ],
        );
        der::write(der::CONTEXT_4_CONSTRUCTED, &[ORI_KEM, &info])
    }

    fn read<'a>(input: &mut &'a [u8]) -> Option<(KeyId, &'a [u8], Self)> {
        let mut entry = der::read(input, der::CONTEXT_4_CONSTRUCTED)?;
        der::read(&mut entry, der::OID)?;
        let mut info = der::read(&mut entry, der::SEQUENCE)?;
        der::read(&mut info, der::INTEGER)?;
        let id = der::read(&mut info, der::CONTEXT_0)?;
        der::read(&mut info, der::SEQUENCE)?; // ML-KEM-1024
        let kem_ciphertext = der::read(&mut info, der::OCTET_STRING)?;
        der::read(&mut info, der::SEQUENCE)?; // HKDF-SHA-384
        der::read(&mut info, der::INTEGER)?; // kekLength
        let ukm = der::read(&mut info, der::CONTEXT_0_CONSTRUCTED)?;
        der::read(&mut info, der::SEQUENCE)?; // AES-256 key wrap
        let wrapped_key = der::read(&mut info, der::OCTET_STRING)?;
        let entry = Self {
            kem_ciphertext: kem_ciphertext.try_into().ok()?,
            wrapped_key: wrapped_key.try_into().ok()?,
        };
        Some((KeyId::from_bytes(id.try_into().ok()?), ukm, entry))
    }
}

/// HKDF-SHA-384 (RFC 5869) with an empty salt. The `info` input is
/// `CMSORIforKEMOtherInfo { wrap, kekLength, ukm }` (RFC 9629 section 5).
fn key_encryption_key(shared: &SharedSecret, name: &SecretName) -> Result<Key> {
    struct Length;
    impl hkdf::KeyType for Length {
        fn len(&self) -> usize {
            32
        }
    }
    let ukm = der::write(der::CONTEXT_0_CONSTRUCTED, &[&write_ukm(name)]);
    let info = der::write(der::SEQUENCE, &[AES_256_WRAP_ID, KEK_LENGTH, &ukm]);
    let mut key = Key::default();
    hkdf::Salt::new(hkdf::HKDF_SHA384, &[])
        .extract(shared.as_ref())
        .expand(&[info.as_slice()], Length)?
        .fill(key.as_mut_slice())?;
    Ok(key)
}
