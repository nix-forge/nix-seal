//! The inner layer's entries: `KeyAgreeRecipientInfo` (RFC 5652 section 6.2.2)
//! with ephemeral-static ECDH on P-384, in the form of RFC 5753 section 3.1. That
//! section is about `EnvelopedData`. Its use in `AuthEnvelopedData`, for which the
//! RFC defines only ECMQV, goes beyond the text; OpenSSL reads and writes it.
//!
//! ```text
//! [1] KeyAgreeRecipientInfo { version 3,
//!   originator [0] { [1] { id-ecPublicKey, ephemeral public key } },
//!   ukm [1],
//!   { dhSinglePass-stdDH-sha384kdf-scheme, AES-256-KW },
//!   { { rKeyId [0] { key ID }, encryptedKey } } }
//! ```
//!
//! RFC 5753 allows several recipients in one entry. We write one entry with its
//! own ephemeral key for each, as OpenSSL does and expects.

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey, UnparsedPublicKey, agree};
use aws_lc_rs::digest::{Context, SHA384};

use super::layer::{self, AES_256_WRAP_ID, Entry, Key, WrappedKey, write_ukm};
use crate::der;
use crate::error::{Error, Result};
use crate::identity::TargetIdentity;
use crate::keys::{KeyId, P384_KEY_LEN, RecipientKey, p384_public};
use crate::name::SecretName;
use crate::pem::Bytes;

/// `INTEGER 3`, the version of a `KeyAgreeRecipientInfo`.
const VERSION_3: &[u8] = &[0x02, 1, 3];
/// `AlgorithmIdentifier` of id-ecPublicKey, OID 1.2.840.10045.2.1. The curve is
/// that of the recipient, so it is absent (RFC 5753 section 3.1.1).
const EC_PUBLIC_KEY_ID: &[u8] = &[0x30, 9, 0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OID 1.3.132.1.11.2, dhSinglePass-stdDH-sha384kdf-scheme (RFC 5753 section 7.1.4).
const ECDH_SHA_384_KDF: &[u8] = &[0x06, 6, 0x2b, 0x81, 0x04, 0x01, 0x0b, 0x02];
/// `suppPubInfo [2]`: the length of the key-encryption key, 256 bits, as a
/// 32-bit number in an octet string.
const KEK_BITS: &[u8] = &[0xa2, 6, 0x04, 4, 0, 0, 1, 0];

/// The content key as encrypted for one P-384 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AgreementEntry {
    pub(super) ephemeral: [u8; P384_KEY_LEN],
    pub(super) wrapped_key: WrappedKey,
}

impl Entry for AgreementEntry {
    fn wrap(key: &RecipientKey, name: &SecretName, content_key: &Key) -> Result<Self> {
        let ephemeral = PrivateKey::generate(&ECDH_P384)?;
        let key_encryption_key = key_encryption_key(&ephemeral, key.p384(), name)?;
        Ok(Self {
            ephemeral: p384_public(&ephemeral)?,
            wrapped_key: layer::wrap(&key_encryption_key, content_key)?,
        })
    }

    fn unwrap(&self, identity: &TargetIdentity, name: &SecretName) -> Result<Key> {
        let key_encryption_key = key_encryption_key(identity.p384(), &self.ephemeral, name)?;
        layer::unwrap(&key_encryption_key, &self.wrapped_key)
    }

    fn write(&self, id: &KeyId, ukm: &[u8]) -> Bytes {
        let ephemeral = der::write(der::BIT_STRING, &[&[0], &self.ephemeral]);
        let ephemeral = der::write(der::CONTEXT_1_CONSTRUCTED, &[EC_PUBLIC_KEY_ID, &ephemeral]);
        let originator = der::write(der::CONTEXT_0_CONSTRUCTED, &[&ephemeral]);
        let ukm = der::write(der::CONTEXT_1_CONSTRUCTED, &[ukm]);
        let algorithm = der::write(der::SEQUENCE, &[ECDH_SHA_384_KDF, AES_256_WRAP_ID]);
        let id = der::write(der::OCTET_STRING, &[id.as_bytes()]);
        let id = der::write(der::CONTEXT_0_CONSTRUCTED, &[&id]);
        let wrapped_key = der::write(der::OCTET_STRING, &[&self.wrapped_key]);
        let recipient = der::write(der::SEQUENCE, &[&id, &wrapped_key]);
        let recipients = der::write(der::SEQUENCE, &[&recipient]);
        der::write(
            der::CONTEXT_1_CONSTRUCTED,
            &[VERSION_3, &originator, &ukm, &algorithm, &recipients],
        )
    }

    fn read<'a>(input: &mut &'a [u8]) -> Option<(KeyId, &'a [u8], Self)> {
        let mut info = der::read(input, der::CONTEXT_1_CONSTRUCTED)?;
        der::read(&mut info, der::INTEGER)?;
        let mut originator = der::read(&mut info, der::CONTEXT_0_CONSTRUCTED)?;
        let mut originator = der::read(&mut originator, der::CONTEXT_1_CONSTRUCTED)?;
        der::read(&mut originator, der::SEQUENCE)?; // id-ecPublicKey
        let ephemeral = der::read(&mut originator, der::BIT_STRING)?;
        let ukm = der::read(&mut info, der::CONTEXT_1_CONSTRUCTED)?;
        der::read(&mut info, der::SEQUENCE)?; // ECDH with SHA-384, AES-256 key wrap
        let mut recipients = der::read(&mut info, der::SEQUENCE)?;
        let mut recipient = der::read(&mut recipients, der::SEQUENCE)?;
        let mut id = der::read(&mut recipient, der::CONTEXT_0_CONSTRUCTED)?;
        let id = der::read(&mut id, der::OCTET_STRING)?;
        let wrapped_key = der::read(&mut recipient, der::OCTET_STRING)?;
        // The library would also accept another encoding of the same point, which
        // starts with 6 or 7 (X9.62 "hybrid").
        let ephemeral = ephemeral
            .strip_prefix(&[0])
            .filter(|point| point.first() == Some(&4))?;
        let entry = Self {
            ephemeral: ephemeral.try_into().ok()?,
            wrapped_key: wrapped_key.try_into().ok()?,
        };
        Some((KeyId::from_bytes(id.try_into().ok()?), ukm, entry))
    }
}

/// ECDH, then the KDF of ANSI X9.63 with SHA-384 (SEC 1 section 3.6.1):
/// `SHA-384(Z || counter 1 || ECC-CMS-SharedInfo { wrap, entityUInfo [0], suppPubInfo [2] })`
/// (RFC 5753 section 7.2). The key is the first 32 of the 48 bytes, so one round
/// is enough. The library refuses a point that is not on the curve.
fn key_encryption_key(
    private: &PrivateKey,
    public: &[u8; P384_KEY_LEN],
    name: &SecretName,
) -> Result<Key> {
    let ukm = der::write(der::CONTEXT_0_CONSTRUCTED, &[&write_ukm(name)]);
    let info = der::write(der::SEQUENCE, &[AES_256_WRAP_ID, &ukm, KEK_BITS]);
    let public = UnparsedPublicKey::new(&ECDH_P384, public);
    agree(private, public, Error::Crypto, |shared| {
        let mut hash = Context::new(&SHA384);
        hash.update(shared);
        hash.update(&[0, 0, 0, 1]);
        hash.update(&info);
        let hash = hash.finish();
        let (key, _) = hash.as_ref().split_first_chunk().ok_or(Error::Crypto)?;
        Ok(Key::new(*key))
    })
}
