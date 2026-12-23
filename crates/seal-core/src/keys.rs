//! Public keys: the ML-KEM-1024 and P-384 keys of a recipient and the ML-DSA-87
//! key of a signer, as PEM `SubjectPublicKeyInfo` (RFC 5280 section 4.1).

use aws_lc_rs::agreement::{
    ECDH_P384, ParsedPublicKey, ParsedPublicKeyFormat, PrivateKey,
    UnparsedPublicKey as UnparsedPoint,
};
use aws_lc_rs::encoding::{AsBigEndian, EcPublicKeyUncompressedBin};
use aws_lc_rs::kem::{Ciphertext, EncapsulationKey, ML_KEM_1024, SharedSecret};
use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::pem::Bytes;
use crate::secret::same_bytes;
use crate::{der, pem};

/// `AlgorithmIdentifier` of ML-KEM-1024, OID 2.16.840.1.101.3.4.4.3, without
/// parameters (RFC 9935 section 3).
pub(crate) const ML_KEM_1024_ID: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
];
/// `AlgorithmIdentifier` of id-ecPublicKey, OID 1.2.840.10045.2.1, with the
/// curve secp384r1, OID 1.3.132.0.34 (RFC 5480 section 2.1.1).
pub(crate) const P384_ID: &[u8] = &[
    0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22,
];
/// `AlgorithmIdentifier` of ML-DSA-87, OID 2.16.840.1.101.3.4.3.19, without
/// parameters (RFC 9881 section 2).
const ML_DSA_87_ID: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
];

/// Size of an ML-KEM-1024 encapsulation key (FIPS 203, table 3).
pub(crate) const KEM_PUBLIC_LEN: usize = 1568;
/// Size of an uncompressed P-384 point: 4, then two coordinates (SEC 1 section 2.3.3).
pub(crate) const P384_KEY_LEN: usize = 97;
/// Size of an ML-DSA-87 public key (FIPS 204, table 2).
const SIGNER_KEY_LEN: usize = 2592;

/// The first 20 bytes of a fingerprint. It finds a recipient's entry in an
/// envelope (RFC 5652 `SubjectKeyIdentifier`); it proves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyId([u8; 20]);

impl KeyId {
    pub(crate) fn of(fingerprint: &Digest) -> Self {
        let mut id = [0; 20];
        for (to, from) in id.iter_mut().zip(fingerprint.as_bytes()) {
            *to = *from;
        }
        Self(id)
    }

    pub(crate) fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

/// The two public encryption keys of a target, an admin or the recovery key. They
/// belong together: every file has them in this order, and one fingerprint covers
/// both.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecipientKey {
    ml_kem: Vec<u8>,
    p384: [u8; P384_KEY_LEN],
}

impl RecipientKey {
    /// Read a file that holds exactly these keys.
    ///
    /// # Errors
    /// Refuses any other content.
    pub fn from_pem(text: &[u8]) -> Result<Self> {
        match pem::decode(text, pem::PUBLIC_KEY)?.as_slice() {
            [ml_kem, p384] => Self::from_der(ml_kem, p384),
            _ => Err(Error::Pem),
        }
    }

    /// Read these keys from `keys/<party>.pem`, where an admin's signing key may
    /// follow them. Ignores the content of that third public key block, even if it
    /// is no signing key: [`SignerKey::from_party_pem`] checks it.
    ///
    /// # Errors
    /// Refuses other PEM and first two blocks that are not these kinds of key.
    pub fn from_party_pem(text: &[u8]) -> Result<Self> {
        match pem::decode(text, pem::PUBLIC_KEY)?.as_slice() {
            [ml_kem, p384] | [ml_kem, p384, _] => Self::from_der(ml_kem, p384),
            _ => Err(Error::Pem),
        }
    }

    fn from_der(ml_kem: &[u8], p384: &[u8]) -> Result<Self> {
        Self::from_raw(
            raw_key(ml_kem, ML_KEM_1024_ID, KEM_PUBLIC_LEN)?,
            raw_key(p384, P384_ID, P384_KEY_LEN)?,
        )
    }

    /// Check the ML-KEM key by using it once. Loading alone accepts keys that fail
    /// the modulus check of FIPS 203 section 7.2; encapsulation performs that check.
    /// For P-384, loading checks that the point is on the curve, which is enough
    /// because the curve has no small subgroups.
    pub(crate) fn from_raw(ml_kem: &[u8], p384: &[u8]) -> Result<Self> {
        let key = Self {
            ml_kem: ml_kem.to_vec(),
            p384: p384.try_into().or(Err(Error::PublicKey))?,
        };
        key.encapsulate().or(Err(Error::PublicKey))?;
        let point = ParsedPublicKey::try_from(UnparsedPoint::new(&ECDH_P384, p384))
            .or(Err(Error::PublicKey))?;
        // The library also accepts another encoding of the same length.
        if point.format() != ParsedPublicKeyFormat::Uncompressed {
            return Err(Error::PublicKey);
        }
        Ok(key)
    }

    /// Write both keys as PEM.
    pub fn to_pem(&self) -> String {
        to_pem(ML_KEM_1024_ID, &self.ml_kem) + &to_pem(P384_ID, &self.p384)
    }

    /// SHA-512 of the raw ML-KEM-1024 key followed by the P-384 point. Both have
    /// a fixed size, so no other pair has the same input.
    pub fn fingerprint(&self) -> Digest {
        Digest::of(&[self.ml_kem.as_slice(), &self.p384].concat())
    }

    /// The identifier both layers of an envelope use for these keys.
    pub fn key_id(&self) -> KeyId {
        KeyId::of(&self.fingerprint())
    }

    /// The uncompressed P-384 point.
    pub(crate) fn p384(&self) -> &[u8; P384_KEY_LEN] {
        &self.p384
    }

    /// Make a fresh shared secret and its ciphertext for the ML-KEM-1024 key.
    pub(crate) fn encapsulate(&self) -> Result<(Ciphertext<'static>, SharedSecret)> {
        let key = EncapsulationKey::new(&ML_KEM_1024, &self.ml_kem).or(Err(Error::PublicKey))?;
        Ok(key.encapsulate()?)
    }
}

/// Public ML-DSA-87 key of an admin.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SignerKey(Vec<u8>);

impl SignerKey {
    /// Read a file that holds exactly this key.
    ///
    /// # Errors
    /// Refuses any other content.
    pub fn from_pem(text: &[u8]) -> Result<Self> {
        match pem::decode(text, pem::PUBLIC_KEY)?.as_slice() {
            [only] => Self::from_der(only),
            _ => Err(Error::Pem),
        }
    }

    /// Read this key from an admin's `keys/<party>.pem`, where it follows the
    /// encryption keys. Ignores the content of those two public key blocks, even if
    /// they are no encryption keys: [`RecipientKey::from_party_pem`] checks it.
    ///
    /// # Errors
    /// Refuses other PEM, a file with fewer than three blocks, and a third block
    /// that is not this kind of key.
    pub fn from_party_pem(text: &[u8]) -> Result<Self> {
        match pem::decode(text, pem::PUBLIC_KEY)?.as_slice() {
            [_, _, signer] => Self::from_der(signer),
            _ => Err(Error::Pem),
        }
    }

    fn from_der(der: &[u8]) -> Result<Self> {
        raw_key(der, ML_DSA_87_ID, SIGNER_KEY_LEN).map(Self::from_raw)
    }

    /// Every string of the right length is a valid ML-DSA-87 public key
    /// (FIPS 204, algorithm 23), so there is nothing more to check.
    pub(crate) fn from_raw(raw: &[u8]) -> Self {
        Self(raw.to_vec())
    }

    /// Write the key as PEM.
    pub fn to_pem(&self) -> String {
        to_pem(ML_DSA_87_ID, &self.0)
    }

    /// SHA-512 of the raw key.
    pub fn fingerprint(&self) -> Digest {
        Digest::of(&self.0)
    }

    /// Whether `signature` is this key's ML-DSA-87 signature of `message`: pure
    /// mode, empty context.
    pub(crate) fn accepts(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ML_DSA_87, &self.0)
            .verify(message, signature)
            .is_ok()
    }
}

/// The public half of a P-384 key as an uncompressed point.
pub(crate) fn p384_public(private: &PrivateKey) -> Result<[u8; P384_KEY_LEN]> {
    let point: EcPublicKeyUncompressedBin<'_> = private.compute_public_key()?.as_be_bytes()?;
    point.as_ref().try_into().or(Err(Error::Crypto))
}

/// `SubjectPublicKeyInfo`: algorithm, then the raw key as a bit string that
/// starts with its count of unused bits, 0.
fn public_key_info(algorithm: &[u8], raw: &[u8]) -> Bytes {
    let key = der::write(der::BIT_STRING, &[&[0], raw]);
    der::write(der::SEQUENCE, &[algorithm, &key])
}

/// The raw key is the last field and has a fixed size. Take it, write the
/// structure again and compare.
fn raw_key<'a>(der: &'a [u8], algorithm: &[u8], len: usize) -> Result<&'a [u8]> {
    let start = der.len().checked_sub(len).ok_or(Error::PublicKey)?;
    let raw = der.get(start..).ok_or(Error::PublicKey)?;
    let canonical = same_bytes(&public_key_info(algorithm, raw), der);
    canonical.then_some(raw).ok_or(Error::PublicKey)
}

fn to_pem(algorithm: &[u8], raw: &[u8]) -> String {
    let text = pem::encode(pem::PUBLIC_KEY, &public_key_info(algorithm, raw));
    text.iter().copied().map(char::from).collect()
}
