//! Private keys: a recipient's ML-KEM-1024 and P-384 keys and an admin's
//! ML-DSA-87 key.
//!
//! An admin file holds all three, in that order; a target file holds only the
//! first two. So the encryption keys are the first two blocks of a file and the
//! signing key the last one, and the key type inside each block is checked.

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey};
use aws_lc_rs::encoding::{AsBigEndian, EcPrivateKeyBin};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024, SharedSecret};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};

use crate::error::{Error, Result};
use crate::keys::{KEM_PUBLIC_LEN, RecipientKey, SignerKey, p384_public};
use crate::pem::{self, Bytes};
use crate::pkcs8;
use crate::secret::{Secret, same_bytes};

/// Both private encryption keys of a target, an admin or the recovery key.
pub struct TargetIdentity {
    ml_kem: DecapsulationKey,
    p384: PrivateKey,
    recipient: RecipientKey,
}

impl TargetIdentity {
    /// Make new keys.
    ///
    /// # Errors
    /// Reports a failing random generator.
    pub fn generate() -> Result<Self> {
        let ml_kem = DecapsulationKey::generate(&ML_KEM_1024)?;
        let p384 = PrivateKey::generate(&ECDH_P384)?;
        Self::new(ml_kem.key_bytes()?.as_ref(), p384)
    }

    /// The public halves.
    pub fn recipient(&self) -> &RecipientKey {
        &self.recipient
    }

    /// Write the keys as unencrypted PEM.
    ///
    /// # Errors
    /// Reports a failure of the cryptographic library.
    pub fn to_pem(&self) -> Result<Secret> {
        let (ml_kem, p384) = self.to_der()?;
        let ml_kem = pem::encode(pem::PRIVATE_KEY, &ml_kem);
        let p384 = pem::encode(pem::PRIVATE_KEY, &p384);
        // `concat` allocates once, so it leaves no partial copy behind.
        Ok(Secret::new([ml_kem.as_slice(), &p384].concat()))
    }

    /// Read a target file or the encryption keys of an admin file. If there is a
    /// third private key block, its content is ignored.
    ///
    /// # Errors
    /// Refuses other PEM and first two blocks that are not these kinds of key.
    pub fn from_pem(text: &Secret) -> Result<Self> {
        let blocks = decode_plain(text)?;
        let (ml_kem, p384) = first_two(&blocks)?;
        Self::from_der(ml_kem, p384)
    }

    /// Write the keys as PEM, each encrypted with `password`.
    ///
    /// # Errors
    /// Refuses an empty password.
    pub fn to_encrypted_pem(&self, password: &Secret) -> Result<Vec<u8>> {
        let (ml_kem, p384) = self.to_der()?;
        Ok([encrypt(&ml_kem, password)?, encrypt(&p384, password)?].concat())
    }

    /// Read what [`Self::to_encrypted_pem`] wrote, alone or first in an admin
    /// file. The content of a third block is ignored.
    ///
    /// # Errors
    /// Gives [`Error::Decrypt`] for a wrong password and for a damaged block.
    pub fn from_encrypted_pem(text: &[u8], password: &Secret) -> Result<Self> {
        let blocks = pem::decode(text, pem::ENCRYPTED_PRIVATE_KEY)?;
        let (ml_kem, p384) = first_two(&blocks)?;
        let ml_kem = pkcs8::decrypt(ml_kem, password).ok_or(Error::Decrypt)?;
        let p384 = pkcs8::decrypt(p384, password).ok_or(Error::Decrypt)?;
        Self::from_der(&ml_kem, &p384).or(Err(Error::Decrypt))
    }

    fn to_der(&self) -> Result<(Bytes, Bytes)> {
        let scalar: EcPrivateKeyBin<'_> = self.p384.as_be_bytes()?;
        Ok((
            pkcs8::write_kem_key(self.ml_kem.key_bytes()?.as_ref()),
            pkcs8::write_p384_key(scalar.as_ref(), self.recipient.p384()),
        ))
    }

    fn from_der(ml_kem: &[u8], p384: &[u8]) -> Result<Self> {
        let ml_kem = pkcs8::read_kem_key(ml_kem).ok_or(Error::PrivateKey)?;
        let (scalar, point) = pkcs8::read_p384_key(p384).ok_or(Error::PrivateKey)?;
        // The library derives the public half from the private one.
        let key = PrivateKey::from_private_key(&ECDH_P384, scalar).or(Err(Error::PrivateKey))?;
        let identity = Self::new(ml_kem, key)?;
        let matching = same_bytes(identity.recipient.p384(), point);
        matching.then_some(identity).ok_or(Error::PrivateKey)
    }

    /// The raw ML-KEM key is `dk_pke || ek || H(ek) || z` (FIPS 203, algorithm 16), so
    /// the public half starts after 1536 bytes. Loading checks only the length.
    /// One exchange shows that both halves belong together; decapsulation also
    /// checks `H(ek)` (section 7.3).
    ///
    /// Two changes stay unnoticed, and both are harmless. A coefficient of the
    /// private vector may be written as itself plus q = 3329, which means the
    /// same number. And `z` may be any value: it only answers ciphertexts that
    /// were never valid. So a key does not have one single encoding.
    fn new(raw_ml_kem: &[u8], p384: PrivateKey) -> Result<Self> {
        let ml_kem = DecapsulationKey::new(&ML_KEM_1024, raw_ml_kem).or(Err(Error::PrivateKey))?;
        let end = KEM_PUBLIC_LEN.saturating_add(1536);
        let public = raw_ml_kem.get(1536..end).ok_or(Error::PrivateKey)?;
        let recipient =
            RecipientKey::from_raw(public, &p384_public(&p384)?).or(Err(Error::PrivateKey))?;
        let (ciphertext, sent) = recipient.encapsulate()?;
        let received = ml_kem.decapsulate(ciphertext).or(Err(Error::PrivateKey))?;
        if !same_bytes(sent.as_ref(), received.as_ref()) {
            return Err(Error::PrivateKey);
        }
        Ok(Self {
            ml_kem,
            p384,
            recipient,
        })
    }

    pub(crate) fn p384(&self) -> &PrivateKey {
        &self.p384
    }

    /// Recover a shared secret. A ciphertext made for another key gives an
    /// unrelated secret, not an error (FIPS 203 section 6.3).
    pub(crate) fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
        Ok(self.ml_kem.decapsulate(ciphertext.into())?)
    }
}

/// Private ML-DSA-87 key of an admin.
pub struct SigningIdentity {
    key: PqdsaKeyPair,
    signer: SignerKey,
}

impl SigningIdentity {
    /// Make a new key.
    ///
    /// # Errors
    /// Reports a failing random generator.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_key(PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)?))
    }

    /// The public half.
    pub fn signer(&self) -> &SignerKey {
        &self.signer
    }

    /// Write the key as unencrypted PEM.
    ///
    /// # Errors
    /// Reports a failure of the cryptographic library.
    pub fn to_pem(&self) -> Result<Secret> {
        Ok(pem::encode(pem::PRIVATE_KEY, self.key.to_pkcs8v1()?.as_ref()).into())
    }

    /// Read this key, alone or last in an admin file. If there is another
    /// private key block before it, its content is ignored.
    ///
    /// # Errors
    /// Refuses other PEM and a last block that is not this kind of key.
    pub fn from_pem(text: &Secret) -> Result<Self> {
        Self::from_der(last(&decode_plain(text)?)?)
    }

    /// Write the key as PEM encrypted with `password`.
    ///
    /// # Errors
    /// Refuses an empty password.
    pub fn to_encrypted_pem(&self, password: &Secret) -> Result<Vec<u8>> {
        encrypt(self.key.to_pkcs8v1()?.as_ref(), password)
    }

    /// Read what [`Self::to_encrypted_pem`] wrote, alone or last in an admin
    /// file. The content of a block before it is ignored.
    ///
    /// The encryption does not authenticate, and a damaged seed is still a
    /// valid key. Compare the fingerprint of [`Self::signer`] with the manifest.
    ///
    /// # Errors
    /// Gives [`Error::Decrypt`] for a wrong password and for a damaged block.
    pub fn from_encrypted_pem(text: &[u8], password: &Secret) -> Result<Self> {
        let blocks = pem::decode(text, pem::ENCRYPTED_PRIVATE_KEY)?;
        let der = pkcs8::decrypt(last(&blocks)?, password).ok_or(Error::Decrypt)?;
        Self::from_der(&der).or(Err(Error::Decrypt))
    }

    /// AWS-LC writes the 32-byte seed form (RFC 9881 section 6) and derives
    /// both halves from it. Only that exact form is accepted.
    ///
    /// Any seed is a valid key, so damage to the seed itself gives another key.
    /// Callers compare [`SignerKey::fingerprint`] with the manifest.
    fn from_der(der: &[u8]) -> Result<Self> {
        let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, der).or(Err(Error::PrivateKey))?;
        let canonical = key.to_pkcs8v1().or(Err(Error::PrivateKey))?;
        if !same_bytes(canonical.as_ref(), der) {
            return Err(Error::PrivateKey);
        }
        Ok(Self::from_key(key))
    }

    fn from_key(key: PqdsaKeyPair) -> Self {
        let signer = SignerKey::from_raw(key.public_key().as_ref());
        Self { key, signer }
    }

    /// Sign `message` in pure mode with an empty context. Signing is hedged:
    /// two signatures of one message differ.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut signature = vec![0; ML_DSA_87_SIGNING.signature_len()];
        self.key.sign(message, &mut signature)?;
        Ok(signature)
    }
}

/// Whether a private key file needs a password. Looks at the first line only.
pub fn is_encrypted_pem(text: &[u8]) -> bool {
    text.starts_with(pem::begin_line(pem::ENCRYPTED_PRIVATE_KEY).as_bytes())
}

fn decode_plain(text: &Secret) -> Result<Vec<Bytes>> {
    #[expect(clippy::disallowed_methods, reason = "parses a private key file")]
    pem::decode(text.expose(), pem::PRIVATE_KEY)
}

fn encrypt(der: &[u8], password: &Secret) -> Result<Vec<u8>> {
    let encrypted = pkcs8::encrypt(der, password)?;
    Ok(pem::encode(pem::ENCRYPTED_PRIVATE_KEY, &encrypted).to_vec())
}

fn first_two(blocks: &[Bytes]) -> Result<(&[u8], &[u8])> {
    match blocks {
        [first, second, ..] => Ok((first, second)),
        _ => Err(Error::Pem),
    }
}

fn last(blocks: &[Bytes]) -> Result<&[u8]> {
    blocks
        .last()
        .map(|block| block.as_slice())
        .ok_or(Error::Pem)
}

#[cfg(test)]
mod tests;
