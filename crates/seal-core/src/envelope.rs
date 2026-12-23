//! One secret, encrypted to several recipients in two layers. A reader needs
//! both private keys of its [`TargetIdentity`], so a value stays secret while
//! either ML-KEM-1024 or P-384 holds.
//!
//! ```text
//! file  = AuthEnvelopedData for ML-KEM-1024 (kem.rs), whose content is
//! inner = AuthEnvelopedData for P-384 (agreement.rs), whose content is the value
//! ```
//!
//! Each layer is ordinary CMS with its own random content key, and nothing but
//! the key ID and the secret name is common to both. There is no key combiner to
//! analyse, and OpenSSL opens the layers one after the other. ML-KEM is outside,
//! so that a quantum computer does not even see the ephemeral P-384 keys.
//!
//! Anyone can encrypt to a public key, so an envelope alone does not say who
//! made it. The signed manifest does, by listing the hash of the whole file.

mod agreement;
mod kem;
mod layer;

use crate::error::{Error, Result};
use crate::identity::TargetIdentity;
use crate::keys::{KeyId, RecipientKey};
use crate::name::SecretName;
use crate::secret::{MAX_SECRET, Secret};
use agreement::AgreementEntry;
use kem::KemEntry;
use layer::Layer;

/// Most recipients one envelope can have.
pub const MAX_RECIPIENTS: usize = 32;
/// No envelope is larger than this.
pub const MAX_ENVELOPE: usize = 192 * 1024;

/// A parsed envelope. Holds public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    outer: Layer<KemEntry>,
    key_ids: Vec<KeyId>,
}

/// Encrypt `plaintext` so that every recipient can open it under `name`.
///
/// # Errors
/// Refuses a value above [`MAX_SECRET`], no or more than [`MAX_RECIPIENTS`]
/// recipients, and duplicate recipients.
pub fn seal(name: &SecretName, plaintext: &Secret, keys: &[RecipientKey]) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_SECRET {
        return Err(Error::SecretTooLarge);
    }
    if !(1..=MAX_RECIPIENTS).contains(&keys.len()) {
        return Err(Error::RecipientCount);
    }
    #[expect(clippy::disallowed_methods, reason = "the value is encrypted here")]
    let inner = Layer::<AgreementEntry>::seal(name, plaintext.expose(), keys)?;
    let outer = Layer::<KemEntry>::seal(name, &inner.write(), keys)?;
    Ok(outer.write().to_vec())
}

impl Envelope {
    /// Read an envelope without decrypting it. The inner layer is still
    /// encrypted; [`Self::open`] checks it.
    ///
    /// # Errors
    /// Refuses everything that [`seal`] would not have written.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Envelope);
        }
        let outer = Layer::parse(bytes).ok_or(Error::Envelope)?;
        let key_ids = outer.key_ids().collect();
        Ok(Self { outer, key_ids })
    }

    /// The secret name the envelope was made for.
    pub fn name(&self) -> &SecretName {
        self.outer.name()
    }

    /// The recipients, in ascending order.
    pub fn key_ids(&self) -> &[KeyId] {
        &self.key_ids
    }

    /// Decrypt the value.
    ///
    /// # Errors
    /// Refuses another name, an identity that is not a recipient, damage, and an
    /// inner layer that is missing or made for other recipients.
    pub fn open(&self, name: &SecretName, identity: &TargetIdentity) -> Result<Secret> {
        let inner = self.outer.open(name, identity)?;
        let inner = Layer::<AgreementEntry>::parse(&inner).ok_or(Error::EnvelopeDamaged)?;
        if !inner.key_ids().eq(self.outer.key_ids()) {
            return Err(Error::EnvelopeDamaged);
        }
        let value = inner.open(name, identity).or(Err(Error::EnvelopeDamaged))?;
        if value.len() > MAX_SECRET {
            return Err(Error::EnvelopeDamaged);
        }
        Ok(value.into())
    }
}

#[cfg(test)]
mod tests;
