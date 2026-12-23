//! Envelope, manifest, keys and templates for nix-seal.
//!
//! This crate performs no input or output. See `docs/design.md`.
//!
//! Suggested reading order: [`Secret`], `der`, `pem`, `pkcs8`, `keys`,
//! `identity`, `envelope`, `manifest`. Every format follows one rule: read the
//! variable fields, write the result again, and accept only identical bytes.

mod der;
mod digest;
mod envelope;
mod error;
mod identity;
mod keys;
mod manifest;
mod name;
mod pem;
mod pkcs8;
mod random;
mod recovery;
mod repository;
mod secret;
mod template;

pub use digest::Digest;
pub use envelope::{Envelope, MAX_ENVELOPE, MAX_RECIPIENTS, seal};
pub use error::{Error, Result};
pub use identity::{SigningIdentity, TargetIdentity, is_encrypted_pem};
pub use keys::{KeyId, RecipientKey, SignerKey};
pub use manifest::{Admin, MAX_MANIFEST, Manifest, Recovery, SecretEntry};
pub use name::{PartyName, SecretName};
pub use random::{random_hex, random_text};
pub use recovery::RecoveryCode;
pub use repository::RepositoryId;
pub use secret::{MAX_SECRET, Secret};
pub use template::{MAX_RENDERED, Template};
