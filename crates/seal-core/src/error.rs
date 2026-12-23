//! The one error type. A message may name a secret or a party, never a value.

use std::fmt;

use crate::name::{PartyName, SecretName};

/// Result with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Why an operation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The cryptographic library reported a failure, for example no entropy.
    Crypto,
    /// Text is not 128 lowercase hexadecimal characters.
    Digest,
    /// Text is not 32 lowercase hexadecimal characters.
    RepositoryId,
    /// Text is not a valid secret name.
    SecretName,
    /// Text is not a valid admin or target name.
    PartyName,
    /// Text is not a recovery code.
    RecoveryCode,
    /// A requested random text length is out of range.
    RandomLength,
    /// The file does not hold the expected PEM blocks in canonical form.
    Pem,
    /// A PEM block is not a valid public key of the expected type.
    PublicKey,
    /// A PEM block is not a valid private key of the expected type.
    PrivateKey,
    /// A private key cannot be encrypted with an empty password.
    EmptyPassword,
    /// An encrypted private key could not be opened.
    Decrypt,
    /// A secret is larger than [`crate::MAX_SECRET`].
    SecretTooLarge,
    /// An envelope needs 1 to [`crate::MAX_RECIPIENTS`] recipients.
    RecipientCount,
    /// The same recipient was given twice.
    DuplicateRecipient,
    /// The bytes are not an envelope in this suite's canonical encoding.
    Envelope,
    /// The envelope was made for another secret name.
    WrongName,
    /// The envelope is not encrypted to this identity.
    NotARecipient,
    /// The envelope is damaged.
    EnvelopeDamaged,
    /// The manifest is larger than [`crate::MAX_MANIFEST`].
    ManifestTooLarge,
    /// No trusted key made this manifest signature.
    ManifestSignature,
    /// The manifest is not the JSON document this version understands.
    ManifestSyntax {
        /// Line reported by the JSON parser.
        line: usize,
        /// Column reported by the JSON parser.
        column: usize,
    },
    /// The manifest names another format or suite.
    ManifestSuite,
    /// The manifest is not in canonical form.
    ManifestEncoding,
    /// The manifest's serial number is zero, or cannot be increased.
    Serial,
    /// The manifest lists no admin.
    NoAdmin,
    /// `recovery` names the recovery key and cannot name a party.
    ReservedName(PartyName),
    /// An admin name contains `@`, which is only for targets.
    AdminName(PartyName),
    /// An admin and a target share a name.
    SharedName(PartyName),
    /// Two parties, or two uses, share one key.
    SharedKey,
    /// One secret name is a directory of another.
    NameConflict(SecretName),
    /// A secret is granted to a target that does not exist.
    UnknownTarget(SecretName, PartyName),
    /// A secret has more recipients than an envelope can hold.
    TooManyReaders(SecretName),
    /// A secret's date is not a real `YYYY-MM-DD` date.
    Date(SecretName),
    /// A secret's rotation reason is empty, too long or not printable.
    RotateReason(SecretName),
    /// The manifest has no such secret.
    UnknownSecret(SecretName),
    /// A template placeholder is not closed or holds an invalid name.
    Placeholder,
    /// No value was supplied for a template placeholder.
    MissingValue(SecretName),
    /// A rendered template is larger than [`crate::MAX_RENDERED`].
    TemplateTooLarge,
}

impl fmt::Display for Error {
    #[expect(clippy::too_many_lines, reason = "one arm for each variant")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto => f.write_str("the cryptographic library reported a failure"),
            Self::Digest => {
                f.write_str("a fingerprint must be 128 lowercase hexadecimal characters")
            }
            Self::RepositoryId => {
                f.write_str("a repository identity must be 32 lowercase hexadecimal characters")
            }
            Self::SecretName => f.write_str(
                "invalid secret name; use a-z, 0-9, '.', '_', '-' in segments separated by '/'",
            ),
            Self::PartyName => {
                f.write_str("invalid admin or target name; use a-z, 0-9, '.', '_', '-'")
            }
            Self::RecoveryCode => {
                f.write_str("this is not a recovery code; check for typing errors")
            }
            Self::RandomLength => f.write_str("a generated value must have 16 to 1024 characters"),
            Self::Pem => f.write_str("the file does not hold the expected PEM blocks"),
            Self::PublicKey => f.write_str("the public key is damaged or of the wrong type"),
            Self::PrivateKey => f.write_str("the private key is damaged or of the wrong type"),
            Self::EmptyPassword => f.write_str("the password is empty"),
            Self::Decrypt => f.write_str("wrong password or damaged file"),
            Self::SecretTooLarge => f.write_str("a secret may hold at most 64 KiB"),
            Self::RecipientCount => f.write_str("an envelope needs 1 to 32 recipients"),
            Self::DuplicateRecipient => f.write_str("the same recipient was given twice"),
            Self::Envelope => f.write_str("the file is not a valid envelope"),
            Self::WrongName => f.write_str("the envelope belongs to another secret name"),
            Self::NotARecipient => f.write_str("the envelope is not encrypted to this key"),
            Self::EnvelopeDamaged => f.write_str("the envelope is damaged"),
            Self::ManifestTooLarge => f.write_str("the manifest is larger than 4 MiB"),
            Self::ManifestSignature => f.write_str("the manifest is not signed by a trusted admin"),
            Self::ManifestSyntax { line, column } => {
                write!(
                    f,
                    "the manifest is not valid at line {line}, column {column}"
                )
            }
            Self::ManifestSuite => f.write_str("the manifest uses an unknown format or suite"),
            Self::ManifestEncoding => f.write_str("the manifest is not in canonical form"),
            Self::Serial => f.write_str("the serial number of the manifest is out of range"),
            Self::NoAdmin => f.write_str("the manifest needs at least one admin"),
            Self::ReservedName(name) => write!(f, "the name {name} is reserved"),
            Self::AdminName(name) => write!(f, "the admin name {name} may not contain '@'"),
            Self::SharedName(name) => write!(f, "{name} names both an admin and a target"),
            Self::SharedKey => f.write_str("two parties in the manifest have the same key"),
            Self::NameConflict(name) => {
                write!(
                    f,
                    "secret {name} lies below another secret; rename one of them"
                )
            }
            Self::UnknownTarget(secret, target) => {
                write!(f, "secret {secret} is granted to unknown target {target}")
            }
            Self::TooManyReaders(name) => write!(f, "secret {name} has more than 32 recipients"),
            Self::Date(name) => write!(f, "secret {name} has an invalid date; use YYYY-MM-DD"),
            Self::RotateReason(name) => write!(
                f,
                "the rotation reason of secret {name} must be 1 to 200 printable ASCII characters"
            ),
            Self::UnknownSecret(name) => write!(f, "the manifest has no secret named {name}"),
            Self::Placeholder => {
                f.write_str("the template has an invalid placeholder; write {{nix-seal:NAME}}")
            }
            Self::MissingValue(name) => write!(f, "the template needs secret {name}"),
            Self::TemplateTooLarge => f.write_str("the rendered template is larger than 1 MiB"),
        }
    }
}

impl std::error::Error for Error {}

/// `aws-lc-rs` errors carry no detail; callers that know more replace this.
impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self::Crypto
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Error;
    use crate::name::{PartyName, SecretName};

    #[test]
    fn messages_are_distinct_and_name_the_subject() {
        let secret = || SecretName::parse("the-secret").unwrap();
        let party = || PartyName::parse("the-party").unwrap();
        let named = [
            Error::ReservedName(party()),
            Error::AdminName(party()),
            Error::SharedName(party()),
            Error::NameConflict(secret()),
            Error::UnknownTarget(secret(), party()),
            Error::TooManyReaders(secret()),
            Error::Date(secret()),
            Error::RotateReason(secret()),
            Error::UnknownSecret(secret()),
            Error::MissingValue(secret()),
        ];
        for error in &named {
            let text = error.to_string();
            assert!(text.contains("the-secret") || text.contains("the-party"));
        }
        let fixed = [
            Error::Crypto,
            Error::Digest,
            Error::RepositoryId,
            Error::SecretName,
            Error::PartyName,
            Error::RecoveryCode,
            Error::RandomLength,
            Error::Pem,
            Error::PublicKey,
            Error::PrivateKey,
            Error::EmptyPassword,
            Error::Decrypt,
            Error::SecretTooLarge,
            Error::RecipientCount,
            Error::DuplicateRecipient,
            Error::Envelope,
            Error::WrongName,
            Error::NotARecipient,
            Error::EnvelopeDamaged,
            Error::ManifestTooLarge,
            Error::ManifestSignature,
            Error::ManifestSyntax { line: 1, column: 2 },
            Error::ManifestSuite,
            Error::ManifestEncoding,
            Error::NoAdmin,
            Error::Serial,
            Error::SharedKey,
            Error::Placeholder,
            Error::TemplateTooLarge,
        ];
        let texts: BTreeSet<String> = named.iter().chain(&fixed).map(Error::to_string).collect();
        assert_eq!(texts.len(), named.len() + fixed.len());
        assert_eq!(
            Error::Placeholder.to_string(),
            "the template has an invalid placeholder; write {{nix-seal:NAME}}"
        );
    }
}
