//! The identity of one secrets directory.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::digest::{from_hex, write_hex};
use crate::error::{Error, Result};
use crate::random;

/// 128 random bits that `init` chooses once, written as 32 lowercase hexadecimal
/// characters. Not a secret.
///
/// An admin key may sign several repositories. The signed identity shows when
/// one was put in the place of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RepositoryId([u8; 16]);

impl RepositoryId {
    /// Make a new identity.
    ///
    /// # Errors
    /// Reports a failing random generator.
    pub fn generate() -> Result<Self> {
        Ok(Self(*random::bytes()?))
    }

    /// Read the text form.
    ///
    /// # Errors
    /// Refuses anything but 32 lowercase hexadecimal characters.
    pub fn parse(text: &str) -> Result<Self> {
        from_hex(text).map(Self).ok_or(Error::RepositoryId)
    }
}

impl fmt::Display for RepositoryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(&self.0, f)
    }
}

impl TryFrom<String> for RepositoryId {
    type Error = Error;
    fn try_from(text: String) -> Result<Self> {
        Self::parse(&text)
    }
}

impl From<RepositoryId> for String {
    fn from(id: RepositoryId) -> Self {
        id.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::RepositoryId;
    use crate::error::Error;

    const TEXT: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn text_round_trip() {
        let id = RepositoryId::parse(TEXT).unwrap();
        assert_eq!(id.0[..3], [0x00, 0x11, 0x22]);
        assert_eq!(id.to_string(), TEXT);
        assert_eq!(String::from(id), TEXT);
        for bad in [
            "",
            "0112233445566778899aabbccddeeff",
            &TEXT.to_uppercase(),
            &format!("{TEXT}00"),
            &TEXT.replace('0', "g"),
        ] {
            assert_eq!(RepositoryId::parse(bad), Err(Error::RepositoryId), "{bad}");
        }
    }

    #[test]
    fn generated_identities_differ() {
        let [a, b] = [0; 2].map(|_| RepositoryId::generate().unwrap());
        assert_ne!(a, b);
    }
}
