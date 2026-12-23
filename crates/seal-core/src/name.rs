//! Validated names. A valid name is a safe relative path on Linux and macOS:
//! no empty, `.` or `..` segment, no upper case, no control characters.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

const MAX_NAME: usize = 128;

/// Name of a secret: segments separated by `/`, for example `mail/smtp`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretName(String);

/// Name of an admin or target: one segment, for example `desktop`, or two
/// joined by `@`, for example `alice@desktop`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PartyName(String);

impl SecretName {
    /// Validate a secret name.
    ///
    /// # Errors
    /// Refuses names that break the rules in `docs/design.md`.
    pub fn parse(text: &str) -> Result<Self> {
        // `a.cms/b` would need a directory where the envelope of `a` lies.
        let valid = text.len() <= MAX_NAME
            && text
                .split('/')
                .all(|segment| is_segment(segment) && segment.strip_suffix(".cms").is_none());
        valid
            .then(|| Self(text.to_owned()))
            .ok_or(Error::SecretName)
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Every directory above this name: `a/b/c` gives `a` and `a/b`.
    pub(crate) fn directories(&self) -> impl Iterator<Item = &str> {
        self.0
            .match_indices('/')
            .filter_map(|(end, _)| self.0.get(..end))
    }
}

impl PartyName {
    /// Validate an admin or target name.
    ///
    /// # Errors
    /// Refuses names that break the rules in `docs/design.md`.
    pub fn parse(text: &str) -> Result<Self> {
        let segments = match text.split_once('@') {
            Some((user, host)) => is_segment(user) && is_segment(host),
            None => is_segment(text),
        };
        let valid = text.len() <= MAX_NAME && segments;
        valid.then(|| Self(text.to_owned())).ok_or(Error::PartyName)
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `keys/recovery.pem` and `keys/recovery.key.pem` hold the recovery key.
    pub(crate) fn is_reserved(&self) -> bool {
        matches!(self.as_str(), "recovery" | "recovery.key")
    }
}

/// `[a-z0-9][a-z0-9._-]*`, not ending in `.`
fn is_segment(text: &str) -> bool {
    let allowed = |c: u8| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-');
    text.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && text.bytes().all(allowed)
        && !text.ends_with('.')
}

/// The text conversions are the same for both names.
macro_rules! text_conversions {
    ($name:ty) => {
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl TryFrom<String> for $name {
            type Error = Error;
            fn try_from(text: String) -> Result<Self> {
                Self::parse(&text)
            }
        }
        impl From<$name> for String {
            fn from(name: $name) -> Self {
                name.0
            }
        }
        /// Lets a map keyed by names be searched by text; both sort alike.
        impl std::borrow::Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }
    };
}

text_conversions!(SecretName);
text_conversions!(PartyName);

#[cfg(test)]
mod tests {
    use super::{PartyName, SecretName};
    use crate::error::Error;

    #[test]
    fn valid_names() {
        let longest = "a".repeat(128);
        for name in ["a", "0", "a-b_c.d", "a/b/c", "a..b", "a.cmsx", &longest] {
            assert_eq!(SecretName::parse(name).unwrap().as_str(), name);
        }
        for name in ["a", "host-1.lan", "alice@host", &longest] {
            assert_eq!(PartyName::parse(name).unwrap().to_string(), name);
        }
    }

    #[test]
    fn invalid_in_both() {
        let long = "a".repeat(129);
        let bad = [
            "", ".", "..", "/", "a/", "/a", "a//b", "../a", "a/..", "-a", "_a", ".a", "a.", "A",
            "a b", "a\n", "a\0", "é", "a\\b", "@", "@a", "a@", "a@b@c", "a@.b", "a.@b", &long,
        ];
        for name in bad {
            assert_eq!(SecretName::parse(name), Err(Error::SecretName), "{name:?}");
            assert_eq!(PartyName::parse(name), Err(Error::PartyName), "{name:?}");
        }
    }

    #[test]
    fn invalid_in_one() {
        for name in ["a@b", "a./b", "a/b.", "a.cms", "a.cms/b", "a/-b"] {
            assert_eq!(SecretName::parse(name), Err(Error::SecretName), "{name}");
        }
        assert_eq!(PartyName::parse("a/b"), Err(Error::PartyName));
    }

    #[test]
    fn directories_of_a_name() {
        let name = SecretName::parse("a/b/c").unwrap();
        assert_eq!(name.directories().collect::<Vec<_>>(), ["a", "a/b"]);
        assert_eq!(SecretName::parse("a").unwrap().directories().count(), 0);
    }

    #[test]
    fn reserved_names() {
        for (name, reserved) in [
            ("recovery", true),
            ("recovery.key", true),
            ("recovery2", false),
        ] {
            assert_eq!(PartyName::parse(name).unwrap().is_reserved(), reserved);
        }
    }
}
