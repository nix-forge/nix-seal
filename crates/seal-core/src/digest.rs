//! SHA-512, used for key fingerprints and envelope hashes.

use std::fmt;

use aws_lc_rs::digest::{SHA512, digest};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// A SHA-512 value, written as 128 lowercase hexadecimal characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest([u8; 64]);

impl Digest {
    /// Hash `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        let mut out = [0; 64];
        // The lengths are equal for every input: SHA-512 has 64 bytes.
        out.copy_from_slice(digest(&SHA512, bytes).as_ref());
        Self(out)
    }

    /// Read the text form.
    ///
    /// # Errors
    /// Refuses anything but 128 lowercase hexadecimal characters.
    pub fn parse(text: &str) -> Result<Self> {
        from_hex(text).map(Self).ok_or(Error::Digest)
    }

    /// The raw hash.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Read exactly `N` bytes from lowercase hexadecimal characters.
pub(crate) fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != N {
        return None;
    }
    let mut out = [0; N];
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        *byte = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(out)
}

fn nibble(character: u8) -> Option<u8> {
    match character {
        b'0'..=b'9' => Some(character.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(character.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

pub(crate) fn write_hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(&self.0, f)
    }
}

impl TryFrom<String> for Digest {
    type Error = Error;
    fn try_from(text: String) -> Result<Self> {
        Self::parse(&text)
    }
}

impl From<Digest> for String {
    fn from(digest: Digest) -> Self {
        digest.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::Digest;
    use crate::error::Error;

    /// FIPS 180-4 example: SHA-512 of `abc`.
    const ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                       2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    #[test]
    fn known_answer_and_round_trip() {
        let digest = Digest::of(b"abc");
        assert_eq!(digest.to_string(), ABC);
        assert_eq!(Digest::parse(ABC), Ok(digest));
        assert_eq!(digest.as_bytes()[..3], [0xdd, 0xaf, 0x35]);
    }

    #[test]
    fn refuses_other_text() {
        let bad = [
            String::new(),
            ABC.replacen('d', "", 1),
            format!("{ABC}0"),
            ABC.to_uppercase(),
            ABC.replace("dd", "+d"),
            ABC.replace("dd", "0x"),
            ABC.replace("dd", " d"),
            ABC.replace("dd", "é"),
            ABC.replace('d', "g"),
        ];
        for text in bad {
            assert_eq!(Digest::parse(&text), Err(Error::Digest), "{text}");
        }
    }
}
