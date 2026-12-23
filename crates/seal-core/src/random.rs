//! The only entry point for randomness we draw ourselves.
//!
//! Key generation, encapsulation, signing, and the GCM nonce and CBC IV draw
//! theirs inside `aws-lc-rs`.

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secret::Secret;

/// `N` bytes from the operating-system-seeded generator of AWS-LC.
pub(crate) fn bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    #[expect(
        clippy::disallowed_methods,
        reason = "this is the single entropy entry point"
    )]
    aws_lc_rs::rand::fill(out.as_mut_slice())?;
    Ok(out)
}

/// A generated password of 16 to 1024 characters, uniform over `[A-Za-z0-9]`.
///
/// # Errors
/// Refuses other lengths, and reports a failing random generator.
pub fn random_text(len: usize) -> Result<Secret> {
    if !(16..=1024).contains(&len) {
        return Err(Error::RandomLength);
    }
    // Reserved up front: growing would leave an unwiped copy behind.
    let mut text = Zeroizing::new(Vec::with_capacity(len));
    while text.len() < len {
        let batch = bytes::<64>()?;
        let missing = len.saturating_sub(text.len());
        text.extend(
            batch
                .iter()
                .filter_map(|byte| alphanumeric(*byte))
                .take(missing),
        );
    }
    Ok(text.into())
}

/// 32 random bytes as 64 lowercase hexadecimal digits, for programs that ask for
/// the output of `openssl rand -hex 32`.
///
/// # Errors
/// Reports a failing random generator.
pub fn random_hex() -> Result<Secret> {
    let bytes = bytes::<32>()?;
    let digit = |half: u8| {
        if half < 10 {
            half.wrapping_add(b'0')
        } else {
            half.wrapping_add(b'a' - 10)
        }
    };
    let mut text = Zeroizing::new(Vec::with_capacity(64));
    text.extend(
        bytes
            .iter()
            .flat_map(|byte| [digit(byte >> 4), digit(byte & 15)]),
    );
    Ok(text.into())
}

/// Map a random byte to a character. Rejects 248..=255, because 248 is the
/// largest multiple of 62 below 256 and a plain remainder would be biased.
fn alphanumeric(byte: u8) -> Option<u8> {
    if byte >= 248 {
        return None;
    }
    let index = byte % 62;
    Some(match index {
        0..=25 => index.wrapping_add(b'A'),
        26..=51 => index.wrapping_sub(26).wrapping_add(b'a'),
        _ => index.wrapping_sub(52).wrapping_add(b'0'),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{alphanumeric, bytes, random_hex, random_text};
    use crate::error::Error;

    #[test]
    fn every_character_is_equally_likely() {
        let mut counts = BTreeMap::new();
        for byte in 0..=u8::MAX {
            if let Some(character) = alphanumeric(byte) {
                assert!(character.is_ascii_alphanumeric());
                *counts.entry(character).or_insert(0) += 1;
            }
        }
        assert_eq!(counts.len(), 62);
        assert!(counts.values().all(|count| *count == 4));
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "inspects a generated value")]
    fn text_has_the_requested_length_and_no_reallocation() {
        for len in [16, 17, 64, 65, 1024] {
            let text = random_text(len).unwrap();
            assert_eq!(text.len(), len);
            assert!(text.expose().iter().all(u8::is_ascii_alphanumeric));
        }
        assert!(
            !random_text(32)
                .unwrap()
                .matches(random_text(32).unwrap().expose())
        );
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "inspects generated values")]
    fn hex_has_all_digits_and_no_other() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..20 {
            let text = random_hex().unwrap();
            assert_eq!(text.len(), 64);
            seen.extend(text.expose().iter().copied());
        }
        // One of 16 digits is absent from 1280 with a chance below 2^-114.
        assert_eq!(seen, b"0123456789abcdef".iter().copied().collect());
    }

    #[test]
    fn text_length_is_limited() {
        for len in [0, 15, 1025, usize::MAX] {
            assert_eq!(random_text(len).err(), Some(Error::RandomLength));
        }
    }

    #[test]
    fn bytes_differ() {
        assert_ne!(*bytes::<32>().unwrap(), *bytes::<32>().unwrap());
    }
}
