//! The recovery code: 256 random bits that a person can write down.

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::random;
use crate::secret::Secret;

/// Crockford base32: no `i`, `l`, `o` or `u`.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// 32 bytes are 256 bits, which need 52 characters of 5 bits.
const CHARACTERS: usize = 52;
/// 13 groups of four characters with a dash between groups.
const TEXT_LEN: usize = 64;

/// Password of the recovery key: 13 groups of four lowercase Crockford base32
/// characters, for example `4tq0-...`.
pub struct RecoveryCode(Secret);

impl RecoveryCode {
    /// Make a new code.
    ///
    /// # Errors
    /// Reports a failing random generator.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_bytes(&*random::bytes()?))
    }

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        // Seven chunks of eight characters.
        let mut characters = Zeroizing::new(Vec::with_capacity(56));
        for chunk in bytes.chunks(5) {
            characters.extend_from_slice(encode(chunk).as_slice());
        }
        // The last chunk has two bytes, so four of its eight characters carry
        // no information.
        characters.truncate(CHARACTERS);
        Self(group(&characters))
    }

    /// Read a typed code. Ignores case, whitespace and dashes, and reads `o` as
    /// `0` and `i` or `l` as `1`.
    ///
    /// # Errors
    /// Refuses text that is not a code.
    pub fn parse(input: &Secret) -> Result<Self> {
        #[expect(clippy::disallowed_methods, reason = "normalises the typed code")]
        let typed = input.expose().iter();
        let mut characters = Zeroizing::new(Vec::with_capacity(CHARACTERS));
        for byte in typed.filter(|byte| !byte.is_ascii_whitespace() && **byte != b'-') {
            // Checked before pushing, so the buffer never grows.
            if characters.len() == CHARACTERS {
                return Err(Error::RecoveryCode);
            }
            characters.push(normalise(*byte)?);
        }
        // 52 characters hold 260 bits. The last four are always zero, which
        // leaves two possible final characters: 0 and 16.
        match characters.as_slice() {
            [.., b'0' | b'g'] if characters.len() == CHARACTERS => Ok(Self(group(&characters))),
            _ => Err(Error::RecoveryCode),
        }
    }

    /// The canonical text. Its bytes are the PBES2 password, so OpenSSL accepts
    /// the printed code as it is.
    pub fn as_password(&self) -> &Secret {
        &self.0
    }
}

fn normalise(byte: u8) -> Result<u8> {
    let character = match byte.to_ascii_lowercase() {
        b'o' => b'0',
        b'i' | b'l' => b'1',
        other => other,
    };
    if ALPHABET.contains(&character) {
        Ok(character)
    } else {
        Err(Error::RecoveryCode)
    }
}

/// Encode up to five bytes, the first one most significant, as eight characters.
fn encode(chunk: &[u8]) -> Zeroizing<[u8; 8]> {
    let mut block = Zeroizing::new([0; 8]);
    for (to, from) in block.iter_mut().skip(3).zip(chunk) {
        *to = *from;
    }
    let bits = Zeroizing::new(u64::from_be_bytes(*block));
    let mut out = Zeroizing::new([0; 8]);
    for (character, shift) in out.iter_mut().zip([35, 30, 25, 20, 15, 10, 5, 0]) {
        let [.., low] = bits.wrapping_shr(shift).to_be_bytes();
        *character = ALPHABET
            .get(usize::from(low & 0x1f))
            .copied()
            .unwrap_or(b'0');
    }
    out
}

fn group(characters: &[u8]) -> Secret {
    let mut text = Zeroizing::new(Vec::with_capacity(TEXT_LEN));
    for four in characters.chunks(4) {
        if !text.is_empty() {
            text.push(b'-');
        }
        text.extend_from_slice(four);
    }
    text.into()
}

#[cfg(test)]
#[expect(clippy::disallowed_methods, reason = "inspects test codes")]
mod tests {
    use super::{CHARACTERS, RecoveryCode, TEXT_LEN};
    use crate::error::Error;
    use crate::secret::Secret;

    fn text(code: &RecoveryCode) -> String {
        String::from_utf8(code.as_password().expose().to_vec()).unwrap()
    }

    fn parse(input: &str) -> Result<RecoveryCode, Error> {
        RecoveryCode::parse(&Secret::new(input.as_bytes().to_vec()))
    }

    #[test]
    fn known_answers() {
        let zero = RecoveryCode::from_bytes(&[0; 32]);
        assert_eq!(text(&zero), ["0000"; 13].join("-"));
        let ones = RecoveryCode::from_bytes(&[0xff; 32]);
        assert_eq!(text(&ones), ["zzzz"; 12].join("-") + "-zzzg");
        let count = RecoveryCode::from_bytes(&std::array::from_fn(|at| u8::try_from(at).unwrap()));
        assert_eq!(
            text(&count),
            "000g-40r4-0m30-e209-185g-r38e-1w81-24gk-2gah-c5rr-34d1-p70x-3rfg"
        );
    }

    #[test]
    fn generated_codes_are_canonical_and_differ() {
        let codes = [0; 2].map(|_| RecoveryCode::generate().unwrap());
        for code in &codes {
            let text = text(code);
            assert_eq!(text.len(), TEXT_LEN);
            assert_eq!(text.replace('-', "").len(), CHARACTERS);
            assert!(parse(&text).unwrap().as_password().matches(text.as_bytes()));
        }
        assert_ne!(text(&codes[0]), text(&codes[1]));
    }

    #[test]
    fn typed_codes_are_normalised() {
        let canonical = "0011-1abc-defg-hjkm-npqr-stvw-xyz0-1234-5678-9abc-defg-hjkm-npq0";
        let typed = [
            canonical.to_owned(),
            canonical.to_uppercase(),
            canonical.replace('-', ""),
            canonical.replace('-', " "),
            format!(" \t{canonical}\r\n"),
            canonical.replacen("0011-1", "oO-i-I-L", 1),
            canonical.replacen("0011-1", "0OlL1", 1),
        ];
        for input in typed {
            assert_eq!(text(&parse(&input).unwrap()), canonical, "{input}");
        }
    }

    #[test]
    fn other_text_is_refused() {
        let good = "0".repeat(CHARACTERS);
        let ends_with = |last| "0".repeat(CHARACTERS - 1) + last;
        let bad = [
            String::new(),
            ends_with(""),
            format!("{good}0"),
            good.replacen('0', "u", 1),
            good.replacen('0', "_", 1),
            good.replacen('0', "\u{e9}", 1),
            // Every final character other than 0 and g has bits that are not
            // part of the code.
            ends_with("1"),
            ends_with("z"),
        ];
        for input in bad {
            assert_eq!(parse(&input).err(), Some(Error::RecoveryCode), "{input}");
        }
        assert!(parse(&good).is_ok());
        assert!(parse(&ends_with("g")).is_ok());
    }
}
