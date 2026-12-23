//! PEM (RFC 7468) in the exact form OpenSSL writes: 64 columns, LF, padding.
//!
//! As with DER, the reader decodes loosely, writes the result again and
//! compares. The base64 conversion is not constant time. It runs once, on the
//! machine that owns the key file, which is also how OpenSSL treats PEM files.

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secret::same_bytes;

pub(crate) const PUBLIC_KEY: &str = "PUBLIC KEY";
pub(crate) const PRIVATE_KEY: &str = "PRIVATE KEY";
pub(crate) const ENCRYPTED_PRIVATE_KEY: &str = "ENCRYPTED PRIVATE KEY";

/// An admin's file holds two encryption keys and a signing key, never more.
const MAX_BLOCKS: usize = 3;

/// A buffer that may hold a private key.
pub(crate) type Bytes = Zeroizing<Vec<u8>>;

/// The first line of a block, which also tells what a file contains.
pub(crate) fn begin_line(label: &str) -> String {
    format!("-----BEGIN {label}-----\n")
}

fn end_line(label: &str) -> String {
    format!("-----END {label}-----\n")
}

/// Write one block.
pub(crate) fn encode(label: &str, der: &[u8]) -> Bytes {
    let (begin, end) = (begin_line(label), end_line(label));
    // 48 bytes become one line of 64 characters and a line feed. The size is
    // exact because growing would leave an unwiped copy of a private key.
    let full_lines = (der.len() / 48).saturating_mul(65);
    let last_line = match der.len() % 48 {
        0 => 0,
        rest => rest.div_ceil(3).saturating_mul(4).saturating_add(1),
    };
    let size = [begin.len(), full_lines, last_line, end.len()].iter().sum();
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(begin.as_bytes());
    for line in der.chunks(48) {
        for group in line.chunks(3) {
            out.extend_from_slice(&encode_group(group));
        }
        out.push(b'\n');
    }
    out.extend_from_slice(end.as_bytes());
    out
}

/// Read a file that holds one to three blocks with `label` and nothing else.
pub(crate) fn decode(text: &[u8], label: &str) -> Result<Vec<Bytes>> {
    let mut blocks = Vec::with_capacity(MAX_BLOCKS);
    let mut rest = text;
    while blocks.is_empty() || !rest.is_empty() {
        let block = decode_first(rest, label).ok_or(Error::Pem)?;
        let canonical = encode(label, &block);
        let (found, after) = rest.split_at_checked(canonical.len()).ok_or(Error::Pem)?;
        if blocks.len() == MAX_BLOCKS || !same_bytes(found, &canonical) {
            return Err(Error::Pem);
        }
        blocks.push(block);
        rest = after;
    }
    Ok(blocks)
}

/// Decode the first block. Padding counts as zero bits here and is cut off at
/// the end; the caller's comparison rejects it in any other place.
fn decode_first(text: &[u8], label: &str) -> Option<Bytes> {
    let body = text.strip_prefix(begin_line(label).as_bytes())?;
    let end = end_line(label);
    let body_len = body
        .windows(end.len())
        .position(|part| part == end.as_bytes())?;
    let mut out = Zeroizing::new(Vec::with_capacity(body_len));
    let mut padding = 0;
    for line in body.get(..body_len)?.split(|byte| *byte == b'\n') {
        for group in line.as_chunks::<4>().0 {
            padding = match group {
                [_, _, b'=', b'='] => 2,
                [_, _, _, b'='] => 1,
                _ => 0,
            };
            out.extend_from_slice(&decode_group(*group)?);
        }
    }
    let len = out.len().saturating_sub(padding);
    out.truncate(len);
    Some(out)
}

/// RFC 4648 section 4: three bytes are four 6-bit characters.
fn encode_group(group: &[u8]) -> [u8; 4] {
    match *group {
        [a, b, c] => [a >> 2, (a << 4) | (b >> 4), (b << 2) | (c >> 6), c].map(character),
        [a, b] => {
            let [first, second, third] = [a >> 2, (a << 4) | (b >> 4), b << 2].map(character);
            [first, second, third, b'=']
        }
        [a] => [character(a >> 2), character(a << 4), b'=', b'='],
        _ => [b'='; 4],
    }
}

fn decode_group(group: [u8; 4]) -> Option<[u8; 3]> {
    let [a, b, c, d] = group.map(value);
    let (a, b, c, d) = (a?, b?, c?, d?);
    Some([(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d])
}

/// The character for the low six bits of `bits`.
fn character(bits: u8) -> u8 {
    match bits & 0x3f {
        index @ 0..=25 => index.wrapping_add(b'A'),
        index @ 26..=51 => index.wrapping_sub(26).wrapping_add(b'a'),
        index @ 52..=61 => index.wrapping_sub(52).wrapping_add(b'0'),
        62 => b'+',
        _ => b'/',
    }
}

/// The inverse of [`character`]; padding reads as zero bits.
fn value(character: u8) -> Option<u8> {
    match character {
        b'A'..=b'Z' => Some(character.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(character.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(character.wrapping_sub(b'0').wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        b'=' => Some(0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{PRIVATE_KEY, PUBLIC_KEY, decode, encode, encode_group};
    use crate::error::Error;

    #[test]
    fn rfc_4648_vectors() {
        // Section 10, for inputs of up to three bytes.
        assert_eq!(&encode_group(b"f"), b"Zg==");
        assert_eq!(&encode_group(b"fo"), b"Zm8=");
        assert_eq!(&encode_group(b"foo"), b"Zm9v");
        assert_eq!(&encode_group(b"bar"), b"YmFy");
        assert_eq!(&encode_group(&[0xfb, 0xff, 0xfe]), b"+//+");
    }

    #[test]
    fn round_trip_without_reallocation() {
        let data: Vec<u8> = (0..=u8::MAX).collect();
        for len in 0..data.len() {
            let text = encode(PUBLIC_KEY, &data[..len]);
            assert_eq!(text.capacity(), text.len(), "{len}");
            assert!(
                text.split(|byte| *byte == b'\n')
                    .all(|line| line.len() <= 64)
            );
            let blocks = decode(&text, PUBLIC_KEY).unwrap();
            assert_eq!(blocks.len(), 1);
            assert_eq!(*blocks[0], data[..len]);
        }
    }

    #[test]
    fn one_to_three_blocks() {
        let contents: [&[u8]; 4] = [b"first", b"second", b"third", b"fourth"];
        let texts = contents.map(|content| encode(PUBLIC_KEY, content).to_vec());
        for count in 1..=3 {
            let blocks = decode(&texts[..count].concat(), PUBLIC_KEY).unwrap();
            assert!(
                blocks
                    .iter()
                    .map(|block| block.as_slice())
                    .eq(contents[..count].iter().copied())
            );
        }
        for bad in [vec![], texts.concat()] {
            assert_eq!(decode(&bad, PUBLIC_KEY), Err(Error::Pem));
        }
    }

    #[test]
    fn only_the_canonical_text_is_accepted() {
        let good = String::from_utf8(encode(PUBLIC_KEY, &[7; 50]).to_vec()).unwrap();
        let bad = [
            good.replace('\n', "\r\n"),
            good.trim_end().to_owned(),
            format!("{good}\n"),
            format!("\n{good}"),
            format!("{good}x"),
            good.replace("\n-----END", "\n\n-----END"),
            good.replace("BwcH", "BwcH\n"),
            good.replace("BwcH", "Bw=="),
            good.replace("Bwc=", "Bwd="),
            good.replace("Bwc=", "Bwc"),
            good.replace("Bwc=", "Bwc=="),
            good.replace("Bwc=", "Bwc*"),
            good.replace("END PUBLIC", "END PRIVATE"),
            good.replace("PUBLIC", "PRIVATE"),
        ];
        for text in bad {
            assert_ne!(text, good);
            assert_eq!(
                decode(text.as_bytes(), PUBLIC_KEY),
                Err(Error::Pem),
                "{text}"
            );
        }
        assert_eq!(decode(good.as_bytes(), PRIVATE_KEY), Err(Error::Pem));
        for end in 0..good.len() {
            assert_eq!(
                decode(&good.as_bytes()[..end], PUBLIC_KEY),
                Err(Error::Pem),
                "{end}"
            );
        }
    }
}
