//! The DER subset (X.690) our formats need: one writer and one field reader.
//!
//! The reader is lenient on purpose. Every caller writes the fields it read
//! again and requires the input's exact bytes, which rejects long-form lengths,
//! wrong constants, trailing data and every other alternative encoding at once.

use zeroize::Zeroizing;

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
/// `[0] IMPLICIT` on a primitive type.
pub(crate) const CONTEXT_0: u8 = 0x80;
/// `[0] EXPLICIT`, or `[0] IMPLICIT` on a constructed type.
pub(crate) const CONTEXT_0_CONSTRUCTED: u8 = 0xa0;
/// `[1]`, like [`CONTEXT_0_CONSTRUCTED`].
pub(crate) const CONTEXT_1_CONSTRUCTED: u8 = 0xa1;
/// `[4] IMPLICIT` on a constructed type.
pub(crate) const CONTEXT_4_CONSTRUCTED: u8 = 0xa4;

/// `INTEGER 0`, the version of most structures we use.
pub(crate) const VERSION_0: &[u8] = &[0x02, 1, 0];

/// Write one element whose content is `parts` in order.
///
/// The content may be a private key, so the buffer is wiped on drop and is
/// allocated at its final size: growing would leave an unwiped copy behind.
pub(crate) fn write(tag: u8, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let content = parts.iter().map(|part| part.len()).sum();
    let length = length(content);
    let size = content.saturating_add(length.len()).saturating_add(1);
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.push(tag);
    out.extend_from_slice(&length);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// X.690 section 10.1: the definite form with the fewest octets. Below 128 the
/// length itself, otherwise `0x80 + n` followed by `n` big-endian octets.
fn length(content: usize) -> Vec<u8> {
    let octets: Vec<u8> = content
        .to_be_bytes()
        .into_iter()
        .skip_while(|octet| *octet == 0)
        .collect();
    match octets.as_slice() {
        [] => vec![0],
        [short @ ..=0x7f] => vec![*short],
        long => {
            let first = long
                .iter()
                .fold(0x80_u8, |count, _| count.saturating_add(1));
            [&[first], long].concat()
        }
    }
}

/// Take the content of the next element, which must have `tag`. Lengths above
/// three octets (16 MiB) are refused; no format here comes near that.
pub(crate) fn read<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (found, after_tag) = input.split_first()?;
    let (length, after_length) = match after_tag {
        [short @ ..=0x7f, rest @ ..] => ([0, 0, 0, *short], rest),
        [0x81, a, rest @ ..] => ([0, 0, 0, *a], rest),
        [0x82, a, b, rest @ ..] => ([0, 0, *a, *b], rest),
        [0x83, a, b, c, rest @ ..] => ([0, *a, *b, *c], rest),
        _ => return None,
    };
    let length = usize::try_from(u32::from_be_bytes(length)).ok()?;
    let (content, rest) = after_length.split_at_checked(length)?;
    if *found != tag {
        return None;
    }
    *input = rest;
    Some(content)
}

#[cfg(test)]
mod tests {
    use super::{OCTET_STRING, SEQUENCE, length, read, write};

    #[test]
    fn length_uses_the_fewest_octets() {
        let cases: [(usize, &[u8]); 10] = [
            (0, &[0]),
            (1, &[1]),
            (127, &[0x7f]),
            (128, &[0x81, 0x80]),
            (255, &[0x81, 0xff]),
            (256, &[0x82, 1, 0]),
            (65535, &[0x82, 0xff, 0xff]),
            (65536, &[0x83, 1, 0, 0]),
            (0x00ff_ffff, &[0x83, 0xff, 0xff, 0xff]),
            (0x0100_0000, &[0x84, 1, 0, 0, 0]),
        ];
        for (content, expected) in cases {
            assert_eq!(length(content), expected, "{content}");
        }
    }

    #[test]
    fn write_then_read() {
        for size in [0, 1, 127, 128, 255, 256, 65535, 65536] {
            let content = vec![7; size];
            let element = write(OCTET_STRING, &[&content, b"end"]);
            assert_eq!(element.capacity(), element.len());
            let input = [element.as_slice(), b"rest"].concat();
            let mut rest = input.as_slice();
            let found = read(&mut rest, OCTET_STRING).unwrap();
            assert_eq!(found, [content.as_slice(), b"end"].concat());
            assert_eq!(rest, b"rest");
        }
    }

    #[test]
    fn read_refuses_bad_elements_and_keeps_the_input() {
        let bad: [&[u8]; 9] = [
            &[],
            &[0x30],
            &[0x30, 1],
            &[0x30, 0x80],
            &[0x30, 0x81],
            &[0x30, 0x82, 0],
            &[0x30, 0x83, 0, 0],
            &[0x30, 0x84, 0, 0, 0, 0],
            &[0x04, 0],
        ];
        for bytes in bad {
            let mut input = bytes;
            assert_eq!(read(&mut input, SEQUENCE), None, "{bytes:?}");
            assert_eq!(input, bytes);
        }
    }
}
