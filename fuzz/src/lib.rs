//! Shared by the fuzz targets.
//!
//! Run one with `cargo fuzz run envelope --sanitizer none`. Random bytes almost
//! never form a valid file, so most targets also apply the input as edits to a
//! valid one. This keeps them useful without a stored corpus.

/// Read `data` as records of a 16-bit position and a byte, and XOR each byte
/// into a copy of `valid`.
pub fn edit(valid: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = valid.to_vec();
    for [high, low, bits] in data.as_chunks::<3>().0 {
        let at = usize::from(u16::from_be_bytes([*high, *low])) % out.len();
        out[at] ^= bits;
    }
    out
}
