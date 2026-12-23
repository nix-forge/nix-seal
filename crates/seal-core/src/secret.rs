//! The type that holds secret values.

use zeroize::Zeroizing;

/// Largest secret value in bytes.
pub const MAX_SECRET: usize = 64 * 1024;

/// A secret value: plaintext, a password or a private key file.
///
/// The memory is wiped on drop. There is deliberately no way to print, copy,
/// compare or serialise it by accident.
///
/// ```
/// let secret = seal_core::Secret::new(b"hunter2".to_vec());
/// assert!(secret.matches(b"hunter2"));
/// ```
///
/// ```compile_fail,E0277
/// let secret = seal_core::Secret::new(b"hunter2".to_vec());
/// format!("{secret:?}"); // no Debug
/// ```
///
/// ```compile_fail,E0277
/// let secret = seal_core::Secret::new(b"hunter2".to_vec());
/// format!("{secret}"); // no Display
/// ```
///
/// ```compile_fail,E0599
/// let secret = seal_core::Secret::new(b"hunter2".to_vec());
/// let copy = secret.clone(); // no Clone
/// ```
///
/// ```compile_fail,E0369
/// let secret = seal_core::Secret::new(b"hunter2".to_vec());
/// assert!(secret == secret); // no PartialEq; use `matches`
/// ```
///
/// ```compile_fail,E0277
/// let secret = seal_core::Secret::new(b"hunter2".to_vec());
/// serde_json::to_vec(&secret).unwrap(); // no Serialize
/// ```
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Take ownership of a value. The caller must not have left copies behind,
    /// for example by growing the vector.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the value. `clippy.toml` bans this call; each use needs a reason.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the value has no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Compare in time that depends on the lengths only.
    pub fn matches(&self, other: &[u8]) -> bool {
        same_bytes(&self.0, other)
    }
}

/// Moves the buffer, so no second copy exists.
impl From<Zeroizing<Vec<u8>>> for Secret {
    fn from(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }
}

/// Constant-time equality for equal lengths. Used for all secret data, and for
/// public data where a second kind of comparison would only add a question.
pub(crate) fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    use super::Secret;

    #[test]
    fn matches_needs_equal_length_and_content() {
        let secret = Secret::new(b"value".to_vec());
        assert!(secret.matches(b"value"));
        assert!(!secret.matches(b"valuf"));
        assert!(!secret.matches(b"valu"));
        assert!(!secret.matches(b"value\0"));
        assert!(!secret.matches(b""));
    }

    #[test]
    fn length_is_public() {
        let secret = Secret::new(vec![0; 3]);
        assert_eq!(secret.len(), 3);
        assert!(!secret.is_empty());
        assert!(Secret::new(Vec::new()).is_empty());
    }
}
