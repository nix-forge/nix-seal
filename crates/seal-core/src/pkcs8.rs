//! Private key containers: PKCS#8 for ML-KEM-1024 and P-384, and their
//! password-encrypted form.
//!
//! One fixed profile (RFC 8018): PBES2 with PBKDF2-HMAC-SHA-512, 600,000
//! rounds and AES-256-CBC, which OpenSSL can read and write. CBC does not
//! authenticate. That is enough here: the caller parses the result as a key and
//! checks its public half, and design.md requires a comparison with the
//! signed manifest.

use std::num::NonZeroU32;

use aws_lc_rs::cipher::{
    AES_256, DecryptionContext, EncryptingKey, PaddedBlockDecryptingKey, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA512};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::{ML_KEM_1024_ID, P384_ID, P384_KEY_LEN};
use crate::pem::Bytes;
use crate::secret::{Secret, same_bytes};
use crate::{der, random};

/// Size of an ML-KEM-1024 decapsulation key (FIPS 203, table 3).
pub(crate) const KEM_KEY_LEN: usize = 3168;

/// Size of a P-384 private key, a number below the order of the curve.
pub(crate) const P384_SCALAR_LEN: usize = 48;

/// Slows guessing of a human passphrase. Recovery codes hold 256 random bits and
/// would be safe with one round.
const ROUNDS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
/// `INTEGER 600000`.
const ROUNDS_DER: &[u8] = &[0x02, 3, 0x09, 0x27, 0xc0];

/// OID 1.2.840.113549.1.5.13, id-PBES2.
const PBES2: &[u8] = &[
    0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d,
];
/// OID 1.2.840.113549.1.5.12, id-PBKDF2.
const PBKDF2: &[u8] = &[
    0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c,
];
/// `AlgorithmIdentifier` of hmacWithSHA512, OID 1.2.840.113549.2.11, with NULL
/// parameters (RFC 8018 appendix B.1.2).
const HMAC_SHA512: &[u8] = &[
    0x30, 0x0c, 0x06, 8, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b, 0x05, 0,
];
/// OID 2.16.840.1.101.3.4.1.42, aes256-CBC-PAD.
const AES_256_CBC: &[u8] = &[
    0x06, 9, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a,
];

/// `INTEGER 1`, the version of an `ECPrivateKey`.
const VERSION_1: &[u8] = &[0x02, 1, 1];

const BLOCK: usize = 16;

/// `OneAsymmetricKey` with the `expandedKey` choice (RFC 9935 section 6): the
/// raw key in an octet string, inside the `privateKey` octet string.
pub(crate) fn write_kem_key(raw: &[u8]) -> Bytes {
    let expanded = der::write(der::OCTET_STRING, &[raw]);
    let private_key = der::write(der::OCTET_STRING, &[&expanded]);
    der::write(
        der::SEQUENCE,
        &[der::VERSION_0, ML_KEM_1024_ID, &private_key],
    )
}

/// The raw key is the last field and has a fixed size. Take it, write the
/// structure again and compare.
pub(crate) fn read_kem_key(der: &[u8]) -> Option<&[u8]> {
    let raw = der.get(der.len().checked_sub(KEM_KEY_LEN)?..)?;
    same_bytes(&write_kem_key(raw), der).then_some(raw)
}

/// `OneAsymmetricKey` with an `ECPrivateKey` (RFC 5915 section 3): version 1, the
/// private key, and the public key, which is optional there and required here.
/// Its `parameters` are left out, because the algorithm names the curve. OpenSSL
/// writes the same.
pub(crate) fn write_p384_key(scalar: &[u8], point: &[u8]) -> Bytes {
    let scalar = der::write(der::OCTET_STRING, &[scalar]);
    let point = der::write(der::BIT_STRING, &[&[0], point]);
    let point = der::write(der::CONTEXT_1_CONSTRUCTED, &[&point]);
    let key = der::write(der::SEQUENCE, &[VERSION_1, &scalar, &point]);
    let private_key = der::write(der::OCTET_STRING, &[&key]);
    der::write(der::SEQUENCE, &[der::VERSION_0, P384_ID, &private_key])
}

/// Give the private key and the public point, unchecked. Both have a fixed size,
/// and the point is the last field. Take them, write the structure again and
/// compare.
pub(crate) fn read_p384_key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (rest, point) = der.split_at_checked(der.len().checked_sub(P384_KEY_LEN)?)?;
    // Before the point: tag, length and unused bits of the bit string, and the
    // tag and length around it.
    let rest = rest.get(..rest.len().checked_sub(5)?)?;
    let scalar = rest.get(rest.len().checked_sub(P384_SCALAR_LEN)?..)?;
    same_bytes(&write_p384_key(scalar, point), der).then_some((scalar, point))
}

/// Encrypt a PKCS#8 structure into an `EncryptedPrivateKeyInfo`.
pub(crate) fn encrypt(private_key: &[u8], password: &Secret) -> Result<Bytes> {
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    let salt = *random::bytes::<16>()?;
    let mut data = pad(private_key);
    let key = UnboundCipherKey::new(&AES_256, derive_key(password, &salt).as_slice())?;
    let context = EncryptingKey::cbc(key)?.encrypt(&mut data)?;
    let iv: &[u8] = (&context).try_into()?;
    Ok(write_encrypted(&salt, iv, &data))
}

/// The inverse of [`encrypt`]. Gives `None` for a wrong password and for any
/// damage, without telling which: CBC often cannot distinguish them.
pub(crate) fn decrypt(der: &[u8], password: &Secret) -> Option<Bytes> {
    let (salt, iv, data) = read_encrypted(der)?;
    if !same_bytes(&write_encrypted(&salt, &iv, data), der) {
        return None;
    }
    let mut data = Zeroizing::new(data.to_vec());
    let key = UnboundCipherKey::new(&AES_256, derive_key(password, &salt).as_slice()).ok()?;
    let context = DecryptionContext::Iv128(FixedLength::from(iv));
    // Decrypts in place and gives the part before the padding, so `data` is the
    // only copy. How it fails depends on the padding, but the file is opened by
    // its owner, so there is no oracle to query.
    let len = PaddedBlockDecryptingKey::cbc_pkcs7(key)
        .ok()?
        .decrypt(&mut data, context)
        .ok()?
        .len();
    data.truncate(len);
    Some(data)
}

/// PBKDF2 (RFC 8018 section 5.2). The library call panics only if AWS-LC cannot
/// allocate memory; it has no fallible form.
fn derive_key(password: &Secret, salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    #[expect(clippy::disallowed_methods, reason = "the password feeds the KDF")]
    let password = password.expose();
    pbkdf2::derive(
        PBKDF2_HMAC_SHA512,
        ROUNDS,
        salt,
        password,
        key.as_mut_slice(),
    );
    key
}

/// `EncryptedPrivateKeyInfo` (RFC 5958 section 3) with the parameters of
/// RFC 8018 appendices A.2 and A.4. `keyLength` is absent, as OpenSSL writes it.
fn write_encrypted(salt: &[u8], iv: &[u8], data: &[u8]) -> Bytes {
    let salt = der::write(der::OCTET_STRING, &[salt]);
    let kdf_parameters = der::write(der::SEQUENCE, &[&salt, ROUNDS_DER, HMAC_SHA512]);
    let kdf = der::write(der::SEQUENCE, &[PBKDF2, &kdf_parameters]);
    let iv = der::write(der::OCTET_STRING, &[iv]);
    let cipher = der::write(der::SEQUENCE, &[AES_256_CBC, &iv]);
    let parameters = der::write(der::SEQUENCE, &[&kdf, &cipher]);
    let algorithm = der::write(der::SEQUENCE, &[PBES2, &parameters]);
    let data = der::write(der::OCTET_STRING, &[data]);
    der::write(der::SEQUENCE, &[&algorithm, &data])
}

/// Extract salt, IV and ciphertext. [`decrypt`] checks everything else.
fn read_encrypted(mut der: &[u8]) -> Option<([u8; 16], [u8; 16], &[u8])> {
    let mut info = der::read(&mut der, der::SEQUENCE)?;
    let mut algorithm = der::read(&mut info, der::SEQUENCE)?;
    let data = der::read(&mut info, der::OCTET_STRING)?;
    der::read(&mut algorithm, der::OID)?;
    let mut parameters = der::read(&mut algorithm, der::SEQUENCE)?;
    let mut kdf = der::read(&mut parameters, der::SEQUENCE)?;
    let mut cipher = der::read(&mut parameters, der::SEQUENCE)?;
    der::read(&mut kdf, der::OID)?;
    let mut kdf_parameters = der::read(&mut kdf, der::SEQUENCE)?;
    let salt = der::read(&mut kdf_parameters, der::OCTET_STRING)?;
    der::read(&mut cipher, der::OID)?;
    let iv = der::read(&mut cipher, der::OCTET_STRING)?;
    Some((salt.try_into().ok()?, iv.try_into().ok()?, data))
}

/// Append 1 to 16 bytes that each hold their count (RFC 8018 section 6.1.1).
/// The padding of the library grows the buffer, which could leave an unwiped
/// copy of the key behind.
fn pad(data: &[u8]) -> Bytes {
    let count = (1..=16_u8)
        .find(|count| data.len().saturating_add(usize::from(*count)) % BLOCK == 0)
        .unwrap_or(16);
    let size = data.len().saturating_add(usize::from(count));
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(data);
    out.resize(size, count);
    out
}

#[cfg(test)]
mod tests {
    use super::{
        AES_256, BLOCK, Bytes, EncryptingKey, KEM_KEY_LEN, ROUNDS, ROUNDS_DER, UnboundCipherKey,
        decrypt, derive_key, encrypt, pad, read_encrypted, read_kem_key, write_encrypted,
        write_kem_key,
    };
    use crate::error::Error;
    use crate::secret::Secret;

    #[test]
    fn rounds_agree() {
        let [_, _, octets @ ..] = ROUNDS_DER else {
            panic!("too short");
        };
        let value = octets
            .iter()
            .fold(0, |sum, octet| sum * 256 + u32::from(*octet));
        assert_eq!(value, ROUNDS.get());
    }

    #[test]
    fn padding_round_trip() {
        for len in 0..=48 {
            let padded = pad(&vec![1; len]);
            assert_eq!(padded.len() % BLOCK, 0);
            assert!((1..=BLOCK).contains(&(padded.len() - len)));
            assert_eq!(padded.capacity(), padded.len());
            let count = u8::try_from(padded.len() - len).unwrap();
            assert!(padded[len..].iter().all(|byte| *byte == count));
        }
    }

    #[test]
    fn bad_padding_is_refused() {
        let password = Secret::new(b"correct".to_vec());
        let mut bad = vec![vec![0; 16], vec![17; 16], vec![2; 15], Vec::new()];
        bad.push([&[2; 13][..], &[3, 2, 3]].concat());
        // A whole block of padding has no content, which is well formed.
        for (data, expected) in bad
            .iter()
            .map(|data| (data, None))
            .chain([(&vec![16; 16], Some(0))])
        {
            let der = encrypt_blocks(data.clone(), &password);
            let opened = der.and_then(|der| decrypt(&der, &password));
            assert_eq!(opened.map(|data| data.len()), expected, "{data:?}");
        }
    }

    /// Encrypt without adding padding. `None` if the length is not possible.
    fn encrypt_blocks(mut data: Vec<u8>, password: &Secret) -> Option<Bytes> {
        let salt = *crate::random::bytes::<16>().ok()?;
        let key = UnboundCipherKey::new(&AES_256, &*derive_key(password, &salt)).ok()?;
        let context = EncryptingKey::cbc(key).ok()?.encrypt(&mut data).ok()?;
        Some(write_encrypted(&salt, (&context).try_into().ok()?, &data))
    }

    #[test]
    fn two_encryptions_share_nothing() {
        let password = Secret::new(b"correct".to_vec());
        let [a, b] = [0; 2].map(|_| encrypt(&[5; 100], &password).unwrap());
        let (salt_a, iv_a, data_a) = read_encrypted(&a).unwrap();
        let (salt_b, iv_b, data_b) = read_encrypted(&b).unwrap();
        assert_ne!(salt_a, salt_b);
        assert_ne!(iv_a, iv_b);
        assert_ne!(data_a, data_b);
    }

    #[test]
    fn kem_key_is_exact() {
        let raw = [5; KEM_KEY_LEN];
        let good = write_kem_key(&raw);
        assert_eq!(read_kem_key(&good), Some(raw.as_slice()));
        assert_eq!(read_kem_key(&good[1..]), None);
        assert_eq!(read_kem_key(&raw[1..]), None);
        assert_eq!(read_kem_key(&[good.as_slice(), &[5]].concat()), None);
        for at in 0..good.len() - KEM_KEY_LEN {
            let mut bad = good.to_vec();
            bad[at] ^= 1;
            assert_eq!(read_kem_key(&bad), None, "{at}");
        }
    }

    #[test]
    fn encryption_round_trip_and_damage() {
        let password = Secret::new(b"correct".to_vec());
        let key = write_kem_key(&[5; KEM_KEY_LEN]);
        let der = encrypt(&key, &password).unwrap();
        assert_eq!(decrypt(&der, &password), Some(key.clone()));
        assert_eq!(
            encrypt(&key, &Secret::new(Vec::new())),
            Err(Error::EmptyPassword)
        );
        assert_eq!(decrypt(&der[..der.len() - 1], &password), None);
        assert_eq!(decrypt(&[der.as_slice(), &[0]].concat(), &password), None);
        // Everything but the salt, the IV and the ciphertext is constant.
        for at in (0..36).chain(52..86).chain(102..106) {
            let mut bad = der.to_vec();
            bad[at] ^= 1;
            assert_eq!(decrypt(&bad, &password), None, "{at}");
        }
    }
}
