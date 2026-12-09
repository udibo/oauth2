//! Cryptographic helpers: random tokens, SHA-256, constant-time comparison,
//! base64url, and sealing values with AES-256-GCM under a key derived from an
//! application secret.
//!
//! They run on the crate's crypto backend: aws-lc-rs when the `aws-lc-rs`
//! feature is on, RustCrypto when only `rust-crypto` is.
#![allow(
    dead_code,
    reason = "the provider is ported ahead of the modules that call it (#298 to #317)"
)]

mod base64url;
mod der;
mod jwk;
mod public_key;
mod seal;

#[cfg(feature = "aws-lc-rs")]
mod aws_lc;
#[cfg(feature = "rust-crypto")]
mod rust_crypto;

#[cfg(test)]
mod tests;

use std::fmt;

pub use base64url::{
    Base64UrlError, base64url_decode, base64url_decode_canonical, base64url_encode,
};
pub(crate) use jwk::Jwk;
#[cfg(any(feature = "resource", all(test, feature = "client")))]
pub(crate) use jwk::jwk_thumbprint;
#[cfg(any(test, feature = "test-keys"))]
pub use public_key::PrivateKey;
pub use public_key::{InvalidKeyError, PublicKeyAlgorithm, VerifyingKey};
pub use seal::{SealKey, derive_seal_key, seal, seal_json, unseal, unseal_json};

/// The backend the enabled features select.
#[cfg(feature = "aws-lc-rs")]
pub(crate) type Active = aws_lc::AwsLc;
/// The backend the enabled features select.
#[cfg(all(feature = "rust-crypto", not(feature = "aws-lc-rs")))]
pub(crate) type Active = rust_crypto::RustCrypto;

/// A hash function, for [`digest`], [`hmac()`] and [`pbkdf2()`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-1, only for TOTP and legacy password hashes.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl HashAlgorithm {
    /// The digest length in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// A signature algorithm, named as in JOSE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SignatureAlgorithm {
    /// `ES256`: ECDSA on P-256 with SHA-256, a 64-byte `r || s` signature.
    Es256,
    /// `RS256`: RSASSA-PKCS1-v1_5 with SHA-256. Signing needs aws-lc-rs.
    Rs256,
    /// `ES384`: ECDSA on P-384 with SHA-384. Verification only.
    Es384,
    /// `ES512`: ECDSA on P-521 with SHA-512. Verification only.
    Es512,
    /// `RS384`: RSASSA-PKCS1-v1_5 with SHA-384. Verification only.
    Rs384,
    /// `RS512`: RSASSA-PKCS1-v1_5 with SHA-512. Verification only.
    Rs512,
    /// `PS256`: RSASSA-PSS with SHA-256 and a 32-byte salt. Verification only.
    Ps256,
    /// `PS384`: RSASSA-PSS with SHA-384 and a 48-byte salt. Verification only.
    Ps384,
    /// `PS512`: RSASSA-PSS with SHA-512 and a 64-byte salt. Verification only.
    Ps512,
    /// `EdDSA` with Ed25519.
    EdDsa,
    /// `ML-DSA-44` (FIPS 204).
    MlDsa44,
    /// `ML-DSA-65` (FIPS 204).
    MlDsa65,
    /// `ML-DSA-87` (FIPS 204).
    MlDsa87,
}

impl SignatureAlgorithm {
    /// The JOSE `alg` name.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::EdDsa => "EdDSA",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The algorithm a JOSE `alg` names, if supported.
    pub(crate) fn from_jose(alg: &str) -> Option<Self> {
        Some(match alg {
            "ES256" => Self::Es256,
            "RS256" => Self::Rs256,
            "ES384" => Self::Es384,
            "ES512" => Self::Es512,
            "RS384" => Self::Rs384,
            "RS512" => Self::Rs512,
            "PS256" => Self::Ps256,
            "PS384" => Self::Ps384,
            "PS512" => Self::Ps512,
            "EdDSA" | "Ed25519" => Self::EdDsa,
            "ML-DSA-44" => Self::MlDsa44,
            "ML-DSA-65" => Self::MlDsa65,
            "ML-DSA-87" => Self::MlDsa87,
            _ => return None,
        })
    }

    /// The JWK `crv` of an ECDSA algorithm's keys.
    pub(crate) fn curve(self) -> Option<&'static str> {
        match self {
            Self::Es256 => Some("P-256"),
            Self::Es384 => Some("P-384"),
            Self::Es512 => Some("P-521"),
            _ => None,
        }
    }

    /// Whether the provider can only verify this algorithm, never sign with it.
    pub(crate) fn verify_only(self) -> bool {
        matches!(
            self,
            Self::Es384
                | Self::Es512
                | Self::Rs384
                | Self::Rs512
                | Self::Ps256
                | Self::Ps384
                | Self::Ps512
        )
    }

    /// The JWK `kty` keys for this algorithm carry.
    pub(crate) fn key_type(self) -> &'static str {
        match self {
            Self::Es256 | Self::Es384 | Self::Es512 => "EC",
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                "RSA"
            }
            Self::EdDsa => "OKP",
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => "AKP",
        }
    }
}

/// Why a crypto operation failed. Deliberately coarse: callers turn it into
/// an OAuth error without revealing which check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CryptoError {
    /// A key was malformed, of the wrong type, or inconsistent.
    InvalidKey,
    /// The active backend cannot do this, such as RSA signing with RustCrypto.
    Unsupported,
    /// Authenticated decryption failed: wrong key, or tampered data.
    Decrypt,
    /// A parameter was out of range, such as zero PBKDF2 iterations.
    InvalidInput,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "invalid key",
            Self::Unsupported => "unsupported by the active crypto backend",
            Self::Decrypt => "decryption failed",
            Self::InvalidInput => "invalid input",
        })
    }
}

impl std::error::Error for CryptoError {}

/// The primitives a crypto backend supplies. Every method has the same
/// behavior on every backend, except where a backend returns
/// [`CryptoError::Unsupported`].
pub(crate) trait Provider {
    /// A private key that signs with one [`SignatureAlgorithm`].
    type SigningKey: Send + Sync;
    /// A public key that verifies one [`SignatureAlgorithm`].
    type VerifyingKey: Send + Sync;

    /// Fills `dest` from the operating system's secure random number
    /// generator, panicking if it fails, as Web Crypto throws.
    fn fill_random(dest: &mut [u8]);

    /// The digest of `data`.
    fn digest(algorithm: HashAlgorithm, data: &[u8]) -> Vec<u8>;

    /// The HMAC of `data` under `key`.
    fn hmac(algorithm: HashAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8>;

    /// HKDF-SHA-256 (RFC 5869) of `ikm` into `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidInput`] when `out` is longer than 255 hash lengths.
    fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8])
    -> Result<(), CryptoError>;

    /// PBKDF2 with HMAC over `algorithm` (RFC 8018) into `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidInput`] when `iterations` is zero or `out` is empty.
    fn pbkdf2(
        algorithm: HashAlgorithm,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// AES-256-GCM encryption with no associated data: the ciphertext
    /// followed by the 16-byte tag.
    fn aes_256_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8>;

    /// AES-256-GCM decryption of a ciphertext followed by its tag.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Decrypt`] when the tag does not verify.
    fn aes_256_gcm_open(
        key: &[u8; 32],
        nonce: &[u8; 12],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;

    /// Whether `a` and `b` are equal, in time that depends only on their lengths.
    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool;

    /// A new random key. RS256 keys are 2048-bit.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Unsupported`] for verify-only algorithms, and for RS256
    /// with RustCrypto.
    fn generate_signing_key(algorithm: SignatureAlgorithm)
    -> Result<Self::SigningKey, CryptoError>;

    /// Imports a private JWK as a key that signs with `algorithm`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] when the JWK is not a valid private key of
    /// `algorithm`'s type, [`CryptoError::Unsupported`] as for generation.
    fn signing_key_from_jwk(
        algorithm: SignatureAlgorithm,
        jwk: &Jwk,
    ) -> Result<Self::SigningKey, CryptoError>;

    /// Exports a signing key as a private JWK holding only key material.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Unsupported`] when the backend cannot export the key.
    fn signing_key_to_jwk(key: &Self::SigningKey) -> Result<Jwk, CryptoError>;

    /// The public JWK of a signing key, holding only key material.
    fn public_jwk(key: &Self::SigningKey) -> Jwk;

    /// The algorithm a signing key signs with.
    fn signing_algorithm(key: &Self::SigningKey) -> SignatureAlgorithm;

    /// Signs `data`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Unsupported`] when the backend cannot sign with the key.
    fn sign(key: &Self::SigningKey, data: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Imports a public JWK as a key that verifies `algorithm`. Private
    /// members, if present, are ignored.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] when the JWK is not a valid public key of
    /// `algorithm`'s type.
    fn verifying_key_from_jwk(
        algorithm: SignatureAlgorithm,
        jwk: &Jwk,
    ) -> Result<Self::VerifyingKey, CryptoError>;

    /// Whether `signature` is a valid signature of `data` under `key`.
    fn verify(key: &Self::VerifyingKey, data: &[u8], signature: &[u8]) -> bool;
}

/// The SHA-256 digest of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (slot, byte) in out
        .iter_mut()
        .zip(Active::digest(HashAlgorithm::Sha256, data))
    {
        *slot = byte;
    }
    out
}

/// `N` bytes from the operating system's secure random number generator.
///
/// # Panics
///
/// When the operating system cannot supply random bytes. No caller can
/// continue safely without them, the same reason Web Crypto's
/// `getRandomValues` throws.
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    Active::fill_random(&mut bytes);
    bytes
}

/// A random version 4 UUID, as `crypto.randomUUID()` returns.
#[cfg_attr(
    not(any(feature = "authorization", feature = "client")),
    allow(dead_code, reason = "used by the authorization and client features")
)]
pub(crate) fn random_uuid() -> String {
    let mut bytes = crate::crypto::random_bytes::<16>();
    if let Some(byte) = bytes.get_mut(6) {
        *byte = (*byte & 0x0f) | 0x40;
    }
    if let Some(byte) = bytes.get_mut(8) {
        *byte = (*byte & 0x3f) | 0x80;
    }
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Whether `a` and `b` are equal, in time that depends only on their lengths.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    Active::constant_time_eq(a, b)
}

/// The digest of `data` under `algorithm`, on the crate's crypto backend.
///
/// ```
/// use udibo_oauth2::crypto::{HashAlgorithm, digest};
///
/// assert_eq!(digest(HashAlgorithm::Sha1, b"abc").len(), 20);
/// ```
pub fn digest(algorithm: HashAlgorithm, data: &[u8]) -> Vec<u8> {
    Active::digest(algorithm, data)
}

/// The HMAC of `data` under `key` with `algorithm`, on the crate's crypto
/// backend. Compare MACs with [`constant_time_eq`].
pub fn hmac(algorithm: HashAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
    Active::hmac(algorithm, key, data)
}

/// PBKDF2 with HMAC over `algorithm` (RFC 8018), filling `out`, on the crate's
/// crypto backend. An empty `out` is left as it is.
///
/// ```
/// use std::num::NonZeroU32;
/// use udibo_oauth2::crypto::{HashAlgorithm, pbkdf2};
///
/// let mut key = [0; 32];
/// pbkdf2(HashAlgorithm::Sha256, b"password", b"salt", NonZeroU32::MIN, &mut key);
/// assert_eq!(key[..4], [0x12, 0x0f, 0xb6, 0xcf]);
/// ```
pub fn pbkdf2(
    algorithm: HashAlgorithm,
    password: &[u8],
    salt: &[u8],
    iterations: std::num::NonZeroU32,
    out: &mut [u8],
) {
    if out.is_empty() {
        return;
    }
    let _ = Active::pbkdf2(algorithm, password, salt, iterations.get(), out);
}

/// Fills `dest` from the operating system's secure random number generator.
///
/// # Panics
///
/// When the operating system cannot supply random bytes, as Web Crypto's
/// `getRandomValues` throws.
pub fn fill_random(dest: &mut [u8]) {
    Active::fill_random(dest);
}

/// The SHA-256 digest of `value`'s UTF-8 bytes, in lowercase hex.
///
/// ```
/// use udibo_oauth2::crypto::sha256_hash;
///
/// assert_eq!(
///     sha256_hash("abc"),
///     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
/// );
/// ```
pub fn sha256_hash(value: &str) -> String {
    use std::fmt::Write as _;
    sha256(value.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// Whether `a` and `b` are equal, comparing their UTF-8 bytes in time that
/// depends only on their lengths. Use it for secrets: tokens, codes and
/// signatures.
pub fn timing_safe_equal_string(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}

/// `bytes` random bytes from the operating system, as base64url without
/// padding. 32 bytes, the TypeScript default, gives 256 bits.
///
/// # Panics
///
/// When the operating system cannot supply random bytes.
pub fn random_token(bytes: usize) -> String {
    let mut buffer = zeroize::Zeroizing::new(vec![0; bytes]);
    Active::fill_random(&mut buffer);
    base64url_encode(&buffer)
}
