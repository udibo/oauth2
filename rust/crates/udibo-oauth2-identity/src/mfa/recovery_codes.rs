//! MFA recovery codes: single-use fallbacks for a lost authenticator, stored
//! only as hashes.

use std::fmt;
use std::num::NonZeroUsize;

use udibo_oauth2::crypto::{constant_time_eq, fill_random, sha256_hash};
use udibo_oauth2::secret::SecretString;

const RECOVERY_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Characters in a normalized recovery code (two groups of 8).
pub const RECOVERY_CODE_LENGTH: usize = 16;

/// How many codes [`generate_recovery_codes`] issues by default.
pub const DEFAULT_RECOVERY_CODE_COUNT: NonZeroUsize = match NonZeroUsize::new(10) {
    Some(count) => count,
    None => NonZeroUsize::MIN,
};

/// Upper-cases `code` and drops every character outside `0-9` and `A-Z`, so
/// a code typed in lower case, without its hyphen or with spaces matches.
///
/// ```
/// use udibo_oauth2_identity::mfa::normalize_recovery_code;
///
/// assert_eq!(normalize_recovery_code("abcd2345 efgh-6789"), "ABCD2345EFGH6789");
/// ```
pub fn normalize_recovery_code(code: &str) -> String {
    code.to_uppercase()
        .chars()
        .filter(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
        .collect()
}

/// The stored form of a recovery code: lower-case hex SHA-256 of the
/// normalized code.
pub fn hash_recovery_code(code: &str) -> String {
    sha256_hash(&normalize_recovery_code(code))
}

/// Fresh recovery codes and their hashes, index for index. `Debug` redacts
/// the codes.
#[derive(Clone)]
#[non_exhaustive]
pub struct GeneratedRecoveryCodes {
    /// The codes to show the user once, as `XXXXXXXX-XXXXXXXX`.
    pub codes: Vec<SecretString>,
    /// What to store.
    pub hashes: Vec<String>,
}

impl fmt::Debug for GeneratedRecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedRecoveryCodes")
            .field("codes", &self.codes)
            .field("hashes", &self.hashes)
            .finish()
    }
}

/// Generates `count` recovery codes from a 32-character alphabet without
/// look-alikes (no `I`, `L`, `O` or `U`), 80 bits each.
///
/// ```
/// use udibo_oauth2_identity::mfa::{DEFAULT_RECOVERY_CODE_COUNT, generate_recovery_codes};
///
/// let generated = generate_recovery_codes(DEFAULT_RECOVERY_CODE_COUNT);
/// assert_eq!(generated.codes.len(), 10);
/// assert_eq!(generated.codes[0].expose_secret().len(), 17);
/// ```
pub fn generate_recovery_codes(count: NonZeroUsize) -> GeneratedRecoveryCodes {
    let mut bytes = vec![0u8; count.get() * RECOVERY_CODE_LENGTH];
    fill_random(&mut bytes);
    let mut codes = Vec::with_capacity(count.get());
    let mut hashes = Vec::with_capacity(count.get());
    for chunk in bytes.chunks(RECOVERY_CODE_LENGTH) {
        let raw: String = chunk
            .iter()
            .map(|byte| {
                let index = usize::from(*byte) % RECOVERY_ALPHABET.len();
                char::from(RECOVERY_ALPHABET.get(index).copied().unwrap_or(b'0'))
            })
            .collect();
        let code = format!("{}-{}", &raw[..8], &raw[8..]);
        hashes.push(hash_recovery_code(&code));
        codes.push(SecretString::new(code));
    }
    GeneratedRecoveryCodes { codes, hashes }
}

/// The index of the stored hash `code` matches, comparing every hash in
/// constant time; `None` when it matches none. When hashes repeat, the last
/// match wins.
///
/// ```
/// use udibo_oauth2_identity::mfa::{hash_recovery_code, verify_recovery_code};
///
/// let hashes = vec![hash_recovery_code("ABCD2345-EFGH6789")];
/// assert_eq!(verify_recovery_code("abcd2345efgh6789", &hashes), Some(0));
/// assert_eq!(verify_recovery_code("ABCD2345-EFGH6788", &hashes), None);
/// ```
pub fn verify_recovery_code(code: &str, hashes: &[String]) -> Option<usize> {
    let submitted = hash_recovery_code(code);
    let mut index = None;
    for (i, hash) in hashes.iter().enumerate() {
        if constant_time_eq(hash.as_bytes(), submitted.as_bytes()) {
            index = Some(i);
        }
    }
    index
}
