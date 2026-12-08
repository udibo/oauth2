//! Password-hash import: the on-ramp for applications moving off another
//! auth system without forcing a password reset.
//!
//! The model is upgrade-on-login: keep each imported user's foreign hash,
//! verify it on their first sign-in, and on a match rehash the password into
//! the native format and clear the foreign hash, one login at a time.
//! [`Pbkdf2Verifier`] is built in; `BcryptVerifier`, `Argon2Verifier` and
//! `ScryptVerifier` come with the `bcrypt`, `argon2` and `scrypt` features.
//! Any other format plugs in through [`LegacyPasswordVerifier`], with
//! [`parse_phc`] to read the strings it stores.

use std::error::Error as StdError;
use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;

use async_trait::async_trait;
use indexmap::IndexMap;
use udibo_oauth2::crypto::{HashAlgorithm, constant_time_eq, pbkdf2};

use crate::encoding::{decode_base64, js_length, js_number};

#[cfg(feature = "argon2")]
mod argon2_verifier;
#[cfg(feature = "bcrypt")]
mod bcrypt_verifier;
#[cfg(feature = "scrypt")]
mod scrypt_verifier;

#[cfg(feature = "argon2")]
#[cfg_attr(docsrs, doc(cfg(feature = "argon2")))]
pub use self::argon2_verifier::Argon2Verifier;
#[cfg(feature = "bcrypt")]
#[cfg_attr(docsrs, doc(cfg(feature = "bcrypt")))]
pub use self::bcrypt_verifier::BcryptVerifier;
#[cfg(feature = "scrypt")]
#[cfg_attr(docsrs, doc(cfg(feature = "scrypt")))]
pub use self::scrypt_verifier::ScryptVerifier;

/// The verifier did not check the password at all, as distinct from finding
/// it wrong: a call budget is spent, a circuit breaker is open, or remote
/// checking is switched off, so the password never left the process.
///
/// Sign-in refuses the attempt exactly as a wrong password, does not count it
/// toward the account lockout, and reports reason `not_checked`. Never send
/// the password and then answer this: once another system has seen it,
/// report its answer, and treat a timeout as a wrong password. Keep the
/// password out of the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordNotCheckedError {
    message: String,
}

impl PasswordNotCheckedError {
    /// The error with `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl Default for PasswordNotCheckedError {
    fn default() -> Self {
        Self::new("password not checked")
    }
}

impl fmt::Display for PasswordNotCheckedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for PasswordNotCheckedError {}

/// A verifier for one foreign password-hash format. The first verifier in
/// the identity service's list whose [`can_verify`](Self::can_verify)
/// accepts the stored hash is asked to [`verify`](Self::verify) it.
///
/// ```
/// use udibo_oauth2::services::async_trait;
/// use udibo_oauth2_identity::migration::{LegacyPasswordVerifier, PasswordNotCheckedError};
///
/// struct Bcrypt;
///
/// #[async_trait]
/// impl LegacyPasswordVerifier for Bcrypt {
///     fn id(&self) -> &str {
///         "bcrypt"
///     }
///
///     fn can_verify(&self, phc: &str) -> bool {
///         phc.starts_with("$2")
///     }
///
///     async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
///         // Call your bcrypt dependency here.
///         # let _ = (password, phc);
///         Ok(false)
///     }
/// }
/// ```
///
/// # Blocking
///
/// A slow hash holds the task that awaits it, and a memory-hard one
/// allocates its memory cost per check. Bound how many checks run at once,
/// as the built-in verifiers do, and on a multi-threaded runtime run the
/// work on a blocking pool (Tokio's `spawn_blocking`) inside `verify`.
#[async_trait]
pub trait LegacyPasswordVerifier: Send + Sync {
    /// A stable name for the format (`"bcrypt"`, `"argon2id"`), surfaced on
    /// the `password.upgraded` event.
    fn id(&self) -> &str;

    /// A cheap check of whether this verifier recognizes `phc`. Answer
    /// `false` for anything unrecognized or malformed, and never panic.
    fn can_verify(&self, phc: &str) -> bool;

    /// Verifies `password` against `phc`, only after
    /// [`can_verify`](Self::can_verify) accepted it. Answer `Ok(false)` on a
    /// mismatch, a malformed hash or any failure after the password left the
    /// process. Compare in constant time.
    ///
    /// # Errors
    ///
    /// [`PasswordNotCheckedError`] only when the password was never checked.
    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError>;
}

/// The first verifier in `verifiers` whose
/// [`can_verify`](LegacyPasswordVerifier::can_verify) accepts `phc`.
pub fn find_legacy_verifier<'a>(
    verifiers: &'a [Arc<dyn LegacyPasswordVerifier>],
    phc: &str,
) -> Option<&'a Arc<dyn LegacyPasswordVerifier>> {
    verifiers.iter().find(|verifier| verifier.can_verify(phc))
}

/// Verifies `password` against `phc` with the first matching verifier;
/// `false` when none recognizes it. For a bulk-import dry run; sign-in uses
/// the same selection.
///
/// # Errors
///
/// [`PasswordNotCheckedError`] when the matched verifier did not check the
/// password.
pub async fn verify_legacy_password(
    verifiers: &[Arc<dyn LegacyPasswordVerifier>],
    password: &str,
    phc: &str,
) -> Result<bool, PasswordNotCheckedError> {
    match find_legacy_verifier(verifiers, phc) {
        Some(verifier) => verifier.verify(password, phc).await,
        None => Ok(false),
    }
}

/// A parsed PHC or modular-crypt string; see [`parse_phc`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PhcHash {
    /// The algorithm, such as `"argon2id"` or `"pbkdf2-sha256"`.
    pub id: String,
    /// The `v=` field, such as argon2's `19`.
    pub version: Option<u32>,
    /// The comma-separated `k=v` field, such as argon2's `m`, `t` and `p`.
    pub params: IndexMap<String, String>,
    /// The decoded salt, when there is a salt segment.
    pub salt: Option<Vec<u8>>,
    /// The decoded hash, when there is a hash segment.
    pub hash: Option<Vec<u8>>,
}

/// Parses `$id[$v=n][$k=v,...]$salt$hash`, decoding salt and hash from
/// standard base64 with optional padding. `None` for a string that does not
/// start with `$`, has an empty id, a salt or hash that is not base64, or a
/// `v=` field that is not a whole number.
///
/// ```
/// use udibo_oauth2_identity::migration::parse_phc;
///
/// let parsed = parse_phc("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA").unwrap();
/// assert_eq!(parsed.id, "argon2id");
/// assert_eq!(parsed.version, Some(19));
/// assert_eq!(parsed.params["m"], "65536");
/// assert_eq!(parsed.salt.as_deref(), Some(&b"somesalt"[..]));
/// ```
pub fn parse_phc(phc: &str) -> Option<PhcHash> {
    let mut fields = phc.strip_prefix('$')?.split('$').peekable();
    let id = fields.next().filter(|id| !id.is_empty())?;
    let mut version = None;
    if let Some(field) = fields.peek().and_then(|field| field.strip_prefix("v=")) {
        version = Some(field.parse::<u32>().ok()?);
        fields.next();
    }
    let mut params = IndexMap::new();
    if let Some(field) = fields.peek().copied().filter(|field| field.contains('=')) {
        for pair in field.split(',') {
            if let Some((key, value)) = pair.split_once('=') {
                params.insert(key.to_owned(), value.to_owned());
            }
        }
        fields.next();
    }
    let segment = |segment: Option<&str>| match segment.filter(|segment| !segment.is_empty()) {
        Some(segment) => decode_base64(segment).map(Some),
        None => Some(None),
    };
    let salt = segment(fields.next())?;
    let hash = segment(fields.next())?;
    Some(PhcHash {
        id: id.to_owned(),
        version,
        params,
        salt,
        hash,
    })
}

const MIN_HASH_BYTES: usize = 16;
const MAX_HASH_BYTES: usize = 64;
const MAX_SALT_BYTES: usize = 1024;
const MAX_ENCODED_LENGTH: usize = 2048;
const MAX_PBKDF2_COST: u64 = 2_000_000;

#[cfg(any(feature = "argon2", feature = "bcrypt", feature = "scrypt"))]
const DEFAULT_MAX_CONCURRENT: usize = 4;

#[cfg(any(feature = "argon2", feature = "bcrypt", feature = "scrypt"))]
#[derive(Clone, Debug)]
struct VerifySlots {
    limit: usize,
    taken: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(any(feature = "argon2", feature = "bcrypt", feature = "scrypt"))]
impl VerifySlots {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            taken: Arc::default(),
        }
    }

    fn with_limit(mut self, limit: usize) -> Self {
        assert!(limit > 0, "the concurrency limit must be at least 1");
        self.limit = limit;
        self.taken = Arc::default();
        self
    }

    fn take(&self, id: &str) -> Result<VerifySlot, PasswordNotCheckedError> {
        use std::sync::atomic::Ordering;
        let slot = VerifySlot(Arc::clone(&self.taken));
        if self.taken.fetch_add(1, Ordering::AcqRel) < self.limit {
            Ok(slot)
        } else {
            Err(PasswordNotCheckedError::new(format!(
                "{id} verifier is at its limit of {} concurrent checks",
                self.limit
            )))
        }
    }
}

#[cfg(any(feature = "argon2", feature = "bcrypt", feature = "scrypt"))]
struct VerifySlot(Arc<std::sync::atomic::AtomicUsize>);

#[cfg(any(feature = "argon2", feature = "bcrypt", feature = "scrypt"))]
impl Drop for VerifySlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(any(feature = "argon2", feature = "scrypt"))]
fn decimal(raw: &str) -> Option<u32> {
    if raw.is_empty()
        || raw.len() > 10
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    raw.parse().ok()
}

#[cfg(any(feature = "argon2", feature = "scrypt"))]
fn is_strict_phc(phc: &str, keys: &[&str]) -> bool {
    let mut fields: Vec<&str> = phc.split('$').collect();
    if fields.len() == 6 {
        match fields.get(2).and_then(|field| field.strip_prefix("v=")) {
            Some(version) if decimal(version).is_some() => {
                fields.remove(2);
            }
            _ => return false,
        }
    }
    let [prefix, _id, params, salt, hash] = fields.as_slice() else {
        return false;
    };
    if !prefix.is_empty() || salt.contains('=') || hash.contains('=') {
        return false;
    }
    let mut seen = Vec::with_capacity(keys.len());
    for pair in params.split(',') {
        let Some((key, value)) = pair.split_once('=') else {
            return false;
        };
        if !keys.contains(&key) || seen.contains(&key) || decimal(value).is_none() {
            return false;
        }
        seen.push(key);
    }
    seen.len() == keys.len()
}

struct Pbkdf2Parsed {
    algorithm: HashAlgorithm,
    iterations: NonZeroU32,
    salt: Vec<u8>,
    expected: Vec<u8>,
}

fn pbkdf2_algorithm(name: &str) -> Option<HashAlgorithm> {
    match name {
        "sha1" => Some(HashAlgorithm::Sha1),
        "sha256" => Some(HashAlgorithm::Sha256),
        "sha512" => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn iterations(raw: &str) -> Option<NonZeroU32> {
    let count = js_number(raw);
    if count.fract() != 0.0 || !(1.0..=f64::from(u32::MAX)).contains(&count) {
        return None;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole number checked to be within u32"
    )]
    NonZeroU32::new(count as u32)
}

fn parse_django(phc: &str) -> Option<Pbkdf2Parsed> {
    let mut parts = phc.split('$');
    let (Some(algorithm), Some(raw_iterations), Some(salt), Some(hash), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    Some(Pbkdf2Parsed {
        algorithm: pbkdf2_algorithm(algorithm.strip_prefix("pbkdf2_")?)?,
        iterations: iterations(raw_iterations)?,
        salt: salt.as_bytes().to_vec(),
        expected: decode_base64(hash)?,
    })
}

fn parse_phc_pbkdf2(phc: &str) -> Option<Pbkdf2Parsed> {
    let parsed = parse_phc(phc)?;
    let (Some(salt), Some(expected)) = (parsed.salt, parsed.hash) else {
        return None;
    };
    let raw = parsed
        .params
        .get("i")
        .or_else(|| parsed.params.get("rounds"));
    Some(Pbkdf2Parsed {
        algorithm: pbkdf2_algorithm(parsed.id.strip_prefix("pbkdf2-")?)?,
        iterations: iterations(raw.map_or("NaN", String::as_str))?,
        salt,
        expected,
    })
}

fn parse_passlib_pbkdf2(phc: &str) -> Option<Pbkdf2Parsed> {
    let mut fields = phc.strip_prefix('$')?.split('$');
    let (Some(id), Some(rounds), Some(salt), Some(checksum), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return None;
    };
    let digest = if id == "pbkdf2" {
        "sha1"
    } else {
        id.strip_prefix("pbkdf2-")?
    };
    if rounds.is_empty()
        || rounds.len() > 10
        || rounds.starts_with('0')
        || !rounds.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let passlib_base64 = |segment: &str| {
        let alphabet = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'/';
        if segment.is_empty() || !segment.bytes().all(alphabet) {
            return None;
        }
        decode_base64(&segment.replace('.', "+"))
    };
    Some(Pbkdf2Parsed {
        algorithm: pbkdf2_algorithm(digest)?,
        iterations: NonZeroU32::new(rounds.parse().ok()?)?,
        salt: passlib_base64(salt)?,
        expected: passlib_base64(checksum)?,
    })
}

fn is_passlib_pbkdf2(phc: &str) -> bool {
    (phc.starts_with("$pbkdf2$") || phc.starts_with("$pbkdf2-"))
        && phc
            .split('$')
            .nth(2)
            .is_some_and(|field| !field.contains('='))
}

fn parse_pbkdf2(phc: &str) -> Option<Pbkdf2Parsed> {
    if js_length(phc) > MAX_ENCODED_LENGTH {
        return None;
    }
    let parsed = if phc.starts_with("pbkdf2_") {
        parse_django(phc)?
    } else if is_passlib_pbkdf2(phc) {
        parse_passlib_pbkdf2(phc)?
    } else if phc.starts_with("$pbkdf2-") {
        parse_phc_pbkdf2(phc)?
    } else {
        return None;
    };
    let length = parsed.expected.len();
    if !(MIN_HASH_BYTES..=MAX_HASH_BYTES).contains(&length) || parsed.salt.len() > MAX_SALT_BYTES {
        return None;
    }
    let blocks = length.div_ceil(parsed.algorithm.output_len()) as u64;
    let iteration_cost = if parsed.algorithm == HashAlgorithm::Sha512 {
        2
    } else {
        1
    };
    if u64::from(parsed.iterations.get()) * blocks * iteration_cost > MAX_PBKDF2_COST {
        return None;
    }
    Some(parsed)
}

/// The built-in [`LegacyPasswordVerifier`] for PBKDF2 hashes, in three
/// encodings:
///
/// - Django: `pbkdf2_<digest>$<iterations>$<salt>$<base64 hash>`, the salt
///   used as raw UTF-8 bytes;
/// - PHC: `$pbkdf2-<digest>$i=<iterations>$<base64 salt>$<base64 hash>`
///   (`rounds=` accepted for `i=`);
/// - passlib: `$pbkdf2-<digest>$<iterations>$<salt>$<hash>`, or `$pbkdf2$…`
///   for SHA-1, the salt and hash in passlib's base64, which writes `.` for
///   `+` and no padding.
///
/// `<digest>` is `sha1`, `sha256` or `sha512`, and the derived length is the
/// stored hash's. A hash outside these bounds is declined, which reads as a
/// wrong password: a checksum under 16 or over 64 bytes, a salt over 1,024
/// bytes, a string over 2,048 characters, or iterations times the
/// digest-sized blocks of the checksum over 2,000,000, counting a SHA-512
/// iteration as two. A one-block SHA-1 or SHA-256 hash may therefore have up
/// to 2,000,000 iterations (Django 6.0 stores 1,200,000) and a SHA-512 one up
/// to 1,000,000.
///
/// ```
/// use udibo_oauth2_identity::migration::{LegacyPasswordVerifier, Pbkdf2Verifier};
///
/// let verifier = Pbkdf2Verifier::new();
/// assert!(verifier.can_verify("pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs="));
/// assert!(!verifier.can_verify("$2b$10$abc"));
/// ```
#[derive(Clone, Debug)]
pub struct Pbkdf2Verifier {
    id: String,
}

impl Default for Pbkdf2Verifier {
    fn default() -> Self {
        Self::new()
    }
}

impl Pbkdf2Verifier {
    /// A verifier with the id `"pbkdf2"`.
    pub fn new() -> Self {
        Self {
            id: "pbkdf2".to_owned(),
        }
    }

    /// Sets the id surfaced on the `password.upgraded` event.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }
}

#[async_trait]
impl LegacyPasswordVerifier for Pbkdf2Verifier {
    fn id(&self) -> &str {
        &self.id
    }

    fn can_verify(&self, phc: &str) -> bool {
        parse_pbkdf2(phc).is_some()
    }

    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
        let Some(parsed) = parse_pbkdf2(phc) else {
            return Ok(false);
        };
        let mut derived = vec![0u8; parsed.expected.len()];
        pbkdf2(
            parsed.algorithm,
            password.as_bytes(),
            &parsed.salt,
            parsed.iterations,
            &mut derived,
        );
        Ok(constant_time_eq(&derived, &parsed.expected))
    }
}

#[cfg(test)]
mod tests;
