//! Password hashing: PBKDF2-SHA-256 with a constant-time comparison of the
//! derived digest.
//!
//! Persist the whole [`PasswordCredential`], `params` included, on your user
//! record and pass it back to [`PasswordHasher::verify`]. Implement
//! [`PasswordHasher`] to plug in argon2, scrypt or a hardware-backed hasher.

use std::fmt;
use std::num::NonZeroU32;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use udibo_oauth2::crypto::{self, HashAlgorithm};

use crate::encoding::hex;

#[cfg(feature = "argon2")]
mod native;
#[cfg(feature = "argon2")]
pub use native::{Argon2idPasswordHasher, MixedPasswordHasher};

#[cfg(all(feature = "argon2", test))]
thread_local! {
    pub(crate) static DERIVATIONS: std::cell::RefCell<Vec<(&'static str, u32)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The PBKDF2-SHA-256 iteration count new credentials are minted at, matching
/// current OWASP guidance.
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;

/// The iteration count a [`PasswordCredential`] with no `params` is assumed to
/// have been hashed at.
pub const LEGACY_PBKDF2_ITERATIONS: u32 = 100_000;

/// The algorithm identifier [`PasswordIdentityService`] records and accepts.
pub const PBKDF2_SHA256: &str = "pbkdf2-sha256";

const PBKDF2_EQUALIZATION_SALT: &str = "00000000000000000000000000000000";

/// The work factor a stored credential was produced with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PasswordHashParams {
    /// Algorithm identifier; [`PasswordIdentityService`] only mints [`PBKDF2_SHA256`].
    #[serde(default)]
    pub algorithm: String,
    /// Iteration count the hash was derived with. When reading a stored
    /// credential, a missing count is [`LEGACY_PBKDF2_ITERATIONS`], a whole
    /// float such as `1000.0` is read as the integer, and any other number
    /// reads as 0, which never verifies, as TypeScript reads them.
    #[serde(default = "legacy_iterations", deserialize_with = "lenient_iterations")]
    pub iterations: u32,
    /// Algorithm-specific settings preserved for exact conditional writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
}

fn legacy_iterations() -> u32 {
    LEGACY_PBKDF2_ITERATIONS
}

fn lenient_iterations<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let value = Option::<serde_json::Number>::deserialize(deserializer)?;
    let Some(number) = value else {
        return Ok(LEGACY_PBKDF2_ITERATIONS);
    };
    if let Some(whole) = number.as_u64() {
        return Ok(u32::try_from(whole).unwrap_or(0));
    }
    Ok(number
        .as_f64()
        .filter(|float| float.fract() == 0.0 && *float >= 0.0 && *float <= f64::from(u32::MAX))
        .map_or(0, |float| float as u32))
}

impl PasswordHashParams {
    /// Params for `algorithm` at `iterations`.
    pub fn new(algorithm: impl Into<String>, iterations: u32) -> Self {
        Self {
            algorithm: algorithm.into(),
            settings: None,
            iterations,
        }
    }
}

/// A stored password credential: the hash, the salt it used, and the work
/// factor behind it. A credential with no `params` is PBKDF2-SHA-256 at
/// [`LEGACY_PBKDF2_ITERATIONS`].
///
/// `Debug` prints `hash` and `salt` as `[redacted]`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PasswordCredential {
    /// Hex-encoded digest.
    pub hash: String,
    /// Hex-encoded random salt.
    pub salt: String,
    /// Algorithm and work factor; `None` means the legacy default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<PasswordHashParams>,
}

impl fmt::Debug for PasswordCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordCredential")
            .field("hash", &"[redacted]")
            .field("salt", &"[redacted]")
            .field("params", &self.params)
            .finish()
    }
}

impl PasswordCredential {
    /// A credential from its stored fields.
    pub fn new(
        hash: impl Into<String>,
        salt: impl Into<String>,
        params: Option<PasswordHashParams>,
    ) -> Self {
        Self {
            hash: hash.into(),
            salt: salt.into(),
            params,
        }
    }
}

/// The password-hasher seam. [`PasswordIdentityService`] is the built-in
/// PBKDF2 implementation.
///
/// The identity flows call `needs_rehash` after a password verifies and, when
/// it answers `true`, re-hash the just-verified password and persist it.
///
/// # Blocking
///
/// A password hash takes tens of milliseconds of CPU by design, and the
/// identity service awaits `hash` and `verify` on the calling task. On a
/// multi-threaded async runtime, run the work on a blocking pool (Tokio's
/// `spawn_blocking`) inside your implementation, or concurrent sign-ins
/// stall every other request on the worker. [`PasswordIdentityService`]
/// computes on the calling task; wrap it the same way.
#[async_trait]
pub trait PasswordHasher: Send + Sync {
    /// Hashes a new password into a credential to store.
    async fn hash(&self, password: &str) -> PasswordCredential;
    /// Whether `password` matches the stored credential. Compare in constant
    /// time; answer `false` for a credential you cannot verify.
    async fn verify(&self, password: &str, credential: &PasswordCredential) -> bool;
    /// Whether a just-verified credential is weaker than what this hasher
    /// mints today. Answer `false` to opt out of rehash-on-sign-in.
    fn needs_rehash(&self, credential: &PasswordCredential) -> bool;
}

/// A random salt of `length` bytes, hex-encoded (twice `length` characters).
/// 16 bytes is the TypeScript default.
pub fn generate_salt(length: usize) -> String {
    let mut salt = vec![0; length];
    crypto::fill_random(&mut salt);
    hex(&salt)
}

/// The PBKDF2-SHA-256 digest of `password` under `salt`'s UTF-8 bytes (not
/// hex-decoded), in lowercase hex. Zero iterations, which no backend can
/// derive, answers an empty string, which no stored hash equals.
///
/// ```
/// use udibo_oauth2_identity::password::hash_password;
///
/// assert_eq!(
///     hash_password("password", "salt", 100_000),
///     "0394a2ede332c9a13eb82e9b24631604c31df978b4e2f0fbd2c549944f9d79a5"
/// );
/// ```
pub fn hash_password(password: &str, salt: &str, iterations: u32) -> String {
    let Some(iterations) = NonZeroU32::new(iterations) else {
        return String::new();
    };
    let mut out = [0; 32];
    #[cfg(all(feature = "argon2", test))]
    DERIVATIONS.with_borrow_mut(|calls| calls.push(("pb", iterations.get())));
    crypto::pbkdf2(
        HashAlgorithm::Sha256,
        password.as_bytes(),
        salt.as_bytes(),
        iterations,
        &mut out,
    );
    hex(&out)
}

/// Whether `password` reproduces `hash` under `salt` at `iterations`,
/// comparing the digests in constant time.
pub fn verify_password(password: &str, salt: &str, hash: &str, iterations: u32) -> bool {
    let computed = hash_password(password, salt, iterations);
    !computed.is_empty() && crypto::timing_safe_equal_string(&computed, hash)
}

/// Hashes and verifies passwords with PBKDF2-SHA-256. Verification reads the
/// work factor off the credential, so credentials minted under an older
/// default keep verifying, and [`needs_rehash`](PasswordHasher::needs_rehash)
/// says when one is due for an upgrade.
///
/// PBKDF2 at 600,000 iterations takes a few hundred milliseconds of CPU, and
/// this hasher runs it on the calling task. On a multi-threaded runtime that
/// is the cost of one blocked worker per sign-in; implement
/// [`PasswordHasher`] over your runtime's blocking pool to move it off.
///
/// ```
/// use std::num::NonZeroU32;
/// use udibo_oauth2_identity::password::{PasswordHasher, PasswordIdentityService};
///
/// # futures_executor::block_on(async {
/// let iterations = NonZeroU32::new(1_000).ok_or("zero")?;
/// let passwords = PasswordIdentityService::new().with_iterations(iterations);
/// let credential = passwords.hash("hunter2").await;
/// assert!(passwords.verify("hunter2", &credential).await);
/// assert!(!passwords.needs_rehash(&credential));
/// # Ok::<(), &str>(())
/// # }).unwrap();
/// ```
#[derive(Clone, Debug)]
pub struct PasswordIdentityService {
    iterations: u32,
}

impl Default for PasswordIdentityService {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordIdentityService {
    /// A hasher minting at [`DEFAULT_PBKDF2_ITERATIONS`].
    pub fn new() -> Self {
        Self {
            iterations: DEFAULT_PBKDF2_ITERATIONS,
        }
    }

    /// Mints new credentials at `iterations`. Raising it costs sign-in latency
    /// and makes every older credential report `needs_rehash`.
    #[must_use]
    pub fn with_iterations(mut self, iterations: NonZeroU32) -> Self {
        self.iterations = iterations.get();
        self
    }

    /// The iteration count new credentials are minted at.
    pub fn iterations(&self) -> u32 {
        self.iterations
    }

    fn remaining_iterations(&self, completed_iterations: u32) -> u32 {
        if completed_iterations == 0 {
            return self.iterations;
        }
        if completed_iterations > self.iterations {
            return 0;
        }
        self.iterations - completed_iterations + 1
    }

    fn spend_remaining_work(&self, password: &str, completed_iterations: u32) {
        let remaining_iterations = self.remaining_iterations(completed_iterations);
        if remaining_iterations == 0 {
            return;
        }
        std::hint::black_box(hash_password(
            password,
            PBKDF2_EQUALIZATION_SALT,
            remaining_iterations,
        ));
    }
}

#[async_trait]
impl PasswordHasher for PasswordIdentityService {
    async fn hash(&self, password: &str) -> PasswordCredential {
        let salt = generate_salt(16);
        let credential = PasswordCredential {
            hash: hash_password(password, &salt, self.iterations),
            salt,
            params: Some(PasswordHashParams::new(PBKDF2_SHA256, self.iterations)),
        };
        self.spend_remaining_work(password, self.iterations);
        credential
    }

    async fn verify(&self, password: &str, credential: &PasswordCredential) -> bool {
        let iterations = match &credential.params {
            Some(params)
                if params.algorithm != PBKDF2_SHA256
                    || params.settings.is_some()
                    || params.iterations > self.iterations.max(10_000_000) =>
            {
                0
            }
            Some(params) => params.iterations,
            None => LEGACY_PBKDF2_ITERATIONS,
        };
        let verified = verify_password(password, &credential.salt, &credential.hash, iterations);
        self.spend_remaining_work(password, iterations);
        verified
    }

    fn needs_rehash(&self, credential: &PasswordCredential) -> bool {
        match &credential.params {
            None => LEGACY_PBKDF2_ITERATIONS < self.iterations,
            Some(params) => {
                params.algorithm != PBKDF2_SHA256 || params.iterations < self.iterations
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_executor::block_on;
    use serde::Deserialize;

    use super::*;

    fn iterations(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    fn fast() -> PasswordIdentityService {
        PasswordIdentityService::new().with_iterations(iterations(1_000))
    }

    #[test]
    fn debug_redacts_the_hash_and_salt() {
        let credential = PasswordCredential::new(
            "d1g3st",
            "s4lt",
            Some(PasswordHashParams::new(PBKDF2_SHA256, 1_000)),
        );
        let printed = format!("{credential:?}");
        assert!(!printed.contains("d1g3st"), "{printed}");
        assert!(!printed.contains("s4lt"), "{printed}");
        assert!(printed.contains("pbkdf2-sha256"), "{printed}");
    }

    fn is_lower_hex(value: &str, len: usize) -> bool {
        value.len() == len
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    #[test]
    fn hashes_to_a_hex_digest_and_salt() {
        let credential = block_on(fast().hash("hunter2hunter2"));
        assert!(is_lower_hex(&credential.hash, 64));
        assert!(is_lower_hex(&credential.salt, 32));
    }

    #[test]
    fn verifies_the_correct_password_and_rejects_a_wrong_one() {
        let passwords = fast();
        let credential = block_on(passwords.hash("correct horse"));
        assert!(block_on(passwords.verify("correct horse", &credential)));
        assert!(!block_on(passwords.verify("Correct Horse", &credential)));
        assert!(!block_on(passwords.verify("", &credential)));
    }

    #[test]
    fn uses_a_fresh_salt_per_hash() {
        let passwords = fast();
        let a = block_on(passwords.hash("same-password"));
        let b = block_on(passwords.hash("same-password"));
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.hash, b.hash);
        assert!(block_on(passwords.verify("same-password", &a)));
        assert!(block_on(passwords.verify("same-password", &b)));
    }

    #[test]
    fn records_the_algorithm_and_iteration_count_it_minted_with() {
        let credential = block_on(fast().hash("hunter2hunter2"));
        assert_eq!(
            credential.params,
            Some(PasswordHashParams::new(PBKDF2_SHA256, 1_000))
        );
    }

    #[test]
    fn mints_at_600000_iterations_by_default() {
        assert_eq!(DEFAULT_PBKDF2_ITERATIONS, 600_000);
        assert_eq!(PasswordIdentityService::new().iterations(), 600_000);
    }

    #[test]
    fn verifies_a_credential_without_params_as_100000_iteration_pbkdf2() {
        let salt = generate_salt(16);
        let legacy =
            PasswordCredential::new(hash_password("hunter2hunter2", &salt, 100_000), salt, None);
        let passwords = fast();
        assert!(block_on(passwords.verify("hunter2hunter2", &legacy)));
        assert!(!block_on(passwords.verify("wrong-password", &legacy)));
    }

    #[test]
    fn fills_lower_cost_verification_to_the_current_work_budget() {
        let passwords = fast();
        assert_eq!(passwords.remaining_iterations(250), 751);
        assert_eq!(passwords.remaining_iterations(1_000), 1);
        assert_eq!(passwords.remaining_iterations(2_000), 0);
    }

    #[test]
    fn reports_a_credential_without_params_as_needing_a_rehash() {
        let passwords = PasswordIdentityService::new();
        let legacy = PasswordCredential::new("00", "00", None);
        assert!(passwords.needs_rehash(&legacy));
        let fresh = PasswordCredential::new(
            "00",
            "00",
            Some(PasswordHashParams::new(PBKDF2_SHA256, 600_000)),
        );
        assert!(!passwords.needs_rehash(&fresh));
        let low = PasswordIdentityService::new().with_iterations(iterations(50_000));
        assert!(!low.needs_rehash(&legacy));
    }

    #[test]
    fn reports_a_credential_minted_at_a_lower_work_factor_as_needing_a_rehash() {
        let strong = PasswordIdentityService::new();
        let weak = fast();
        let weak_credential = block_on(weak.hash("hunter2hunter2"));
        assert!(strong.needs_rehash(&weak_credential));
        let strong_params = PasswordCredential::new(
            "00",
            "00",
            Some(PasswordHashParams::new(PBKDF2_SHA256, 600_000)),
        );
        assert!(!weak.needs_rehash(&strong_params));
        let other = PasswordCredential::new(
            "00",
            "00",
            Some(PasswordHashParams::new("argon2id", 9_999_999)),
        );
        assert!(strong.needs_rehash(&other));
    }

    #[test]
    fn refuses_a_credential_recorded_under_an_algorithm_it_does_not_implement() {
        let passwords = fast();
        let mut credential = block_on(passwords.hash("hunter2hunter2"));
        credential.params = Some(PasswordHashParams::new("argon2id", 3));
        assert!(!block_on(passwords.verify("hunter2hunter2", &credential)));
    }

    #[test]
    fn keeps_hash_password_and_verify_password_agreeing() {
        let salt = generate_salt(16);
        let hash = hash_password("hunter2hunter2", &salt, 2_000);
        assert!(verify_password("hunter2hunter2", &salt, &hash, 2_000));
        assert!(!verify_password("hunter2hunter2", &salt, &hash, 1_000));
    }

    #[test]
    fn refuses_zero_iterations_instead_of_matching_an_empty_hash() {
        assert_eq!(hash_password("x", "salt", 0), "");
        assert!(!verify_password("x", "salt", "", 0));
        let credential =
            PasswordCredential::new("", "salt", Some(PasswordHashParams::new(PBKDF2_SHA256, 0)));
        assert!(!block_on(fast().verify("x", &credential)));
    }

    #[test]
    fn serializes_a_credential_with_the_typescript_field_names() {
        let credential = PasswordCredential::new(
            "ab",
            "cd",
            Some(PasswordHashParams::new(PBKDF2_SHA256, 600_000)),
        );
        assert_eq!(
            serde_json::to_value(&credential).unwrap(),
            serde_json::json!({"hash": "ab", "salt": "cd", "params": {"algorithm": "pbkdf2-sha256", "iterations": 600_000}})
        );
        let legacy: PasswordCredential =
            serde_json::from_str(r#"{"hash":"ab","salt":"cd"}"#).unwrap();
        assert_eq!(legacy.params, None);
    }

    fn stored(params: &str) -> PasswordCredential {
        let hash = hash_password("pw", "salt", 1_000);
        serde_json::from_str(&format!(
            r#"{{"hash":"{hash}","salt":"salt","params":{params}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn reads_stored_params_as_typescript_does() {
        let passwords = fast();
        assert!(block_on(passwords.verify(
            "pw",
            &stored(r#"{"algorithm":"pbkdf2-sha256","iterations":1000.0}"#)
        )));
        assert!(!block_on(passwords.verify("pw", &stored("null"))));
        assert!(!block_on(passwords.verify("pw", &stored("{}"))));
        assert!(!block_on(passwords.verify(
            "pw",
            &stored(r#"{"algorithm":"pbkdf2-sha256","iterations":1000.5}"#)
        )));
        assert!(!block_on(passwords.verify(
            "pw",
            &stored(r#"{"algorithm":"pbkdf2-sha256","iterations":-1000}"#)
        )));
        let missing = stored(r#"{"algorithm":"pbkdf2-sha256"}"#);
        assert_eq!(
            missing.params.map(|p| p.iterations),
            Some(LEGACY_PBKDF2_ITERATIONS)
        );
    }

    #[derive(Deserialize)]
    struct Vectors {
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        password: String,
        salt: String,
        iterations: u32,
        hash: String,
    }

    #[test]
    fn passes_the_shared_pbkdf2_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../conformance/vectors/pbkdf2.json"
        );
        let vectors: Vectors =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(!vectors.cases.is_empty());
        for case in vectors.cases {
            assert_eq!(
                hash_password(&case.password, &case.salt, case.iterations),
                case.hash
            );
            assert!(verify_password(
                &case.password,
                &case.salt,
                &case.hash,
                case.iterations
            ));
        }
    }
}
