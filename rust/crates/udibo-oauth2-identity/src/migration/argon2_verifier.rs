use ::argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use udibo_oauth2::crypto::constant_time_eq;

use super::{
    DEFAULT_MAX_CONCURRENT, LegacyPasswordVerifier, MAX_ENCODED_LENGTH, MAX_HASH_BYTES,
    MAX_SALT_BYTES, MIN_HASH_BYTES, PasswordNotCheckedError, VerifySlots, decimal, is_strict_phc,
    parse_phc,
};
use crate::encoding::js_length;

const MIN_SALT_BYTES: usize = 8;
const DEFAULT_MAX_MEMORY_KIB: u32 = 262_144;
const DEFAULT_MAX_ITERATIONS: u32 = 10;
const DEFAULT_MAX_PARALLELISM: u32 = 16;

/// The [`LegacyPasswordVerifier`] for argon2 hashes in PHC form, behind the
/// `argon2` feature: `$argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>$<hash>`,
/// with `argon2i` and `argon2d` too, and version 16 when the `v=` field is
/// absent.
///
/// A hash is recognized only when it has exactly these fields, its
/// parameters are `m`, `t` and `p` once each as whole numbers without
/// leading zeros, salt and hash are unpadded base64, the salt is 8 to 1,024 bytes, the hash 16 to 64 bytes, and the work
/// is within the limits: by default 256 MiB of memory, 10 passes and 16
/// lanes. Anything else, including the `keyid` and `data` parameters, is
/// declined, which reads as a wrong password.
///
/// One check allocates the hash's memory cost.
/// At most 4 checks run at once unless set with
/// [`with_max_concurrent`](Self::with_max_concurrent); one past the limit
/// answers [`PasswordNotCheckedError`]. The check runs on the calling task
/// and holds its worker for the whole computation, so on a multi-threaded
/// runtime implement [`LegacyPasswordVerifier`] over your runtime's blocking
/// pool (Tokio's `spawn_blocking`) and call this verifier there.
///
/// ```
/// use udibo_oauth2_identity::migration::{Argon2Verifier, LegacyPasswordVerifier};
///
/// let verifier = Argon2Verifier::new();
/// assert!(verifier.can_verify("$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"));
/// assert!(!verifier.can_verify("$argon2id$v=19$m=4194304,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"));
/// ```
#[derive(Clone, Debug)]
pub struct Argon2Verifier {
    id: String,
    max_memory_kib: u32,
    max_iterations: u32,
    max_parallelism: u32,
    pub(super) slots: VerifySlots,
}

impl Default for Argon2Verifier {
    fn default() -> Self {
        Self::new()
    }
}

struct Argon2Parsed {
    algorithm: Algorithm,
    version: Version,
    params: Params,
    salt: Vec<u8>,
    expected: Vec<u8>,
}

impl Argon2Verifier {
    /// A verifier with the id `"argon2"` and the default limits.
    pub fn new() -> Self {
        Self {
            id: "argon2".to_owned(),
            max_memory_kib: DEFAULT_MAX_MEMORY_KIB,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            max_parallelism: DEFAULT_MAX_PARALLELISM,
            slots: VerifySlots::new(DEFAULT_MAX_CONCURRENT),
        }
    }

    /// Sets the id surfaced on the `password.upgraded` event.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    /// Sets how many checks may run at once; 4 by default. A check that
    /// would go past the limit is not run and answers
    /// [`PasswordNotCheckedError`], which the sign-in flow reports as
    /// `not_checked` without counting it as a failed attempt. Clones share
    /// one limit.
    ///
    /// # Panics
    ///
    /// When `max_concurrent` is 0.
    #[must_use]
    pub fn with_max_concurrent(mut self, max_concurrent: usize) -> Self {
        self.slots = self.slots.with_limit(max_concurrent);
        self
    }

    /// Sets the highest memory cost (`m`, in KiB) accepted; 262,144 (256
    /// MiB) by default. One sign-in attempt allocates this much.
    #[must_use]
    pub fn with_max_memory_kib(mut self, max_memory_kib: u32) -> Self {
        self.max_memory_kib = max_memory_kib;
        self
    }

    /// Sets the most passes (`t`) accepted; 10 by default.
    #[must_use]
    pub fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// Sets the most lanes (`p`) accepted; 16 by default.
    #[must_use]
    pub fn with_max_parallelism(mut self, max_parallelism: u32) -> Self {
        self.max_parallelism = max_parallelism;
        self
    }

    fn parse(&self, phc: &str) -> Option<Argon2Parsed> {
        if js_length(phc) > MAX_ENCODED_LENGTH || !is_strict_phc(phc, &["m", "t", "p"]) {
            return None;
        }
        let parsed = parse_phc(phc)?;
        let algorithm = match parsed.id.as_str() {
            "argon2id" => Algorithm::Argon2id,
            "argon2i" => Algorithm::Argon2i,
            "argon2d" => Algorithm::Argon2d,
            _ => return None,
        };
        let version = match parsed.version {
            None | Some(16) => Version::V0x10,
            Some(19) => Version::V0x13,
            Some(_) => return None,
        };
        if parsed.params.len() != 3 {
            return None;
        }
        let memory = decimal(parsed.params.get("m")?)?;
        let iterations = decimal(parsed.params.get("t")?)?;
        let parallelism = decimal(parsed.params.get("p")?)?;
        if memory > self.max_memory_kib
            || iterations > self.max_iterations
            || parallelism > self.max_parallelism
        {
            return None;
        }
        let (Some(salt), Some(expected)) = (parsed.salt, parsed.hash) else {
            return None;
        };
        if !(MIN_SALT_BYTES..=MAX_SALT_BYTES).contains(&salt.len())
            || !(MIN_HASH_BYTES..=MAX_HASH_BYTES).contains(&expected.len())
        {
            return None;
        }
        let params = Params::new(memory, iterations, parallelism, Some(expected.len())).ok()?;
        Some(Argon2Parsed {
            algorithm,
            version,
            params,
            salt,
            expected,
        })
    }
}

#[async_trait]
impl LegacyPasswordVerifier for Argon2Verifier {
    fn id(&self) -> &str {
        &self.id
    }

    fn can_verify(&self, phc: &str) -> bool {
        self.parse(phc).is_some()
    }

    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
        let Some(parsed) = self.parse(phc) else {
            return Ok(false);
        };
        let _slot = self.slots.take(&self.id)?;
        let mut derived = vec![0u8; parsed.expected.len()];
        let hashed = Argon2::new(parsed.algorithm, parsed.version, parsed.params)
            .hash_password_into(password.as_bytes(), &parsed.salt, &mut derived);
        Ok(hashed.is_ok() && constant_time_eq(&derived, &parsed.expected))
    }
}
