use ::scrypt::{Params, scrypt};
use async_trait::async_trait;
use udibo_oauth2::crypto::constant_time_eq;

use super::{
    DEFAULT_MAX_CONCURRENT, LegacyPasswordVerifier, MAX_ENCODED_LENGTH, MAX_HASH_BYTES,
    MAX_SALT_BYTES, MIN_HASH_BYTES, PasswordNotCheckedError, VerifySlots, decimal, is_strict_phc,
    parse_phc,
};
use crate::encoding::js_length;

const DEFAULT_MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_MAX_PARALLELISM: u32 = 4;

/// The [`LegacyPasswordVerifier`] for scrypt hashes in PHC form, behind the
/// `scrypt` feature: `$scrypt$ln=<log2 N>,r=<block size>,p=<parallelism>$<salt>$<hash>`.
///
/// A hash is recognized only when it has exactly these fields, its
/// parameters are `ln`, `r` and `p` once each as whole numbers without
/// leading zeros, salt and hash are unpadded base64, the salt is at most
/// 1,024 bytes, the hash 16 to 64 bytes, and the work is within the limits:
/// by default 256 MiB of memory (`128 * r * (2^ln + p + 1)` bytes, which
/// scrypt allocates) and a parallelism of 4, which multiplies the work.
/// Anything else is declined, which reads as a wrong password.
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
/// use udibo_oauth2_identity::migration::{LegacyPasswordVerifier, ScryptVerifier};
///
/// let verifier = ScryptVerifier::new();
/// assert!(verifier.can_verify("$scrypt$ln=17,r=8,p=1$TmFDbC1zYWx0LTE2Ynl0ZQ$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk"));
/// assert!(!verifier.can_verify("$scrypt$ln=20,r=8,p=1$TmFDbC1zYWx0LTE2Ynl0ZQ$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk"));
/// ```
#[derive(Clone, Debug)]
pub struct ScryptVerifier {
    id: String,
    max_memory_bytes: u64,
    max_parallelism: u32,
    pub(super) slots: VerifySlots,
}

impl Default for ScryptVerifier {
    fn default() -> Self {
        Self::new()
    }
}

struct ScryptParsed {
    params: Params,
    salt: Vec<u8>,
    expected: Vec<u8>,
}

impl ScryptVerifier {
    /// A verifier with the id `"scrypt"` and the default limits.
    pub fn new() -> Self {
        Self {
            id: "scrypt".to_owned(),
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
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

    /// Sets the most memory, `128 * r * (2^ln + p + 1)` bytes, accepted; 256
    /// MiB by default. One sign-in attempt allocates this much.
    #[must_use]
    pub fn with_max_memory_bytes(mut self, max_memory_bytes: u64) -> Self {
        self.max_memory_bytes = max_memory_bytes;
        self
    }

    /// Sets the highest parallelism (`p`) accepted; 4 by default. Each step
    /// adds the work of one more full scrypt run.
    #[must_use]
    pub fn with_max_parallelism(mut self, max_parallelism: u32) -> Self {
        self.max_parallelism = max_parallelism;
        self
    }

    fn parse(&self, phc: &str) -> Option<ScryptParsed> {
        if js_length(phc) > MAX_ENCODED_LENGTH || !is_strict_phc(phc, &["ln", "r", "p"]) {
            return None;
        }
        let parsed = parse_phc(phc)?;
        if parsed.id != "scrypt" || parsed.version.is_some() || parsed.params.len() != 3 {
            return None;
        }
        let log_n = decimal(parsed.params.get("ln")?)?;
        let block_size = decimal(parsed.params.get("r")?)?;
        let parallelism = decimal(parsed.params.get("p")?)?;
        if !(1..64).contains(&log_n)
            || block_size == 0
            || parallelism == 0
            || parallelism > self.max_parallelism
            || u64::from(block_size) * u64::from(parallelism) >= 1 << 30
        {
            return None;
        }
        let blocks = 1u64
            .checked_shl(log_n)?
            .checked_add(u64::from(parallelism))?
            .checked_add(1)?;
        let memory = 128u64
            .checked_mul(u64::from(block_size))?
            .checked_mul(blocks)?;
        if memory > self.max_memory_bytes {
            return None;
        }
        let (Some(salt), Some(expected)) = (parsed.salt, parsed.hash) else {
            return None;
        };
        if salt.len() > MAX_SALT_BYTES
            || !(MIN_HASH_BYTES..=MAX_HASH_BYTES).contains(&expected.len())
        {
            return None;
        }
        let params = Params::new(u8::try_from(log_n).ok()?, block_size, parallelism).ok()?;
        Some(ScryptParsed {
            params,
            salt,
            expected,
        })
    }
}

#[async_trait]
impl LegacyPasswordVerifier for ScryptVerifier {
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
        let hashed = scrypt(
            password.as_bytes(),
            &parsed.salt,
            &parsed.params,
            &mut derived,
        );
        Ok(hashed.is_ok() && constant_time_eq(&derived, &parsed.expected))
    }
}
