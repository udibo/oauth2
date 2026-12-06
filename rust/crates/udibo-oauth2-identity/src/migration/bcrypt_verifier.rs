use async_trait::async_trait;

use super::{DEFAULT_MAX_CONCURRENT, LegacyPasswordVerifier, PasswordNotCheckedError, VerifySlots};

const MIN_COST: u32 = 4;
const DEFAULT_MAX_COST: u32 = 15;

/// The [`LegacyPasswordVerifier`] for bcrypt hashes (`$2a$`, `$2b$` and
/// `$2y$`), behind the `bcrypt` feature.
///
/// A hash is recognized only when it is the 60-character modular-crypt form
/// with a two-digit cost from 4 up to the maximum (15 unless set with
/// [`with_max_cost`](Self::with_max_cost)). `$2x$`, the format for hashes
/// made by the broken 2011 implementation, is declined, which reads as a
/// wrong password. As every bcrypt implementation does, only the first 72
/// bytes of a password count.
///
/// One check at cost 15 takes about a second of CPU.
/// At most 4 checks run at once unless set with
/// [`with_max_concurrent`](Self::with_max_concurrent); one past the limit
/// answers [`PasswordNotCheckedError`]. The check runs on the calling task
/// and holds its worker for the whole computation, so on a multi-threaded
/// runtime implement [`LegacyPasswordVerifier`] over your runtime's blocking
/// pool (Tokio's `spawn_blocking`) and call this verifier there.
///
/// ```
/// use udibo_oauth2_identity::migration::{BcryptVerifier, LegacyPasswordVerifier};
///
/// let verifier = BcryptVerifier::new();
/// assert!(verifier.can_verify("$2b$04$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm"));
/// assert!(!verifier.can_verify("$2b$31$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm"));
/// ```
#[derive(Clone, Debug)]
pub struct BcryptVerifier {
    id: String,
    max_cost: u32,
    pub(super) slots: VerifySlots,
}

impl Default for BcryptVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl BcryptVerifier {
    /// A verifier with the id `"bcrypt"` and a maximum cost of 15.
    pub fn new() -> Self {
        Self {
            id: "bcrypt".to_owned(),
            max_cost: DEFAULT_MAX_COST,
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

    /// Sets the highest cost accepted, from 4 to 31. Each step doubles the
    /// work of one sign-in attempt.
    ///
    /// # Panics
    ///
    /// When `max_cost` is outside 4 to 31.
    #[must_use]
    pub fn with_max_cost(mut self, max_cost: u32) -> Self {
        assert!(
            (MIN_COST..=31).contains(&max_cost),
            "bcrypt max cost must be from 4 to 31"
        );
        self.max_cost = max_cost;
        self
    }

    fn recognizes(&self, phc: &str) -> bool {
        let [b'$', b'2', variant, b'$', tens, units, b'$', rest @ ..] = phc.as_bytes() else {
            return false;
        };
        if !matches!(variant, b'a' | b'b' | b'y')
            || !tens.is_ascii_digit()
            || !units.is_ascii_digit()
            || rest.len() != 53
            || !rest
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/'))
        {
            return false;
        }
        let cost = u32::from(tens - b'0') * 10 + u32::from(units - b'0');
        (MIN_COST..=self.max_cost).contains(&cost)
    }
}

#[async_trait]
impl LegacyPasswordVerifier for BcryptVerifier {
    fn id(&self) -> &str {
        &self.id
    }

    fn can_verify(&self, phc: &str) -> bool {
        self.recognizes(phc)
    }

    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
        if !self.recognizes(phc) {
            return Ok(false);
        }
        let _slot = self.slots.take(&self.id)?;
        Ok(::bcrypt::verify(password, phc).unwrap_or(false))
    }
}
