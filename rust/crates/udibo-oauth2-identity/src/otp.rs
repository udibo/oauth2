//! Email one-time codes: the "email me a code" half of passwordless sign-in,
//! and a reusable step-up factor.
//!
//! A short numeric code is guessable online, so every code carries an
//! attempt budget and is invalidated when it is spent. Codes are stored as
//! SHA-256 hashes bound to the email and purpose, compared in constant time;
//! the raw code exists only in the delivery call.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use indexmap::{IndexMap, IndexSet};
use std::num::NonZeroUsize;
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::{fill_random, sha256_hash, timing_safe_equal_string};
use udibo_oauth2::secret::SecretString;

use crate::encoding::{add_span, is_js_whitespace, js_trim, random_uuid};
use crate::error::IdentityError;
use crate::rate_limit::{ProtectionMode, RateLimiter, enforce_rate_limit};

// `random_uuid` issues UUIDv4 values, so the nil UUID cannot identify a real
// service-issued code and is safe for equalizing an unknown-record attempt.
const DUMMY_ATTEMPT_ID: &str = "00000000-0000-0000-0000-000000000000";

pub(crate) fn fold_email(email: &str) -> String {
    js_trim(email).to_lowercase()
}

/// The rate-limit key a code request is throttled under:
/// `otp:{purpose}:{email}`, the email trimmed and lowercased so casing
/// variants of one mailbox share a window.
pub fn otp_rate_key(purpose: &str, email: &str) -> String {
    format!("otp:{purpose}:{}", fold_email(email))
}

/// A stored one-time code. It holds the code's hash, never the code.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OtpRecord {
    /// An opaque unique id, the store's key.
    pub id: String,
    /// The email the code was issued to, trimmed and lowercased.
    pub email: String,
    /// What the code authorizes, such as `signin`.
    pub purpose: String,
    /// The account id this code was issued for, when account-bound. Stores
    /// persist it: a code verifies only for the subject it was issued with.
    pub subject: Option<String>,
    /// The code's hash, opaque to the store.
    pub code_hash: String,
    /// When the code expires.
    pub expires_at: SystemTime,
    /// Verification attempts recorded so far, each counted before the code
    /// is compared.
    pub attempts: u32,
    /// The attempt budget.
    pub max_attempts: u32,
    /// When the code was created.
    pub created_at: SystemTime,
}

impl OtpRecord {
    /// A record with no attempts.
    pub fn new(
        id: impl Into<String>,
        email: impl Into<String>,
        purpose: impl Into<String>,
        code_hash: impl Into<String>,
        expires_at: SystemTime,
        max_attempts: u32,
        created_at: SystemTime,
    ) -> Self {
        Self {
            id: id.into(),
            email: email.into(),
            purpose: purpose.into(),
            subject: None,
            code_hash: code_hash.into(),
            expires_at,
            attempts: 0,
            max_attempts,
            created_at,
        }
    }
}

/// App-owned persistence for [`EmailOtpService`]. "Active" means neither
/// consumed nor invalidated; expiry is the service's call. Check an
/// implementation with the `otp-store` contract suite in
/// `udibo-oauth2-testing`.
#[async_trait]
pub trait OtpStore: Send + Sync {
    /// Persists a new active record.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError>;

    /// The active record with the greatest `created_at` for `(email,
    /// purpose)`, expired or not.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn find_active(
        &self,
        email: &str,
        purpose: &str,
    ) -> Result<Option<OtpRecord>, IdentityError>;

    /// Increments the record's attempt count in one atomic operation and
    /// answers the new count, or 0 for an unknown id. Unknown ids must take
    /// the same atomic persistence path, not an in-process pre-check, because
    /// verification uses one to equalize missing-record and live-record
    /// failures.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn record_attempt(&self, id: &str) -> Result<u32, IdentityError>;

    /// Claims an active code: `true` only to the caller that removed it from
    /// the active set. A successful claim also deactivates every other
    /// active record for the pair created no later than it, in the same
    /// atomic operation.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn consume(&self, id: &str) -> Result<bool, IdentityError>;

    /// Deactivates the one record with this id, for a code whose send failed.
    /// A no-op for an unknown id.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError>;

    /// Deactivates every active record for `(email, purpose)`.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError>;
}

/// Sends a freshly minted code: the only place the raw code exists.
#[async_trait]
pub trait OtpDelivery: Send + Sync {
    /// Sends `code`, which expires at `expires_at` and is stored as
    /// `code_id`.
    ///
    /// # Errors
    ///
    /// A failed send. The code stays active; call
    /// [`EmailOtpService::invalidate_code`] with `code_id` if that matters.
    async fn deliver(
        &self,
        code: &SecretString,
        expires_at: SystemTime,
        code_id: &str,
    ) -> Result<(), IdentityError>;
}

/// What [`EmailOtpService::request`] answers after storing and delivering.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestedOtp {
    /// When the code expires.
    pub expires_at: SystemTime,
    /// The stored record's id.
    pub id: String,
}

/// The outcome of [`EmailOtpService::verify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerifyOtpResult {
    /// The code matched and is spent.
    Success,
    /// A wrong code, or no active code; indistinguishable on purpose.
    Invalid,
    /// The code is past its lifetime.
    Expired,
    /// This attempt spent the budget; the code is gone.
    Locked,
}

impl VerifyOtpResult {
    /// `success`, `invalid`, `expired` or `locked`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Invalid => "invalid",
            Self::Expired => "expired",
            Self::Locked => "locked",
        }
    }
}

fn generate_numeric_code(digits: NonZeroUsize) -> String {
    let digits = digits.get();
    let mut code = String::with_capacity(digits);
    while code.len() < digits {
        let mut bytes = vec![0u8; digits * 2];
        fill_random(&mut bytes);
        for byte in bytes {
            if byte < 250 && code.len() < digits {
                code.push(char::from(b'0' + byte % 10));
            }
        }
    }
    code
}

fn hash_otp_code(email: &str, purpose: &str, code: &str) -> String {
    sha256_hash(&format!("{purpose}\n{email}\n{code}"))
}

/// Issues and verifies short-lived numeric codes over an app-owned
/// [`OtpStore`]. One service can serve sign-in, step-up and verification
/// codes, told apart by purpose.
#[derive(Clone)]
pub struct EmailOtpService {
    store: Arc<dyn OtpStore>,
    digits: NonZeroUsize,
    ttl: Duration,
    max_attempts: u32,
    rate_limiter: Option<Arc<dyn RateLimiter>>,
    protection_mode: ProtectionMode,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for EmailOtpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailOtpService")
            .field("digits", &self.digits)
            .field("ttl", &self.ttl)
            .field("max_attempts", &self.max_attempts)
            .field("rate_limited", &self.rate_limiter.is_some())
            .field("protection_mode", &self.protection_mode)
            .finish_non_exhaustive()
    }
}

const DEFAULT_DIGITS: NonZeroUsize = match NonZeroUsize::new(6) {
    Some(digits) => digits,
    None => NonZeroUsize::MIN,
};

impl EmailOtpService {
    /// A service over `store`: 6-digit codes living 10 minutes with 5
    /// attempts, no throttle, on the system clock.
    pub fn new(store: Arc<dyn OtpStore>) -> Self {
        Self {
            store,
            digits: DEFAULT_DIGITS,
            ttl: Duration::from_secs(10 * 60),
            max_attempts: 5,
            rate_limiter: None,
            protection_mode: ProtectionMode::Enforce,
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets the code length in digits.
    #[must_use]
    pub fn with_digits(mut self, digits: NonZeroUsize) -> Self {
        self.digits = digits;
        self
    }

    /// Sets the code lifetime.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Sets the attempt budget.
    #[must_use]
    pub fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    /// Throttles [`request`](Self::request) per `(purpose, email)` under
    /// [`otp_rate_key`]. The identity service never sets this: it throttles
    /// its sign-in-code flow itself.
    #[must_use]
    pub fn with_rate_limiter(mut self, rate_limiter: Arc<dyn RateLimiter>) -> Self {
        self.rate_limiter = Some(rate_limiter);
        self
    }

    /// Sets whether a throttled request is refused or only reported.
    #[must_use]
    pub fn with_protection_mode(mut self, protection_mode: ProtectionMode) -> Self {
        self.protection_mode = protection_mode;
        self
    }

    /// Sets the clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Mints a code for `(email, purpose)`: invalidates any active code,
    /// stores the new code's hash and hands the code to `delivery`.
    ///
    /// # Errors
    ///
    /// `rate_limited` when the throttle refuses (nothing is stored or sent),
    /// a store failure, or the delivery's error, after which the stored code
    /// stays active.
    pub async fn request(
        &self,
        email: &str,
        purpose: &str,
        delivery: &dyn OtpDelivery,
    ) -> Result<RequestedOtp, IdentityError> {
        self.request_for_subject(email, purpose, None, delivery)
            .await
    }

    /// Issues a code bound to `subject`, the local account it is meant for.
    ///
    /// [`verify_for_subject`](Self::verify_for_subject) accepts the code only
    /// with the same subject, and [`verify`](Self::verify) only when `subject`
    /// is `None`. Stores must persist [`OtpRecord::subject`].
    ///
    /// # Errors
    ///
    /// The same as [`request`](Self::request).
    pub async fn request_for_subject(
        &self,
        email: &str,
        purpose: &str,
        subject: Option<&str>,
        delivery: &dyn OtpDelivery,
    ) -> Result<RequestedOtp, IdentityError> {
        let email = fold_email(email);
        enforce_rate_limit(
            self.rate_limiter.as_deref(),
            &otp_rate_key(purpose, &email),
            "too many code requests",
            self.protection_mode == ProtectionMode::Enforce,
            None,
        )
        .await?;
        self.store.invalidate(&email, purpose).await?;
        let code = SecretString::new(generate_numeric_code(self.digits));
        let now = self.clock.now();
        let expires_at = add_span(now, self.ttl);
        let id = random_uuid();
        let mut record = OtpRecord::new(
            id.clone(),
            email.clone(),
            purpose,
            hash_otp_code(&email, purpose, code.expose_secret()),
            expires_at,
            self.max_attempts,
            now,
        );
        record.subject = subject.map(str::to_owned);
        self.store.create(record).await?;
        delivery.deliver(&code, expires_at, &id).await?;
        Ok(RequestedOtp { expires_at, id })
    }

    /// Drops every active code for `(email, purpose)`. Not for a failed send,
    /// which could drop a newer code a retry already delivered: use
    /// [`invalidate_code`](Self::invalidate_code) there.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError> {
        self.store.invalidate(&fold_email(email), purpose).await
    }

    /// Drops exactly the code with this id. A no-op for an unknown id.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn invalidate_code(&self, id: &str) -> Result<(), IdentityError> {
        self.store.invalidate_by_id(id).await
    }

    /// Checks a submitted code, whitespace ignored, against the active
    /// record for `(email, purpose)`. A missing record reserves an attempt on
    /// a sentinel unknown id, equalizing persistence work without touching a
    /// real budget. A live attempt is counted before the compare, so at most
    /// the budget's worth of guesses ever reach it; spending the budget
    /// invalidates the code, and success consumes it.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn verify(
        &self,
        email: &str,
        purpose: &str,
        code: &str,
    ) -> Result<VerifyOtpResult, IdentityError> {
        self.verify_for_subject(email, purpose, None, code).await
    }

    /// Verifies a code issued by
    /// [`request_for_subject`](Self::request_for_subject).
    ///
    /// A code issued for another subject is refused as
    /// [`VerifyOtpResult::Invalid`], recording the same attempt as a missing
    /// code.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn verify_for_subject(
        &self,
        email: &str,
        purpose: &str,
        subject: Option<&str>,
        code: &str,
    ) -> Result<VerifyOtpResult, IdentityError> {
        let email = fold_email(email);
        let code: String = code.chars().filter(|c| !is_js_whitespace(*c)).collect();
        let submitted = hash_otp_code(&email, purpose, &code);
        let Some(record) = self.store.find_active(&email, purpose).await? else {
            self.store.record_attempt(DUMMY_ATTEMPT_ID).await?;
            timing_safe_equal_string(&submitted, &submitted);
            return Ok(VerifyOtpResult::Invalid);
        };
        if record.subject.as_deref() != subject {
            self.store.record_attempt(DUMMY_ATTEMPT_ID).await?;
            timing_safe_equal_string(&submitted, &submitted);
            return Ok(VerifyOtpResult::Invalid);
        }
        if record.expires_at <= self.clock.now() {
            return Ok(VerifyOtpResult::Expired);
        }
        let attempts = self.store.record_attempt(&record.id).await?;
        if attempts > record.max_attempts {
            self.store.invalidate(&email, purpose).await?;
            return Ok(VerifyOtpResult::Locked);
        }
        if timing_safe_equal_string(&record.code_hash, &submitted) {
            return Ok(if self.store.consume(&record.id).await? {
                VerifyOtpResult::Success
            } else {
                VerifyOtpResult::Invalid
            });
        }
        if attempts == record.max_attempts {
            self.store.invalidate(&email, purpose).await?;
            return Ok(VerifyOtpResult::Locked);
        }
        Ok(VerifyOtpResult::Invalid)
    }
}

#[derive(Debug, Default)]
struct OtpState {
    records: IndexMap<String, OtpRecord>,
    active: IndexSet<String>,
}

/// An in-memory [`OtpStore`] for development and tests.
#[derive(Debug, Default)]
pub struct MemoryOtpStore {
    state: Mutex<OtpState>,
}

impl MemoryOtpStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, OtpState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl OtpStore for MemoryOtpStore {
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError> {
        let mut state = self.lock();
        state.active.insert(record.id.clone());
        state.records.insert(record.id.clone(), record);
        Ok(())
    }

    async fn find_active(
        &self,
        email: &str,
        purpose: &str,
    ) -> Result<Option<OtpRecord>, IdentityError> {
        let state = self.lock();
        let mut latest: Option<&OtpRecord> = None;
        for id in &state.active {
            if let Some(record) = state.records.get(id)
                && record.email == email
                && record.purpose == purpose
                && latest.is_none_or(|latest| record.created_at >= latest.created_at)
            {
                latest = Some(record);
            }
        }
        Ok(latest.cloned())
    }

    async fn record_attempt(&self, id: &str) -> Result<u32, IdentityError> {
        Ok(self.lock().records.get_mut(id).map_or(0, |record| {
            record.attempts += 1;
            record.attempts
        }))
    }

    async fn consume(&self, id: &str) -> Result<bool, IdentityError> {
        let mut state = self.lock();
        let Some(claimed) = state.records.get(id).cloned() else {
            return Ok(false);
        };
        if !state.active.shift_remove(id) {
            return Ok(false);
        }
        let OtpState { records, active } = &mut *state;
        active.retain(|active_id| {
            records.get(active_id).is_none_or(|record| {
                record.email != claimed.email
                    || record.purpose != claimed.purpose
                    || record.created_at > claimed.created_at
            })
        });
        Ok(true)
    }

    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError> {
        self.lock().active.shift_remove(id);
        Ok(())
    }

    async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError> {
        let mut state = self.lock();
        let OtpState { records, active } = &mut *state;
        active.retain(|id| {
            records
                .get(id)
                .is_none_or(|record| record.email != email || record.purpose != purpose)
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests;
