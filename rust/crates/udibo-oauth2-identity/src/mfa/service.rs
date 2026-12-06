//! The MFA orchestrator: TOTP enrollment and verification plus recovery
//! codes, over an application-owned [`MfaStore`].

use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::secret::SecretString;

use super::recovery_codes::{
    DEFAULT_RECOVERY_CODE_COUNT, RECOVERY_CODE_LENGTH, generate_recovery_codes, hash_recovery_code,
    normalize_recovery_code,
};
use super::totp::{
    TotpKey, TotpSettings, TotpVerification, build_otpauth_uri, generate_totp_secret,
    verify_totp_code,
};
use crate::error::{IdentityError, IdentityErrorCode};
use crate::events::{
    IdentityEvent, IdentityEventHook, MfaFailureReason, MfaMethod, dispatch_identity_event,
};
use crate::rate_limit::{
    DefaultRateLimiter, MemoryRateLimitStore, ProtectionMode, RateLimitReport, RateLimiter,
    enforce_rate_limit,
};

/// A user's TOTP state as the store keeps it. The secrets are symmetric
/// keys: encrypt them at rest. A record holds a pending secret, an active
/// one, or both while a replacement enrollment is in progress.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MfaTotpRecord {
    /// The active, confirmed secret, as base32.
    pub secret_base32: Option<SecretString>,
    /// The highest time step a code was accepted for: the replay guard.
    /// Present whenever `secret_base32` is.
    pub last_step: Option<u64>,
    /// A generated secret awaiting [`MfaService::confirm_enrollment`].
    pub pending_secret_base32: Option<SecretString>,
}

impl MfaTotpRecord {
    /// A record from its stored fields.
    pub fn new(
        secret_base32: Option<SecretString>,
        last_step: Option<u64>,
        pending_secret_base32: Option<SecretString>,
    ) -> Self {
        Self {
            secret_base32,
            last_step,
            pending_secret_base32,
        }
    }
}

/// Application-owned persistence for [`MfaService`], keyed by user id.
/// [`MemoryMfaStore`] is the in-memory implementation; check yours with
/// `udibo_oauth2_testing`'s `run_mfa_store_contract_tests!`.
///
/// [`activate_totp`](Self::activate_totp),
/// [`advance_last_step`](Self::advance_last_step) and
/// [`consume_recovery_hash`](Self::consume_recovery_hash) are the design's
/// concurrency guards and must be atomic: a conditional `UPDATE` or
/// `DELETE`, never a read then a write.
#[async_trait]
pub trait MfaStore: Send + Sync {
    /// The user's TOTP record, or `None`.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn get_totp(&self, user_id: &str) -> Result<Option<MfaTotpRecord>, IdentityError>;

    /// Saves a pending secret, keeping any active credential; a repeat call
    /// replaces the pending secret.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn set_pending_totp(
        &self,
        user_id: &str,
        secret_base32: &str,
    ) -> Result<(), IdentityError>;

    /// Atomically promotes the pending secret to active only when it still
    /// equals `secret_base32`: sets the secret and `last_step`, clears the
    /// pending value and answers `true`. Answers `false`, changing nothing,
    /// when no secret is pending or a newer enrollment replaced it.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn activate_totp(
        &self,
        user_id: &str,
        secret_base32: &str,
        last_step: u64,
    ) -> Result<bool, IdentityError>;

    /// Deletes the user's TOTP record, active and pending.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn clear_totp(&self, user_id: &str) -> Result<(), IdentityError>;

    /// Atomically stores `step` and answers `true` only when it is above the
    /// stored `last_step` (`... WHERE last_step < $step`); `false` otherwise,
    /// or when the user has no record.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn advance_last_step(&self, user_id: &str, step: u64) -> Result<bool, IdentityError>;

    /// The user's unused recovery-code hashes, empty when none.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn get_recovery_hashes(&self, user_id: &str) -> Result<Vec<String>, IdentityError>;

    /// Replaces the user's recovery-code hashes with exactly `hashes` (empty
    /// to clear). The service issues codes only once the credential is
    /// active, so a store may keep them on the credential's record and drop
    /// a write for a user without one.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn set_recovery_hashes(
        &self,
        user_id: &str,
        hashes: &[String],
    ) -> Result<(), IdentityError>;

    /// Atomically deletes one stored hash and answers whether it existed.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn consume_recovery_hash(&self, user_id: &str, hash: &str)
    -> Result<bool, IdentityError>;
}

/// What [`MfaService::start_enrollment`] answers. `Debug` redacts both
/// fields, since each carries the secret.
#[derive(Clone)]
#[non_exhaustive]
pub struct MfaEnrollmentStart {
    /// The pending secret as base32, for manual entry.
    pub base32: SecretString,
    /// The `otpauth://` URI to render as a QR code.
    pub otpauth_uri: SecretString,
}

impl fmt::Debug for MfaEnrollmentStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollmentStart")
            .field("base32", &self.base32)
            .field("otpauth_uri", &self.otpauth_uri)
            .finish()
    }
}

/// What [`MfaService::confirm_enrollment`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MfaEnrollmentConfirmation {
    /// A wrong code, no pending enrollment, or one replaced concurrently.
    NotConfirmed,
    /// The secret is active.
    Confirmed {
        /// The recovery codes, to show the user exactly once; only their
        /// hashes are stored.
        recovery_codes: Vec<SecretString>,
    },
}

/// What [`MfaService::verify`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MfaVerification {
    /// Refused: [`Replayed`](MfaFailureReason::Replayed) for a valid TOTP
    /// code whose step was spent, [`Invalid`](MfaFailureReason::Invalid)
    /// otherwise (including a user with no active credential).
    Failed(MfaFailureReason),
    /// A TOTP code verified.
    Totp,
    /// A recovery code verified and is now spent.
    Recovery {
        /// Unused codes left, counted from the set read just before this one
        /// was burned.
        remaining_recovery_codes: u32,
    },
}

/// A user's TOTP enrollment stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MfaEnrollmentStatus {
    /// No credential and no enrollment in progress.
    None,
    /// [`MfaService::start_enrollment`] ran and confirmation has not; resume
    /// rather than mint a new secret.
    Pending,
    /// A confirmed credential.
    Active,
}

/// TOTP enrollment, verification and recovery codes over an
/// application-owned [`MfaStore`].
///
/// [`start_enrollment`](Self::start_enrollment) stores a pending secret
/// that [`verify`](Self::verify) ignores;
/// [`confirm_enrollment`](Self::confirm_enrollment) activates it and issues
/// recovery codes; `verify` accepts a TOTP code (refusing replays) or a
/// recovery code (burning it). Replacing an active credential needs
/// [`disable`](Self::disable) first: put that route behind a fresh sign-in.
///
/// ```
/// use std::sync::Arc;
/// use udibo_oauth2_identity::mfa::{MemoryMfaStore, MfaEnrollmentStatus, MfaService};
///
/// # futures_executor::block_on(async {
/// let mfa = MfaService::new(Arc::new(MemoryMfaStore::new()));
/// let start = mfa.start_enrollment("u1", "Example", "a@b.co").await?;
/// assert!(start.otpauth_uri.expose_secret().starts_with("otpauth://totp/Example:a%40b.co?"));
/// assert_eq!(mfa.enrollment_status("u1").await?, MfaEnrollmentStatus::Pending);
/// # Ok::<(), udibo_oauth2_identity::error::IdentityError>(())
/// # }).unwrap();
/// ```
pub struct MfaService {
    store: Arc<dyn MfaStore>,
    totp: TotpSettings,
    windows: u32,
    recovery_code_count: NonZeroUsize,
    rate_limiter: Arc<dyn RateLimiter>,
    own_rate_limiter: bool,
    enforce: bool,
    event_hook: Option<Arc<dyn IdentityEventHook>>,
    clock: Arc<dyn Clock>,
}

fn memory_rate_limiter(clock: Arc<dyn Clock>) -> Arc<dyn RateLimiter> {
    Arc::new(DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new())).with_clock(clock))
}

impl fmt::Debug for MfaService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaService")
            .field("totp", &self.totp)
            .field("windows", &self.windows)
            .field("recovery_code_count", &self.recovery_code_count)
            .field("own_rate_limiter", &self.own_rate_limiter)
            .field("enforce", &self.enforce)
            .finish_non_exhaustive()
    }
}

impl MfaService {
    /// A service over `store`: 6-digit SHA-1 codes every 30 seconds, one
    /// step of skew each way, 10 recovery codes, and 10 checks per user per
    /// 15 minutes counted in this process's memory (see
    /// [`with_rate_limiter`](Self::with_rate_limiter)).
    pub fn new(store: Arc<dyn MfaStore>) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        Self {
            store,
            totp: TotpSettings::default(),
            windows: 1,
            recovery_code_count: DEFAULT_RECOVERY_CODE_COUNT,
            rate_limiter: memory_rate_limiter(Arc::clone(&clock)),
            own_rate_limiter: false,
            enforce: true,
            event_hook: None,
            clock,
        }
    }

    /// The TOTP shape for every credential. Set it once: changing it later
    /// breaks codes from authenticators already enrolled.
    #[must_use]
    pub fn with_totp(mut self, settings: TotpSettings) -> Self {
        self.totp = settings;
        self
    }

    /// Steps of clock skew accepted on each side of the current one. Keep it
    /// small: each extra step widens the guessing surface.
    #[must_use]
    pub fn with_windows(mut self, windows: u32) -> Self {
        self.windows = windows;
        self
    }

    /// How many recovery codes to issue on confirmation and regeneration.
    #[must_use]
    pub fn with_recovery_code_count(mut self, count: NonZeroUsize) -> Self {
        self.recovery_code_count = count;
        self
    }

    /// Throttles [`verify`](Self::verify) and
    /// [`confirm_enrollment`](Self::confirm_enrollment) per user
    /// (`mfa:verify:<user id>`); a success resets the window. A limiter whose
    /// check fails refuses under [`ProtectionMode::Enforce`]. Without one the
    /// service counts 10 checks per user per 15 minutes in its own memory, so
    /// behind a load balancer pass a limiter over a store every instance
    /// shares.
    #[must_use]
    pub fn with_rate_limiter(mut self, limiter: Arc<dyn RateLimiter>) -> Self {
        self.rate_limiter = limiter;
        self.own_rate_limiter = true;
        self
    }

    /// [`ProtectionMode::LogOnly`] reports the limit without refusing.
    #[must_use]
    pub fn with_protection_mode(mut self, mode: ProtectionMode) -> Self {
        self.enforce = mode == ProtectionMode::Enforce;
        self
    }

    /// Receives the `mfa.*` events.
    #[must_use]
    pub fn with_event_hook(mut self, hook: Arc<dyn IdentityEventHook>) -> Self {
        self.event_hook = Some(hook);
        self
    }

    /// The time source for TOTP steps.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        if !self.own_rate_limiter {
            self.rate_limiter = memory_rate_limiter(Arc::clone(&clock));
        }
        self.clock = clock;
        self
    }

    /// Starts TOTP enrollment: stores a fresh pending secret (replacing any
    /// earlier pending one) and answers what the enrollment screen shows.
    ///
    /// # Errors
    ///
    /// `mfa_already_enrolled` when an active credential exists, or a store
    /// failure.
    pub async fn start_enrollment(
        &self,
        user_id: &str,
        issuer: &str,
        account_name: &str,
    ) -> Result<MfaEnrollmentStart, IdentityError> {
        assert_not_enrolled(self.store.get_totp(user_id).await?.as_ref())?;
        let generated = generate_totp_secret();
        let base32 = generated.base32;
        self.store
            .set_pending_totp(user_id, base32.expose_secret())
            .await?;
        let otpauth_uri =
            build_otpauth_uri(base32.expose_secret(), issuer, account_name, &self.totp)?;
        Ok(MfaEnrollmentStart {
            base32,
            otpauth_uri: SecretString::new(otpauth_uri),
        })
    }

    /// Confirms enrollment with a code from the pending secret: activates
    /// it, stores a fresh recovery set and answers the codes. Guesses count
    /// toward [`verify`](Self::verify)'s window. When storing the recovery
    /// codes fails, the credential is cleared and that failure returned; when
    /// clearing fails too, its failure is returned and the credential stays
    /// active without recovery codes.
    ///
    /// # Errors
    ///
    /// `rate_limited`, `mfa_already_enrolled`, or a store failure.
    pub async fn confirm_enrollment(
        &self,
        user_id: &str,
        code: &str,
    ) -> Result<MfaEnrollmentConfirmation, IdentityError> {
        self.throttle(user_id).await?;
        let record = self.store.get_totp(user_id).await?;
        assert_not_enrolled(record.as_ref())?;
        let Some(pending) = record
            .and_then(|record| record.pending_secret_base32)
            .filter(|secret| !secret.is_empty())
        else {
            return Ok(MfaEnrollmentConfirmation::NotConfirmed);
        };
        let TotpVerification::Valid { matched_step } = verify_totp_code(
            TotpKey::Base32(pending.expose_secret()),
            code,
            self.clock.now(),
            &self.totp,
            self.windows,
        )?
        else {
            return Ok(MfaEnrollmentConfirmation::NotConfirmed);
        };
        if !self
            .store
            .activate_totp(user_id, pending.expose_secret(), matched_step)
            .await?
        {
            return Ok(MfaEnrollmentConfirmation::NotConfirmed);
        }
        let recovery_codes = match self.issue_recovery_codes(user_id).await {
            Ok(codes) => codes,
            Err(error) => {
                self.store.clear_totp(user_id).await?;
                return Err(error);
            }
        };
        self.reset_throttle(user_id).await;
        self.emit(IdentityEvent::MfaEnrollmentConfirmed {
            user_id: user_id.to_owned(),
        })
        .await;
        Ok(MfaEnrollmentConfirmation::Confirmed { recovery_codes })
    }

    /// Verifies a second-factor code: as TOTP against the active secret,
    /// then as a recovery code, or only as `method` when given. An accepted
    /// TOTP code advances the replay guard; an accepted recovery code is
    /// burned. Without an active credential every code is refused.
    ///
    /// # Errors
    ///
    /// `rate_limited`, or a store failure.
    pub async fn verify(
        &self,
        user_id: &str,
        code: &str,
        method: Option<MfaMethod>,
    ) -> Result<MfaVerification, IdentityError> {
        self.throttle(user_id).await?;
        let Some(secret) = self
            .store
            .get_totp(user_id)
            .await?
            .and_then(|record| record.secret_base32)
            .filter(|secret| !secret.is_empty())
        else {
            return Ok(self.failed(user_id, MfaFailureReason::Invalid).await);
        };
        if method != Some(MfaMethod::Recovery)
            && let Some(outcome) = self.verify_totp(user_id, &secret, code).await?
        {
            return Ok(outcome);
        }
        if method != Some(MfaMethod::Totp)
            && let Some(outcome) = self.verify_recovery(user_id, code).await?
        {
            return Ok(outcome);
        }
        Ok(self.failed(user_id, MfaFailureReason::Invalid).await)
    }

    /// Whether the user has an active credential.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn is_enrolled(&self, user_id: &str) -> Result<bool, IdentityError> {
        Ok(self
            .store
            .get_totp(user_id)
            .await?
            .is_some_and(|record| record.secret_base32.is_some()))
    }

    /// The user's enrollment stage.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn enrollment_status(
        &self,
        user_id: &str,
    ) -> Result<MfaEnrollmentStatus, IdentityError> {
        Ok(match self.store.get_totp(user_id).await? {
            Some(record) if record.secret_base32.is_some() => MfaEnrollmentStatus::Active,
            Some(record) if record.pending_secret_base32.is_some() => MfaEnrollmentStatus::Pending,
            _ => MfaEnrollmentStatus::None,
        })
    }

    /// Removes the user's MFA: recovery codes first, then the secrets, so a
    /// partial failure leaves MFA on rather than old codes working. Put the
    /// route behind a fresh sign-in.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn disable(&self, user_id: &str) -> Result<(), IdentityError> {
        self.store.set_recovery_hashes(user_id, &[]).await?;
        self.store.clear_totp(user_id).await?;
        self.emit(IdentityEvent::MfaDisabled {
            user_id: user_id.to_owned(),
        })
        .await;
        Ok(())
    }

    /// Replaces the user's recovery codes and answers the new ones.
    ///
    /// # Errors
    ///
    /// `mfa_not_enrolled` without an active credential, or a store failure.
    pub async fn regenerate_recovery_codes(
        &self,
        user_id: &str,
    ) -> Result<Vec<SecretString>, IdentityError> {
        if !self.is_enrolled(user_id).await? {
            return Err(IdentityError::new(IdentityErrorCode::MfaNotEnrolled)
                .with_message("cannot regenerate recovery codes: MFA is not enrolled"));
        }
        let codes = self.issue_recovery_codes(user_id).await?;
        self.emit(IdentityEvent::MfaRecoveryCodesRegenerated {
            user_id: user_id.to_owned(),
        })
        .await;
        Ok(codes)
    }

    async fn verify_totp(
        &self,
        user_id: &str,
        secret: &SecretString,
        code: &str,
    ) -> Result<Option<MfaVerification>, IdentityError> {
        let TotpVerification::Valid { matched_step } = verify_totp_code(
            TotpKey::Base32(secret.expose_secret()),
            code,
            self.clock.now(),
            &self.totp,
            self.windows,
        )?
        else {
            return Ok(None);
        };
        if !self.store.advance_last_step(user_id, matched_step).await? {
            return Ok(Some(self.failed(user_id, MfaFailureReason::Replayed).await));
        }
        self.reset_throttle(user_id).await;
        self.emit(IdentityEvent::MfaVerifySucceeded {
            user_id: user_id.to_owned(),
            method: MfaMethod::Totp,
            remaining_recovery_codes: None,
        })
        .await;
        Ok(Some(MfaVerification::Totp))
    }

    async fn verify_recovery(
        &self,
        user_id: &str,
        code: &str,
    ) -> Result<Option<MfaVerification>, IdentityError> {
        if normalize_recovery_code(code).len() != RECOVERY_CODE_LENGTH {
            return Ok(None);
        }
        let hash = hash_recovery_code(code);
        let stored = self.store.get_recovery_hashes(user_id).await?;
        if !self.store.consume_recovery_hash(user_id, &hash).await? {
            return Ok(None);
        }
        let remaining = stored
            .iter()
            .filter(|candidate| **candidate != hash)
            .count();
        let remaining_recovery_codes = u32::try_from(remaining).unwrap_or(u32::MAX);
        self.reset_throttle(user_id).await;
        self.emit(IdentityEvent::MfaVerifySucceeded {
            user_id: user_id.to_owned(),
            method: MfaMethod::Recovery,
            remaining_recovery_codes: Some(remaining_recovery_codes),
        })
        .await;
        Ok(Some(MfaVerification::Recovery {
            remaining_recovery_codes,
        }))
    }

    async fn issue_recovery_codes(
        &self,
        user_id: &str,
    ) -> Result<Vec<SecretString>, IdentityError> {
        let generated = generate_recovery_codes(self.recovery_code_count);
        self.store
            .set_recovery_hashes(user_id, &generated.hashes)
            .await?;
        Ok(generated.codes)
    }

    async fn throttle(&self, user_id: &str) -> Result<(), IdentityError> {
        let event = |retry_after, enforced| IdentityEvent::MfaVerifyRateLimited {
            user_id: user_id.to_owned(),
            retry_after,
            enforced,
        };
        enforce_rate_limit(
            Some(&*self.rate_limiter),
            &rate_key(user_id),
            "too many MFA attempts",
            self.enforce,
            Some(RateLimitReport {
                event: &event,
                hook: self.event_hook.as_deref(),
                label: "mfa",
            }),
        )
        .await
    }

    async fn reset_throttle(&self, user_id: &str) {
        if let Err(error) = self.rate_limiter.reset(&rate_key(user_id)).await {
            tracing::error!(
                %error,
                "[@udibo/oauth2] MFA rate-limit reset failed; the window stays filled until it lapses"
            );
        }
    }

    async fn failed(&self, user_id: &str, reason: MfaFailureReason) -> MfaVerification {
        self.emit(IdentityEvent::MfaVerifyFailed {
            user_id: user_id.to_owned(),
            reason,
        })
        .await;
        MfaVerification::Failed(reason)
    }

    async fn emit(&self, event: IdentityEvent) {
        dispatch_identity_event(self.event_hook.as_deref(), "mfa", &event).await;
    }
}

fn rate_key(user_id: &str) -> String {
    format!("mfa:verify:{user_id}")
}

fn assert_not_enrolled(record: Option<&MfaTotpRecord>) -> Result<(), IdentityError> {
    if record
        .and_then(|record| record.secret_base32.as_ref())
        .is_some_and(|secret| !secret.is_empty())
    {
        return Err(IdentityError::new(IdentityErrorCode::MfaAlreadyEnrolled)
            .with_message("disable MFA before enrolling a new authenticator"));
    }
    Ok(())
}

#[derive(Default)]
struct MemoryMfaState {
    totp: HashMap<String, MfaTotpRecord>,
    recovery: HashMap<String, Vec<String>>,
}

/// An in-memory [`MfaStore`] for development and tests; state is lost on
/// restart.
#[derive(Default)]
pub struct MemoryMfaStore {
    state: Mutex<MemoryMfaState>,
}

impl fmt::Debug for MemoryMfaStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryMfaStore").finish_non_exhaustive()
    }
}

impl MemoryMfaStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryMfaState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl MfaStore for MemoryMfaStore {
    async fn get_totp(&self, user_id: &str) -> Result<Option<MfaTotpRecord>, IdentityError> {
        Ok(self.lock().totp.get(user_id).cloned())
    }

    async fn set_pending_totp(
        &self,
        user_id: &str,
        secret_base32: &str,
    ) -> Result<(), IdentityError> {
        self.lock()
            .totp
            .entry(user_id.to_owned())
            .or_default()
            .pending_secret_base32 = Some(SecretString::from(secret_base32));
        Ok(())
    }

    async fn activate_totp(
        &self,
        user_id: &str,
        secret_base32: &str,
        last_step: u64,
    ) -> Result<bool, IdentityError> {
        let mut state = self.lock();
        let pending = state
            .totp
            .get(user_id)
            .and_then(|record| record.pending_secret_base32.as_ref());
        if pending.map(SecretString::expose_secret) != Some(secret_base32) {
            return Ok(false);
        }
        state.totp.insert(
            user_id.to_owned(),
            MfaTotpRecord::new(
                Some(SecretString::from(secret_base32)),
                Some(last_step),
                None,
            ),
        );
        Ok(true)
    }

    async fn clear_totp(&self, user_id: &str) -> Result<(), IdentityError> {
        self.lock().totp.remove(user_id);
        Ok(())
    }

    async fn advance_last_step(&self, user_id: &str, step: u64) -> Result<bool, IdentityError> {
        let mut state = self.lock();
        let Some(record) = state.totp.get_mut(user_id) else {
            return Ok(false);
        };
        if record.last_step.is_some_and(|last| step <= last) {
            return Ok(false);
        }
        record.last_step = Some(step);
        Ok(true)
    }

    async fn get_recovery_hashes(&self, user_id: &str) -> Result<Vec<String>, IdentityError> {
        Ok(self
            .lock()
            .recovery
            .get(user_id)
            .cloned()
            .unwrap_or_default())
    }

    async fn set_recovery_hashes(
        &self,
        user_id: &str,
        hashes: &[String],
    ) -> Result<(), IdentityError> {
        self.lock()
            .recovery
            .insert(user_id.to_owned(), hashes.to_vec());
        Ok(())
    }

    async fn consume_recovery_hash(
        &self,
        user_id: &str,
        hash: &str,
    ) -> Result<bool, IdentityError> {
        let mut state = self.lock();
        let Some(hashes) = state.recovery.get_mut(user_id) else {
            return Ok(false);
        };
        match hashes.iter().position(|stored| stored == hash) {
            Some(index) => {
                hashes.remove(index);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}
