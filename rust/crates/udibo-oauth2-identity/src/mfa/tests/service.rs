//! Ported from `typescript/src/identity/mfa/service.test.ts`, case for case.
//! "rejects unusable configuration at construction" checks values the Rust
//! types (`NonZeroU32`, `u32`, `NonZeroUsize`) cannot hold. The two "limiter's
//! reset throws" cases assert the outcome; TypeScript also counts one
//! `console.error`, which here is a `tracing` event.

use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
use futures_executor::block_on;
use futures_util::future::join;
use udibo_oauth2::secret::SecretString;

use crate::error::{IdentityError, IdentityErrorCode};
use crate::events::{IdentityEvent, IdentityEventHook, MfaFailureReason, MfaMethod};
use crate::mfa::*;
use crate::rate_limit::{
    DefaultRateLimiter, MemoryRateLimitStore, ProtectionMode, RateLimitResult, RateLimiter,
};
use crate::test_support::ManualClock;

const PERIOD: Duration = Duration::from_secs(30);

fn run<T>(future: impl Future<Output = T>) -> T {
    block_on(future)
}

async fn pause() {
    let mut yielded = false;
    std::future::poll_fn(|context| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            context.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

fn store_error() -> IdentityError {
    IdentityError::unexpected(std::io::Error::other("db down"))
}

/// A [`MemoryMfaStore`] with switchable faults and call counts.
#[derive(Default)]
struct FaultyStore {
    inner: MemoryMfaStore,
    fail_clear: AtomicBool,
    fail_get_recovery: AtomicBool,
    fail_set_recovery: AtomicBool,
    consume_calls: AtomicUsize,
    slow_reads: AtomicBool,
    reads: AtomicUsize,
}

#[async_trait]
impl MfaStore for FaultyStore {
    async fn get_totp(&self, user_id: &str) -> Result<Option<MfaTotpRecord>, IdentityError> {
        self.inner.get_totp(user_id).await
    }

    async fn set_pending_totp(&self, user_id: &str, secret: &str) -> Result<(), IdentityError> {
        self.inner.set_pending_totp(user_id, secret).await
    }

    async fn activate_totp(
        &self,
        user_id: &str,
        secret: &str,
        last_step: u64,
    ) -> Result<bool, IdentityError> {
        self.inner.activate_totp(user_id, secret, last_step).await
    }

    async fn clear_totp(&self, user_id: &str) -> Result<(), IdentityError> {
        if self.fail_clear.load(Ordering::SeqCst) {
            return Err(store_error());
        }
        self.inner.clear_totp(user_id).await
    }

    async fn advance_last_step(&self, user_id: &str, step: u64) -> Result<bool, IdentityError> {
        self.inner.advance_last_step(user_id, step).await
    }

    async fn get_recovery_hashes(&self, user_id: &str) -> Result<Vec<String>, IdentityError> {
        if self.fail_get_recovery.load(Ordering::SeqCst) {
            return Err(store_error());
        }
        let hashes = self.inner.get_recovery_hashes(user_id).await?;
        if self.slow_reads.load(Ordering::SeqCst) {
            self.reads.fetch_add(1, Ordering::SeqCst);
            while self.reads.load(Ordering::SeqCst) < 2 {
                pause().await;
            }
        }
        Ok(hashes)
    }

    async fn set_recovery_hashes(
        &self,
        user_id: &str,
        hashes: &[String],
    ) -> Result<(), IdentityError> {
        if self.fail_set_recovery.load(Ordering::SeqCst) {
            return Err(store_error());
        }
        self.inner.set_recovery_hashes(user_id, hashes).await
    }

    async fn consume_recovery_hash(
        &self,
        user_id: &str,
        hash: &str,
    ) -> Result<bool, IdentityError> {
        self.consume_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.consume_recovery_hash(user_id, hash).await
    }
}

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<IdentityEvent>>>);

impl Events {
    fn hook(&self) -> Arc<dyn IdentityEventHook> {
        let events = self.0.clone();
        Arc::new(move |event: &IdentityEvent| events.lock().unwrap().push(event.clone()))
    }

    fn all(&self) -> Vec<IdentityEvent> {
        self.0.lock().unwrap().clone()
    }

    fn kinds(&self) -> Vec<&'static str> {
        self.all().iter().map(IdentityEvent::kind).collect()
    }
}

struct Setup {
    mfa: MfaService,
    store: Arc<FaultyStore>,
    clock: Arc<ManualClock>,
}

fn setup_with(configure: impl FnOnce(MfaService) -> MfaService) -> Setup {
    let store = Arc::new(FaultyStore::default());
    let clock = ManualClock::new();
    let mfa = configure(MfaService::new(store.clone()).with_clock(clock.clone()));
    Setup { mfa, store, clock }
}

fn setup() -> Setup {
    setup_with(|mfa| mfa)
}

fn limiter(limit: u64, window: Duration, clock: &Arc<ManualClock>) -> Arc<DefaultRateLimiter> {
    Arc::new(
        DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new()))
            .with_limit(limit)
            .with_window(window)
            .with_clock(clock.clone()),
    )
}

fn limited(limit: u64, window: Duration) -> Setup {
    let clock = ManualClock::new();
    let store = Arc::new(FaultyStore::default());
    let mfa = MfaService::new(store.clone())
        .with_clock(clock.clone())
        .with_rate_limiter(limiter(limit, window, &clock));
    Setup { mfa, store, clock }
}

fn code_with(secret: &SecretString, clock: &ManualClock, settings: &TotpSettings) -> String {
    use udibo_oauth2::clock::Clock;
    generate_totp_code(
        TotpKey::Base32(secret.expose_secret()),
        clock.now(),
        settings,
    )
    .unwrap()
}

fn code(secret: &SecretString, clock: &ManualClock) -> String {
    code_with(secret, clock, &TotpSettings::default())
}

async fn start(mfa: &MfaService, user_id: &str) -> MfaEnrollmentStart {
    mfa.start_enrollment(user_id, "Udibo", &format!("{user_id}@example.com"))
        .await
        .unwrap()
}

struct Enrolled {
    base32: SecretString,
    recovery_codes: Vec<SecretString>,
}

async fn enroll(mfa: &MfaService, clock: &ManualClock, user_id: &str) -> Enrolled {
    let started = start(mfa, user_id).await;
    let confirmation = mfa
        .confirm_enrollment(user_id, &code(&started.base32, clock))
        .await
        .unwrap();
    let MfaEnrollmentConfirmation::Confirmed { recovery_codes } = confirmation else {
        panic!("expected a confirmed enrollment");
    };
    Enrolled {
        base32: started.base32,
        recovery_codes,
    }
}

fn recovered(remaining: u32) -> MfaVerification {
    MfaVerification::Recovery {
        remaining_recovery_codes: remaining,
    }
}

const INVALID: MfaVerification = MfaVerification::Failed(MfaFailureReason::Invalid);
const REPLAYED: MfaVerification = MfaVerification::Failed(MfaFailureReason::Replayed);

fn confirmed_codes(confirmation: MfaEnrollmentConfirmation) -> Vec<SecretString> {
    match confirmation {
        MfaEnrollmentConfirmation::Confirmed { recovery_codes } => recovery_codes,
        other => panic!("expected a confirmed enrollment, got {other:?}"),
    }
}

#[test]
fn runs_the_full_lifecycle_enroll_verify_replay_reject_recover_regenerate_disable() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let started = start(&mfa, "u1").await;
        assert!(
            started
                .otpauth_uri
                .expose_secret()
                .contains(&format!("secret={}", started.base32.expose_secret()))
        );
        assert!(!mfa.is_enrolled("u1").await.unwrap());

        let codes = confirmed_codes(
            mfa.confirm_enrollment("u1", &code(&started.base32, &clock))
                .await
                .unwrap(),
        );
        assert_eq!(codes.len(), 10);
        assert!(mfa.is_enrolled("u1").await.unwrap());

        clock.advance(PERIOD);
        let current = code(&started.base32, &clock);
        assert_eq!(
            mfa.verify("u1", &current, None).await.unwrap(),
            MfaVerification::Totp
        );
        assert_eq!(mfa.verify("u1", &current, None).await.unwrap(), REPLAYED);

        clock.advance(PERIOD);
        assert_eq!(
            mfa.verify("u1", &code(&started.base32, &clock), None)
                .await
                .unwrap(),
            MfaVerification::Totp
        );

        let recovery = codes[0].expose_secret();
        assert_eq!(
            mfa.verify("u1", recovery, None).await.unwrap(),
            recovered(9)
        );
        assert_eq!(mfa.verify("u1", recovery, None).await.unwrap(), INVALID);

        let regenerated = mfa.regenerate_recovery_codes("u1").await.unwrap();
        assert_eq!(regenerated.len(), 10);
        assert_eq!(
            mfa.verify("u1", codes[1].expose_secret(), None)
                .await
                .unwrap(),
            INVALID
        );
        assert_eq!(
            mfa.verify("u1", regenerated[0].expose_secret(), None)
                .await
                .unwrap(),
            recovered(9)
        );

        mfa.disable("u1").await.unwrap();
        assert!(!mfa.is_enrolled("u1").await.unwrap());
        clock.advance(PERIOD);
        assert_eq!(
            mfa.verify("u1", &code(&started.base32, &clock), None)
                .await
                .unwrap(),
            INVALID
        );
        assert_eq!(
            mfa.verify("u1", regenerated[1].expose_secret(), None)
                .await
                .unwrap(),
            INVALID
        );
    });
}

#[test]
fn accepts_recovery_codes_in_any_case_and_without_separators() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;
        let submitted = enrolled.recovery_codes[0]
            .expose_secret()
            .to_lowercase()
            .replace('-', "");
        assert_eq!(
            mfa.verify("u1", &submitted, None).await.unwrap(),
            recovered(9)
        );
    });
}

#[test]
fn ignores_a_pending_secret_in_verify_until_enrollment_is_confirmed() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let started = start(&mfa, "u1").await;
        assert_eq!(
            mfa.verify("u1", &code(&started.base32, &clock), None)
                .await
                .unwrap(),
            INVALID
        );
    });
}

#[test]
fn rejects_a_wrong_confirmation_code_and_stays_unenrolled() {
    run(async {
        let Setup { mfa, .. } = setup();
        start(&mfa, "u1").await;
        assert_eq!(
            mfa.confirm_enrollment("u1", "000000").await.unwrap(),
            MfaEnrollmentConfirmation::NotConfirmed
        );
        assert!(!mfa.is_enrolled("u1").await.unwrap());
    });
}

#[test]
fn rejects_confirmation_when_no_enrollment_is_pending() {
    run(async {
        let Setup { mfa, .. } = setup();
        assert_eq!(
            mfa.confirm_enrollment("u1", "123456").await.unwrap(),
            MfaEnrollmentConfirmation::NotConfirmed
        );
    });
}

#[test]
fn refuses_enrollment_while_an_active_credential_exists() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        enroll(&mfa, &clock, "u1").await;

        let start_error = mfa
            .start_enrollment("u1", "Udibo", "u1@example.com")
            .await
            .unwrap_err();
        assert_eq!(start_error.code(), IdentityErrorCode::MfaAlreadyEnrolled);

        let confirm_error = mfa.confirm_enrollment("u1", "000000").await.unwrap_err();
        assert_eq!(confirm_error.code(), IdentityErrorCode::MfaAlreadyEnrolled);
    });
}

#[test]
fn allows_a_fresh_enrollment_after_disable() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let old = enroll(&mfa, &clock, "u1").await.base32;
        mfa.disable("u1").await.unwrap();

        clock.advance(PERIOD);
        let new = enroll(&mfa, &clock, "u1").await.base32;
        assert_ne!(new, old);
        clock.advance(PERIOD);
        assert_eq!(
            mfa.verify("u1", &code(&new, &clock), None).await.unwrap(),
            MfaVerification::Totp
        );
        assert_eq!(
            mfa.verify("u1", &code(&old, &clock), None).await.unwrap(),
            INVALID
        );
    });
}

#[test]
fn does_not_confirm_with_a_code_for_a_pending_secret_that_was_replaced() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let first = start(&mfa, "u1").await;
        let first_code = code(&first.base32, &clock);
        start(&mfa, "u1").await;
        assert_eq!(
            mfa.confirm_enrollment("u1", &first_code).await.unwrap(),
            MfaEnrollmentConfirmation::NotConfirmed
        );
        assert!(!mfa.is_enrolled("u1").await.unwrap());
    });
}

#[test]
fn rejects_the_confirmation_code_if_replayed_as_the_first_verification() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let started = start(&mfa, "u1").await;
        let current = code(&started.base32, &clock);
        confirmed_codes(mfa.confirm_enrollment("u1", &current).await.unwrap());
        assert_eq!(mfa.verify("u1", &current, None).await.unwrap(), REPLAYED);
    });
}

#[test]
fn scopes_verification_to_the_requested_method() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;
        let recovery = enrolled.recovery_codes[0].expose_secret();

        assert_eq!(
            mfa.verify("u1", recovery, Some(MfaMethod::Totp))
                .await
                .unwrap(),
            INVALID
        );
        assert_eq!(
            mfa.verify("u1", recovery, None).await.unwrap(),
            recovered(9)
        );

        clock.advance(PERIOD);
        assert_eq!(
            mfa.verify(
                "u1",
                &code(&enrolled.base32, &clock),
                Some(MfaMethod::Recovery)
            )
            .await
            .unwrap(),
            INVALID
        );
    });
}

#[test]
fn leaves_the_replay_guard_unspent_when_a_totp_code_is_submitted_as_a_recovery_code() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;

        clock.advance(PERIOD);
        let current = code(&enrolled.base32, &clock);
        assert_eq!(
            mfa.verify("u1", &current, Some(MfaMethod::Recovery))
                .await
                .unwrap(),
            INVALID
        );
        assert_eq!(
            mfa.verify("u1", &current, None).await.unwrap(),
            MfaVerification::Totp
        );
    });
}

#[test]
fn does_not_consume_a_recovery_code_when_the_attempt_is_scoped_to_totp() {
    run(async {
        let Setup { mfa, store, clock } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;
        assert_eq!(
            mfa.verify(
                "u1",
                enrolled.recovery_codes[0].expose_secret(),
                Some(MfaMethod::Totp)
            )
            .await
            .unwrap(),
            INVALID
        );
        assert_eq!(store.get_recovery_hashes("u1").await.unwrap().len(), 10);
    });
}

#[test]
fn throws_a_typed_error_when_regenerating_recovery_codes_without_an_active_enrollment() {
    run(async {
        let Setup { mfa, .. } = setup();
        let error = mfa.regenerate_recovery_codes("u1").await.unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::MfaNotEnrolled);
        assert!(error.message().contains("not enrolled"));
    });
}

#[test]
fn burns_recovery_codes_before_clearing_totp_so_a_failed_disable_fails_closed() {
    run(async {
        let Setup { mfa, store, clock } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;
        store.fail_clear.store(true, Ordering::SeqCst);

        let error = mfa.disable("u1").await.unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::Unexpected);
        assert!(mfa.is_enrolled("u1").await.unwrap());
        assert_eq!(
            mfa.verify("u1", enrolled.recovery_codes[0].expose_secret(), None)
                .await
                .unwrap(),
            INVALID
        );
        clock.advance(PERIOD);
        assert_eq!(
            mfa.verify("u1", &code(&enrolled.base32, &clock), None)
                .await
                .unwrap(),
            MfaVerification::Totp
        );
    });
}

#[test]
fn rate_limits_verify_per_user_and_throws_rate_limited_when_enforcing() {
    run(async {
        let Setup { mfa, clock, .. } = limited(1, Duration::from_secs(60));
        let enrolled = enroll(&mfa, &clock, "u1").await;

        assert_eq!(mfa.verify("u1", "000000", None).await.unwrap(), INVALID);
        let error = mfa
            .verify("u1", &code(&enrolled.base32, &clock), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::RateLimited);
        assert!(
            error
                .retry_after()
                .is_some_and(|after| after > Duration::ZERO)
        );
    });
}

#[test]
fn lets_attempts_through_in_log_only_protection_mode() {
    run(async {
        let events = Events::default();
        let Setup { mfa, clock, .. } = {
            let clock = ManualClock::new();
            let store = Arc::new(FaultyStore::default());
            let mfa = MfaService::new(store.clone())
                .with_clock(clock.clone())
                .with_rate_limiter(limiter(1, Duration::from_secs(60), &clock))
                .with_protection_mode(ProtectionMode::LogOnly)
                .with_event_hook(events.hook());
            Setup { mfa, store, clock }
        };
        let enrolled = enroll(&mfa, &clock, "u1").await;

        assert_eq!(mfa.verify("u1", "000000", None).await.unwrap(), INVALID);
        clock.advance(PERIOD);
        assert_eq!(
            mfa.verify("u1", &code(&enrolled.base32, &clock), None)
                .await
                .unwrap(),
            MfaVerification::Totp
        );
        let limited = events
            .all()
            .into_iter()
            .find(|event| event.kind() == "mfa.verify.rate_limited");
        let Some(IdentityEvent::MfaVerifyRateLimited { enforced, .. }) = limited else {
            panic!("expected a rate-limited event");
        };
        assert!(!enforced);
    });
}

#[test]
fn emits_mfa_events_for_the_significant_outcomes() {
    run(async {
        let events = Events::default();
        let Setup { mfa, clock, .. } = setup_with(|mfa| mfa.with_event_hook(events.hook()));
        let enrolled = enroll(&mfa, &clock, "u1").await;

        clock.advance(PERIOD);
        mfa.verify("u1", &code(&enrolled.base32, &clock), None)
            .await
            .unwrap();
        mfa.verify("u1", "000000", None).await.unwrap();
        mfa.verify("u1", enrolled.recovery_codes[0].expose_secret(), None)
            .await
            .unwrap();
        mfa.regenerate_recovery_codes("u1").await.unwrap();
        mfa.disable("u1").await.unwrap();

        assert_eq!(
            events.kinds(),
            [
                "mfa.enrollment.confirmed",
                "mfa.verify.succeeded",
                "mfa.verify.failed",
                "mfa.verify.succeeded",
                "mfa.recovery_codes.regenerated",
                "mfa.disabled",
            ]
        );
        let all = events.all();
        let Some(IdentityEvent::MfaVerifySucceeded {
            method,
            remaining_recovery_codes,
            ..
        }) = all.get(3)
        else {
            panic!("expected a succeeded event");
        };
        assert_eq!(*method, MfaMethod::Recovery);
        assert_eq!(*remaining_recovery_codes, Some(9));
    });
}

#[test]
fn applies_constructor_totp_options_to_enrollment_and_verification() {
    run(async {
        let settings = TotpSettings::default()
            .with_digits(NonZeroU32::new(8).unwrap())
            .with_period_seconds(NonZeroU32::new(60).unwrap())
            .with_algorithm(TotpAlgorithm::Sha256);
        let Setup { mfa, clock, .. } = setup_with(|mfa| {
            mfa.with_totp(settings)
                .with_recovery_code_count(NonZeroUsize::new(4).unwrap())
        });
        let started = start(&mfa, "u1").await;
        let uri = started.otpauth_uri.expose_secret();
        assert!(uri.contains("algorithm=SHA256"));
        assert!(uri.contains("digits=8"));
        assert!(uri.contains("period=60"));
        let codes = confirmed_codes(
            mfa.confirm_enrollment("u1", &code_with(&started.base32, &clock, &settings))
                .await
                .unwrap(),
        );
        assert_eq!(codes.len(), 4);

        clock.advance(Duration::from_secs(60));
        assert_eq!(
            mfa.verify("u1", &code_with(&started.base32, &clock, &settings), None)
                .await
                .unwrap(),
            MfaVerification::Totp
        );
        assert_eq!(
            mfa.verify("u1", &code(&started.base32, &clock), None)
                .await
                .unwrap(),
            INVALID
        );
    });
}

#[test]
fn scopes_state_per_user() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        enroll(&mfa, &clock, "u1").await;
        clock.advance(PERIOD);
        let u2 = enroll(&mfa, &clock, "u2").await;

        clock.advance(PERIOD);
        assert_eq!(
            mfa.verify("u2", &code(&u2.base32, &clock), None)
                .await
                .unwrap(),
            MfaVerification::Totp
        );
        assert_eq!(
            mfa.verify("u1", &code(&u2.base32, &clock), None)
                .await
                .unwrap(),
            INVALID
        );
        assert_eq!(
            mfa.verify("u1", u2.recovery_codes[0].expose_secret(), None)
                .await
                .unwrap(),
            INVALID
        );
    });
}

#[test]
fn resets_the_rate_limit_window_on_successful_totp_verification() {
    run(async {
        let Setup { mfa, clock, .. } = limited(2, Duration::from_secs(3600));
        let enrolled = enroll(&mfa, &clock, "u1").await;
        for _ in 0..3 {
            clock.advance(PERIOD);
            assert_eq!(mfa.verify("u1", "000000", None).await.unwrap(), INVALID);
            assert_eq!(
                mfa.verify("u1", &code(&enrolled.base32, &clock), None)
                    .await
                    .unwrap(),
                MfaVerification::Totp
            );
        }
    });
}

#[test]
fn resets_the_rate_limit_window_on_successful_recovery_verification() {
    run(async {
        let Setup { mfa, clock, .. } = limited(2, Duration::from_secs(3600));
        let enrolled = enroll(&mfa, &clock, "u1").await;
        for code in enrolled.recovery_codes.iter().take(3) {
            assert_eq!(mfa.verify("u1", "000000", None).await.unwrap(), INVALID);
            assert!(matches!(
                mfa.verify("u1", code.expose_secret(), None).await.unwrap(),
                MfaVerification::Recovery { .. }
            ));
        }
    });
}

#[test]
fn rejects_recovery_codes_when_no_active_credential_exists_even_with_stale_hashes() {
    run(async {
        let Setup { mfa, store, clock } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;
        store.clear_totp("u1").await.unwrap();

        assert_eq!(
            mfa.verify("u1", enrolled.recovery_codes[0].expose_secret(), None)
                .await
                .unwrap(),
            INVALID
        );
        assert_eq!(store.get_recovery_hashes("u1").await.unwrap().len(), 10);
    });
}

#[test]
fn skips_the_recovery_code_lookup_for_codes_that_cannot_be_recovery_codes() {
    run(async {
        let Setup { mfa, store, clock } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;

        assert_eq!(mfa.verify("u1", "000000", None).await.unwrap(), INVALID);
        assert_eq!(store.consume_calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            mfa.verify("u1", enrolled.recovery_codes[0].expose_secret(), None)
                .await
                .unwrap(),
            MfaVerification::Recovery { .. }
        ));
        assert_eq!(store.consume_calls.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn rate_limits_confirm_enrollment_per_user_and_throws_rate_limited_when_enforcing() {
    run(async {
        let events = Events::default();
        let clock = ManualClock::new();
        let mfa = MfaService::new(Arc::new(MemoryMfaStore::new()))
            .with_clock(clock.clone())
            .with_rate_limiter(limiter(1, Duration::from_secs(60), &clock))
            .with_event_hook(events.hook());
        let started = start(&mfa, "u1").await;

        assert_eq!(
            mfa.confirm_enrollment("u1", "000000").await.unwrap(),
            MfaEnrollmentConfirmation::NotConfirmed
        );
        let error = mfa
            .confirm_enrollment("u1", &code(&started.base32, &clock))
            .await
            .unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::RateLimited);
        assert!(!mfa.is_enrolled("u1").await.unwrap());
        assert!(events.kinds().contains(&"mfa.verify.rate_limited"));
    });
}

#[test]
fn shares_the_verify_window_with_confirm_enrollment_and_resets_it_on_a_confirmed_enrollment() {
    run(async {
        let Setup { mfa, clock, .. } = limited(2, Duration::from_secs(60));
        let started = start(&mfa, "u1").await;
        assert_eq!(
            mfa.confirm_enrollment("u1", "000000").await.unwrap(),
            MfaEnrollmentConfirmation::NotConfirmed
        );
        confirmed_codes(
            mfa.confirm_enrollment("u1", &code(&started.base32, &clock))
                .await
                .unwrap(),
        );

        assert_eq!(mfa.verify("u1", "000000", None).await.unwrap(), INVALID);
        assert_eq!(mfa.verify("u1", "000001", None).await.unwrap(), INVALID);
        let error = mfa.verify("u1", "000002", None).await.unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    });
}

/// A limiter whose `reset` fails once `broken` is set.
struct BreakableLimiter {
    inner: Arc<DefaultRateLimiter>,
    broken: AtomicBool,
}

#[async_trait]
impl RateLimiter for BreakableLimiter {
    async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
        self.inner.check(key).await
    }

    async fn reset(&self, key: &str) -> Result<(), IdentityError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(IdentityError::unexpected(std::io::Error::other(
                "limiter down",
            )));
        }
        self.inner.reset(key).await
    }
}

fn completes_a_verification_when_the_limiters_reset_throws(method: MfaMethod) {
    run(async {
        let clock = ManualClock::new();
        let limiter = Arc::new(BreakableLimiter {
            inner: limiter(5, Duration::from_secs(60), &clock),
            broken: AtomicBool::new(false),
        });
        let mfa = MfaService::new(Arc::new(MemoryMfaStore::new()))
            .with_clock(clock.clone())
            .with_rate_limiter(limiter.clone());
        let enrolled = enroll(&mfa, &clock, "u1").await;
        clock.advance(PERIOD);
        limiter.broken.store(true, Ordering::SeqCst);
        let submitted = match method {
            MfaMethod::Totp => code(&enrolled.base32, &clock),
            _ => enrolled.recovery_codes[0].expose_secret().to_owned(),
        };

        let outcome = mfa.verify("u1", &submitted, Some(method)).await.unwrap();

        assert_eq!(
            outcome,
            match method {
                MfaMethod::Totp => MfaVerification::Totp,
                _ => recovered(9),
            }
        );
    });
}

#[test]
fn completes_a_totp_verification_when_the_limiters_reset_throws_so_the_spent_code_still_signs_the_user_in()
 {
    completes_a_verification_when_the_limiters_reset_throws(MfaMethod::Totp);
}

#[test]
fn completes_a_recovery_verification_when_the_limiters_reset_throws_so_the_spent_code_still_signs_the_user_in()
 {
    completes_a_verification_when_the_limiters_reset_throws(MfaMethod::Recovery);
}

#[test]
fn never_burns_a_recovery_code_it_cannot_report_on_so_a_failing_count_read_leaves_the_code_usable()
{
    run(async {
        let Setup { mfa, store, clock } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;
        clock.advance(PERIOD);
        store.fail_get_recovery.store(true, Ordering::SeqCst);
        let recovery = enrolled.recovery_codes[0].expose_secret();

        let error = mfa
            .verify("u1", recovery, Some(MfaMethod::Recovery))
            .await
            .unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::Unexpected);
        store.fail_get_recovery.store(false, Ordering::SeqCst);

        assert_eq!(
            mfa.verify("u1", recovery, Some(MfaMethod::Recovery))
                .await
                .unwrap(),
            recovered(9)
        );
    });
}

#[test]
fn accepts_one_of_two_concurrent_redemptions_of_a_recovery_code_even_though_both_read_the_set_before_either_burns()
 {
    run(async {
        let Setup { mfa, store, clock } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;
        clock.advance(PERIOD);
        store.slow_reads.store(true, Ordering::SeqCst);
        let recovery = enrolled.recovery_codes[0].expose_secret();

        let (first, second) = join(
            mfa.verify("u1", recovery, Some(MfaMethod::Recovery)),
            mfa.verify("u1", recovery, Some(MfaMethod::Recovery)),
        )
        .await;

        let accepted = [first.unwrap(), second.unwrap()]
            .into_iter()
            .filter(|outcome| matches!(outcome, MfaVerification::Recovery { .. }))
            .count();
        assert_eq!(
            accepted, 1,
            "a recovery code is single-use under concurrent redemption"
        );
    });
}

#[test]
fn keeps_the_old_recovery_codes_when_regenerating_them_fails() {
    run(async {
        let Setup { mfa, store, clock } = setup();
        let enrolled = enroll(&mfa, &clock, "u1").await;
        clock.advance(PERIOD);
        store.fail_set_recovery.store(true, Ordering::SeqCst);

        let error = mfa.regenerate_recovery_codes("u1").await.unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::Unexpected);

        assert_eq!(
            mfa.verify(
                "u1",
                enrolled.recovery_codes[0].expose_secret(),
                Some(MfaMethod::Recovery)
            )
            .await
            .unwrap(),
            recovered(9)
        );
    });
}

#[test]
fn rolls_back_activation_when_storing_recovery_codes_fails_so_enrollment_can_be_retried() {
    run(async {
        let Setup { mfa, store, clock } = setup();
        store.fail_set_recovery.store(true, Ordering::SeqCst);
        let started = start(&mfa, "u1").await;
        let error = mfa
            .confirm_enrollment("u1", &code(&started.base32, &clock))
            .await
            .unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::Unexpected);
        assert!(!mfa.is_enrolled("u1").await.unwrap());

        store.fail_set_recovery.store(false, Ordering::SeqCst);
        let retry = start(&mfa, "u1").await;
        clock.advance(PERIOD);
        confirmed_codes(
            mfa.confirm_enrollment("u1", &code(&retry.base32, &clock))
                .await
                .unwrap(),
        );
        assert!(mfa.is_enrolled("u1").await.unwrap());
    });
}

#[test]
fn labels_failed_verifications_with_a_reason_distinguishing_replay_from_a_wrong_code() {
    run(async {
        let events = Events::default();
        let Setup { mfa, clock, .. } = setup_with(|mfa| mfa.with_event_hook(events.hook()));
        let enrolled = enroll(&mfa, &clock, "u1").await;

        clock.advance(PERIOD);
        let current = code(&enrolled.base32, &clock);
        assert_eq!(
            mfa.verify("u1", &current, None).await.unwrap(),
            MfaVerification::Totp
        );
        let replayed = mfa.verify("u1", &current, None).await.unwrap();
        assert_eq!(replayed, REPLAYED);
        let wrong = mfa.verify("u1", "000000", None).await.unwrap();
        assert_eq!(wrong, INVALID);

        let reasons: Vec<MfaFailureReason> = events
            .all()
            .into_iter()
            .filter_map(|event| match event {
                IdentityEvent::MfaVerifyFailed { reason, .. } => Some(reason),
                _ => None,
            })
            .collect();
        assert_eq!(
            reasons,
            [MfaFailureReason::Replayed, MfaFailureReason::Invalid]
        );
        let failed: Vec<MfaVerification> =
            reasons.into_iter().map(MfaVerification::Failed).collect();
        assert_eq!([replayed, wrong], failed.as_slice());
    });
}

#[test]
fn reports_a_no_credential_failure_as_invalid_on_both_result_and_event() {
    run(async {
        let events = Events::default();
        let Setup { mfa, .. } = setup_with(|mfa| mfa.with_event_hook(events.hook()));

        assert_eq!(mfa.verify("u1", "000000", None).await.unwrap(), INVALID);
        let failed: Vec<IdentityEvent> = events
            .all()
            .into_iter()
            .filter(|event| event.kind() == "mfa.verify.failed")
            .collect();
        assert_eq!(failed.len(), 1);
        assert!(matches!(
            failed.first(),
            Some(IdentityEvent::MfaVerifyFailed {
                reason: MfaFailureReason::Invalid,
                ..
            })
        ));
    });
}

#[test]
fn reports_enrollment_status_across_none_pending_and_active() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        assert_eq!(
            mfa.enrollment_status("u1").await.unwrap(),
            MfaEnrollmentStatus::None
        );

        let started = start(&mfa, "u1").await;
        assert_eq!(
            mfa.enrollment_status("u1").await.unwrap(),
            MfaEnrollmentStatus::Pending
        );
        assert!(!mfa.is_enrolled("u1").await.unwrap());

        confirmed_codes(
            mfa.confirm_enrollment("u1", &code(&started.base32, &clock))
                .await
                .unwrap(),
        );
        assert_eq!(
            mfa.enrollment_status("u1").await.unwrap(),
            MfaEnrollmentStatus::Active
        );

        mfa.disable("u1").await.unwrap();
        assert_eq!(
            mfa.enrollment_status("u1").await.unwrap(),
            MfaEnrollmentStatus::None
        );
    });
}

#[test]
fn accepts_a_code_one_step_old_on_confirmation_and_verification_by_default() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        let started = start(&mfa, "u1").await;
        let confirm_code = code(&started.base32, &clock);
        clock.advance(PERIOD);
        confirmed_codes(mfa.confirm_enrollment("u1", &confirm_code).await.unwrap());

        clock.advance(PERIOD);
        let late = code(&started.base32, &clock);
        clock.advance(PERIOD);
        assert_eq!(
            mfa.verify("u1", &late, None).await.unwrap(),
            MfaVerification::Totp
        );
    });
}

#[test]
fn fails_closed_when_the_stored_secret_decodes_to_nothing() {
    run(async {
        let Setup { mfa, store, .. } = setup();
        store.set_pending_totp("u1", "=").await.unwrap();
        assert!(store.activate_totp("u1", "=", 0).await.unwrap());

        let error = mfa.verify("u1", "123456", None).await.unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::Unexpected);
    });
}

mod memory_mfa_store {
    use super::*;

    #[test]
    fn activates_only_the_still_pending_secret() {
        run(async {
            let store = MemoryMfaStore::new();
            assert!(!store.activate_totp("u1", "SECRET", 5).await.unwrap());

            store.set_pending_totp("u1", "FIRST").await.unwrap();
            store.set_pending_totp("u1", "SECOND").await.unwrap();
            assert!(!store.activate_totp("u1", "FIRST", 5).await.unwrap());
            assert_eq!(
                store.get_totp("u1").await.unwrap().unwrap().secret_base32,
                None
            );
            assert!(store.activate_totp("u1", "SECOND", 5).await.unwrap());
            assert_eq!(
                store.get_totp("u1").await.unwrap(),
                Some(MfaTotpRecord::new(
                    Some(SecretString::from("SECOND")),
                    Some(5),
                    None
                ))
            );
        });
    }

    #[test]
    fn advances_the_replay_guard_only_forward() {
        run(async {
            let store = MemoryMfaStore::new();
            assert!(!store.advance_last_step("u1", 5).await.unwrap());

            store.set_pending_totp("u1", "SECRET").await.unwrap();
            store.activate_totp("u1", "SECRET", 5).await.unwrap();
            assert!(!store.advance_last_step("u1", 5).await.unwrap());
            assert!(!store.advance_last_step("u1", 4).await.unwrap());
            assert!(store.advance_last_step("u1", 6).await.unwrap());
            assert_eq!(
                store.get_totp("u1").await.unwrap().unwrap().last_step,
                Some(6)
            );
        });
    }

    #[test]
    fn consumes_a_recovery_hash_exactly_once() {
        run(async {
            let store = MemoryMfaStore::new();
            store
                .set_recovery_hashes("u1", &["a".to_owned(), "b".to_owned()])
                .await
                .unwrap();
            assert!(store.consume_recovery_hash("u1", "a").await.unwrap());
            assert!(!store.consume_recovery_hash("u1", "a").await.unwrap());
            assert_eq!(store.get_recovery_hashes("u1").await.unwrap(), ["b"]);
            assert!(!store.consume_recovery_hash("u2", "b").await.unwrap());
        });
    }

    #[test]
    fn returns_copies_so_callers_cannot_mutate_stored_state() {
        run(async {
            let store = MemoryMfaStore::new();
            store.set_pending_totp("u1", "SECRET").await.unwrap();
            let mut record = store.get_totp("u1").await.unwrap().unwrap();
            record.pending_secret_base32 = Some(SecretString::from("TAMPERED"));
            assert_eq!(
                store
                    .get_totp("u1")
                    .await
                    .unwrap()
                    .unwrap()
                    .pending_secret_base32,
                Some(SecretString::from("SECRET"))
            );

            store
                .set_recovery_hashes("u1", &["a".to_owned(), "b".to_owned()])
                .await
                .unwrap();
            let mut hashes = store.get_recovery_hashes("u1").await.unwrap();
            hashes.push("c".to_owned());
            assert_eq!(store.get_recovery_hashes("u1").await.unwrap(), ["a", "b"]);
        });
    }
}

#[test]
fn rate_limits_verify_per_user_by_default() {
    run(async {
        let Setup { mfa, clock, .. } = setup();
        enroll(&mfa, &clock, "u1").await;

        for _ in 0..10 {
            assert_eq!(mfa.verify("u1", "000000", None).await.unwrap(), INVALID);
        }
        let error = mfa.verify("u1", "000000", None).await.unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    });
}
