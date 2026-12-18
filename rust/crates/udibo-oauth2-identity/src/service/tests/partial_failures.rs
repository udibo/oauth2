//! Ported from `typescript/src/identity/partial-failures.test.ts`.
//!
//! Not ported: "reports a hash failure before the store call as
//! credential_write_failed". [`PasswordHasher::hash`] cannot fail in
//! Rust. The `console.error` counts are not checked; the service logs
//! those lines as `tracing` events.

use std::collections::HashSet;
use std::time::SystemTime;

use super::*;
use crate::lockout::{
    AccountLockout, DefaultAccountLockout, LockoutFailureResult, LockoutStatus, MemoryLockoutStore,
};
use crate::otp::{MemoryOtpStore, OtpRecord, OtpStore};
use crate::rate_limit::{RateLimitResult, RateLimiter};
use crate::session::RevocableSessionService;
use crate::token_flow::{TokenFlowRecord, TokenPurpose};

const EMAIL: &str = "a@b.co";
const OLD_PASSWORD: &str = "hunter2hunter2";
const NEW_PASSWORD: &str = "newpassword1";

#[derive(Clone, Default)]
struct Faults(Arc<Mutex<HashSet<&'static str>>>);

impl Faults {
    fn add(&self, fault: &'static str) {
        self.0.lock().unwrap().insert(fault);
    }

    fn remove(&self, fault: &'static str) {
        self.0.lock().unwrap().remove(fault);
    }

    fn check(&self, fault: &'static str) -> Result<(), IdentityError> {
        if self.0.lock().unwrap().contains(fault) {
            return Err(failure(&format!("{fault} failed")));
        }
        Ok(())
    }
}

/// Live sessions as `(session id, owner)`.
#[derive(Clone, Default)]
struct LiveSessions(Arc<Mutex<Vec<(String, String)>>>);

impl LiveSessions {
    fn add(&self, id: &str, owner: &str) {
        self.0
            .lock()
            .unwrap()
            .push((id.to_owned(), owner.to_owned()));
    }

    fn revoke_all(&self, user_id: &str) -> u64 {
        let mut sessions = self.0.lock().unwrap();
        let before = sessions.len();
        sessions.retain(|(_, owner)| owner != user_id);
        (before - sessions.len()) as u64
    }

    fn of(&self, user_id: &str) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, owner)| owner == user_id)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

#[derive(Clone, Default)]
struct Calls(Arc<Mutex<Vec<&'static str>>>);

impl Calls {
    fn push(&self, call: &'static str) {
        self.0.lock().unwrap().push(call);
    }

    fn all(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().clone()
    }
}

struct FaultyTokens {
    inner: MemoryTokenFlowStore,
    faults: Faults,
}

#[async_trait]
impl TokenFlowStore for FaultyTokens {
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.inner.save(record).await
    }

    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError> {
        self.inner.get(token_hash).await
    }

    async fn mark_consumed(&self, token_hash: &str, at: SystemTime) -> Result<bool, IdentityError> {
        let record = self.inner.get(token_hash).await?;
        if record.is_some_and(|record| record.purpose == TokenPurpose::EMAIL_VERIFICATION) {
            self.faults.check("consumeVerification")?;
        }
        self.inner.mark_consumed(token_hash, at).await
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        if purpose == TokenPurpose::SIGN_IN {
            self.faults.check("voidSignInLinks")?;
        }
        self.inner.delete_by_subject(purpose, subject).await
    }

    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.inner.replace_pending(record).await
    }
}

struct FaultyOtp {
    inner: MemoryOtpStore,
    faults: Faults,
}

#[async_trait]
impl OtpStore for FaultyOtp {
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError> {
        self.inner.create(record).await
    }

    async fn find_active(
        &self,
        email: &str,
        purpose: &str,
    ) -> Result<Option<OtpRecord>, IdentityError> {
        self.inner.find_active(email, purpose).await
    }

    async fn record_attempt(&self, id: &str) -> Result<u32, IdentityError> {
        self.inner.record_attempt(id).await
    }

    async fn consume(
        &self,
        id: &str,
        subject: Option<&str>,
    ) -> Result<bool, IdentityError> {
        self.inner.consume(id, subject).await
    }

    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError> {
        self.inner.invalidate_by_id(id).await
    }

    async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError> {
        self.faults.check("voidSignInCode")?;
        self.inner.invalidate(email, purpose).await
    }
}

struct HarnessSessions {
    live: LiveSessions,
    calls: Calls,
    faults: Faults,
}

#[async_trait]
impl RevocableSessionService for HarnessSessions {
    async fn revoke_all_by_user(&self, user_id: &str) -> Result<u64, IdentityError> {
        self.calls.push("revokeAllByUser");
        self.faults.check("revokeAllByUser")?;
        Ok(self.live.revoke_all(user_id))
    }

    async fn revoke_others(&self, _user_id: &str, _keep: &str) -> Result<u64, IdentityError> {
        Ok(0)
    }
}

struct FaultyLockout {
    inner: DefaultAccountLockout,
    faults: Faults,
}

#[async_trait]
impl AccountLockout for FaultyLockout {
    async fn status(&self, user_id: &str) -> Result<LockoutStatus, IdentityError> {
        self.inner.status(user_id).await
    }

    async fn reserve_attempt(&self, user_id: &str) -> Result<LockoutFailureResult, IdentityError> {
        self.inner.reserve_attempt(user_id).await
    }

    async fn release_attempt(&self, user_id: &str) -> Result<bool, IdentityError> {
        self.inner.release_attempt(user_id).await
    }

    async fn reset(&self, user_id: &str) -> Result<(), IdentityError> {
        self.faults.check("lockoutReset")?;
        self.inner.reset(user_id).await
    }
}

struct FaultyLimiter {
    inner: Arc<dyn RateLimiter>,
    faults: Faults,
}

#[async_trait]
impl RateLimiter for FaultyLimiter {
    async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
        self.inner.check(key).await
    }

    async fn reset(&self, key: &str) -> Result<(), IdentityError> {
        self.faults.check("signInCodeThrottleReset")?;
        self.inner.reset(key).await
    }
}

struct Harness {
    service: IdentityService<Store>,
    store: Arc<Store>,
    faults: Faults,
    calls: Calls,
    live: LiveSessions,
    events: Events,
    resets: Outbox,
    verifications: Outbox,
    links: Outbox,
    codes: CodeOutbox,
}

impl Harness {
    fn new(with_sessions: bool) -> Self {
        let store = Store::new();
        let (faults, calls, live): (Faults, Calls, LiveSessions) = Default::default();
        {
            let (faults, calls, live, weak) = (
                faults.clone(),
                calls.clone(),
                live.clone(),
                Arc::downgrade(&store),
            );
            store.hooks().reset_credential =
                hook(move |(user_id, credential): (String, PasswordCredential)| {
                    calls.push("resetCredential");
                    let result = faults.check("resetCredential").map(|()| {
                        if let Some(store) = weak.upgrade() {
                            let mut state = store.state();
                            state.creds.insert(user_id.clone(), credential);
                            state.legacy.remove(&user_id);
                        }
                        live.revoke_all(&user_id)
                    });
                    async move { Some(result) }
                });
        }
        {
            let faults = faults.clone();
            store.hooks().mark_email_verified = hook(move |_: (String, Option<String>)| {
                let result = faults.check("markEmailVerified").err().map(Err);
                async move { result }
            });
        }
        let events = Events::default();
        let (resets, verifications, links): (Outbox, Outbox, Outbox) = Default::default();
        let codes = CodeOutbox::default();
        let mut delivery = hooks();
        delivery.send_password_reset = Some(resets.hook());
        delivery.send_email_verification = Some(verifications.hook());
        delivery.send_sign_in_link = Some(links.hook());
        delivery.send_sign_in_code = Some(codes.hook());
        let mut builder = builder(&store)
            .tokens(TokenFlowService::new(Arc::new(FaultyTokens {
                inner: MemoryTokenFlowStore::new(),
                faults: faults.clone(),
            })))
            .sign_in_codes(
                Arc::new(FaultyOtp {
                    inner: MemoryOtpStore::new(),
                    faults: faults.clone(),
                }),
                SignInCodes::default(),
            )
            .lockout(Arc::new(FaultyLockout {
                inner: DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new())),
                faults: faults.clone(),
            }))
            .rate_limiters(IdentityRateLimiters {
                sign_in_code: Some(Arc::new(FaultyLimiter {
                    inner: limiter(50),
                    faults: faults.clone(),
                })),
                ..IdentityRateLimiters::default()
            })
            .delivery(delivery)
            .event_hook(events.hook());
        if with_sessions {
            builder = builder.sessions(Arc::new(HarnessSessions {
                live: live.clone(),
                calls: calls.clone(),
                faults: faults.clone(),
            }));
        }
        Self {
            service: builder.build().unwrap(),
            store,
            faults,
            calls,
            live,
            events,
            resets,
            verifications,
            links,
            codes,
        }
    }

    fn sign_up(&self) -> TestUser {
        let user = sign_up(&self.service, OLD_PASSWORD, email(EMAIL));
        self.store.set_legacy(&user.id, "$imported$hash");
        self.live.add("s1", &user.id);
        self.live.add("s2", &user.id);
        self.live.add("other", "someone-else");
        user
    }

    fn reset_link(&self) -> String {
        run(self.service.request_password_reset(EMAIL)).unwrap();
        self.resets.token(self.resets.len() - 1)
    }

    fn reset(&self, token: &str) -> Result<Option<String>, IdentityError> {
        run(self.service.reset_password(token, NEW_PASSWORD))
    }

    fn signs_in_with(&self, password: &str) -> bool {
        sign_in(&self.service, EMAIL, password).is_some()
    }

    fn code(&self, index: usize) -> String {
        self.codes.all()[index].code.expose_secret().to_owned()
    }

    fn verify_code(&self, index: usize) -> VerifySignInCodeResult {
        run(self.service.verify_sign_in_code(EMAIL, &self.code(index))).unwrap()
    }

    fn consume(&self, index: usize) -> ConsumeSignInLinkResult {
        run(self.service.consume_sign_in_link(
            &self.links.token(index),
            ConsumeSignInLinkOptions::default(),
        ))
        .unwrap()
    }

    fn verify_email(&self, user_id: &str) -> Result<VerifyEmailResult, IdentityError> {
        run(self
            .service
            .verify_email(&self.verifications.token(0), Some(user_id)))
    }

    fn failed(&self) -> Vec<IdentityEvent> {
        self.events.of("password_reset.failed")
    }

    fn completed(&self) -> Vec<IdentityEvent> {
        self.events.of("password_reset.completed")
    }
}

fn reset_failed(reason: PasswordResetFailureReason, user_id: &str) -> IdentityEvent {
    IdentityEvent::PasswordResetFailed {
        reason,
        user_id: Some(user_id.to_owned()),
    }
}

fn reset_completed(user_id: &str, sessions_revoked: u64) -> IdentityEvent {
    IdentityEvent::PasswordResetCompleted {
        user_id: user_id.to_owned(),
        sessions_revoked,
    }
}

fn link_success(user_id: &str) -> ConsumeSignInLinkResult {
    ConsumeSignInLinkResult::Success {
        user_id: user_id.to_owned(),
        email: Some(EMAIL.to_owned()),
    }
}

#[test]
fn still_voids_the_pending_sign_in_code_when_voiding_sign_in_links_fails() {
    let h = Harness::new(true);
    let user = h.sign_up();
    run(h
        .service
        .request_sign_in_link(EMAIL, SignInLinkRequest::new()))
    .unwrap();
    run(h.service.request_sign_in_code(EMAIL)).unwrap();
    let token = h.reset_link();
    h.faults.add("voidSignInLinks");

    assert_eq!(h.reset(&token).unwrap(), Some(user.id.clone()));

    assert_eq!(h.verify_code(0), VerifySignInCodeResult::Invalid);
    assert_eq!(
        h.consume(0),
        link_success(&user.id),
        "the link outlives the reset until it expires"
    );
    assert!(h.live.of(&user.id).is_empty());
}

#[test]
fn still_voids_pending_sign_in_links_when_voiding_the_sign_in_code_fails() {
    let h = Harness::new(true);
    let user = h.sign_up();
    run(h
        .service
        .request_sign_in_link(EMAIL, SignInLinkRequest::new()))
    .unwrap();
    run(h.service.request_sign_in_code(EMAIL)).unwrap();
    let token = h.reset_link();
    h.faults.add("voidSignInCode");

    assert_eq!(h.reset(&token).unwrap(), Some(user.id.clone()));

    assert_eq!(h.consume(0), ConsumeSignInLinkResult::Invalid);
    assert_eq!(
        h.verify_code(0),
        VerifySignInCodeResult::Success { user_id: user.id },
        "the code outlives the reset until it expires"
    );
}

#[test]
fn atomic_reset_writes_clears_and_revokes_in_the_store_call_then_asks_the_sessions_service() {
    let h = Harness::new(true);
    let user = h.sign_up();
    run(h
        .service
        .request_sign_in_link(EMAIL, SignInLinkRequest::new()))
    .unwrap();
    let token = h.reset_link();

    assert_eq!(h.reset(&token).unwrap(), Some(user.id.clone()));

    assert_eq!(h.calls.all(), ["resetCredential", "revokeAllByUser"]);
    assert!(h.live.of(&user.id).is_empty());
    assert_eq!(h.live.of("someone-else"), ["other"]);
    assert_eq!(h.store.legacy(&user.id), None);
    assert_eq!(h.completed(), [reset_completed(&user.id, 2)]);
    assert!(h.signs_in_with(NEW_PASSWORD));
    assert_eq!(
        h.consume(0),
        ConsumeSignInLinkResult::Invalid,
        "the atomic path still voids pending sign-in links"
    );
}

#[test]
fn still_reports_a_lockout_reset_failure_after_the_atomic_store_call() {
    let h = Harness::new(true);
    let user = h.sign_up();
    let token = h.reset_link();
    h.faults.add("lockoutReset");

    assert_eq!(
        h.reset(&token).unwrap_err().message(),
        "lockoutReset failed"
    );

    assert_eq!(
        h.failed(),
        [reset_failed(
            PasswordResetFailureReason::LockoutResetFailed,
            &user.id
        )]
    );
    assert!(h.live.of(&user.id).is_empty());
}

#[test]
fn leaves_the_password_imported_hash_and_sessions_untouched_when_the_store_call_fails() {
    let h = Harness::new(true);
    let user = h.sign_up();
    let token = h.reset_link();
    h.faults.add("resetCredential");

    assert_eq!(
        h.reset(&token).unwrap_err().message(),
        "resetCredential failed"
    );

    assert_eq!(h.calls.all(), ["resetCredential"]);
    assert_eq!(
        h.failed(),
        [reset_failed(
            PasswordResetFailureReason::CredentialWriteFailed,
            &user.id
        )]
    );
    assert!(h.completed().is_empty());
    assert_eq!(h.live.of(&user.id), ["s1", "s2"]);
    assert_eq!(h.store.legacy(&user.id).as_deref(), Some("$imported$hash"));
    assert!(h.signs_in_with(OLD_PASSWORD));
}

#[test]
fn reports_session_revocation_failed_when_the_sessions_service_fails_after_the_store_committed() {
    let h = Harness::new(true);
    let user = h.sign_up();
    let token = h.reset_link();
    h.faults.add("revokeAllByUser");

    assert_eq!(
        h.reset(&token).unwrap_err().message(),
        "revokeAllByUser failed"
    );

    assert_eq!(h.calls.all(), ["resetCredential", "revokeAllByUser"]);
    assert_eq!(
        h.failed(),
        [reset_failed(
            PasswordResetFailureReason::SessionRevocationFailed,
            &user.id
        )]
    );
    assert!(h.completed().is_empty());
    assert!(
        h.live.of(&user.id).is_empty(),
        "the store's own revocation committed"
    );
    assert!(h.signs_in_with(NEW_PASSWORD));
}

#[test]
fn revokes_through_the_store_alone_when_no_sessions_service_is_configured() {
    let h = Harness::new(false);
    let user = h.sign_up();
    let token = h.reset_link();

    assert_eq!(h.reset(&token).unwrap(), Some(user.id.clone()));
    assert_eq!(h.calls.all(), ["resetCredential"]);
    assert!(h.live.of(&user.id).is_empty());
    assert_eq!(h.completed(), [reset_completed(&user.id, 2)]);
}

#[test]
fn leaves_the_verification_link_unspent_when_marking_the_email_verified_fails() {
    let h = Harness::new(true);
    let user = h.sign_up();
    run(h.service.request_email_verification(&user.id, EMAIL)).unwrap();
    h.faults.add("markEmailVerified");

    assert_eq!(
        h.verify_email(&user.id).unwrap_err().message(),
        "markEmailVerified failed"
    );
    h.faults.remove("markEmailVerified");

    assert!(!h.store.verified().contains(&user.id));
    assert!(matches!(
        h.verify_email(&user.id).unwrap(),
        VerifyEmailResult::Success { .. }
    ));
}

#[test]
fn keeps_the_email_verified_and_the_link_redeemable_when_consuming_the_token_fails() {
    let h = Harness::new(true);
    let user = h.sign_up();
    run(h.service.request_email_verification(&user.id, EMAIL)).unwrap();
    h.faults.add("consumeVerification");

    assert_eq!(
        h.verify_email(&user.id).unwrap_err().message(),
        "consumeVerification failed"
    );
    h.faults.remove("consumeVerification");

    assert!(h.store.verified().contains(&user.id));
    assert!(h.events.of("email_verification.completed").is_empty());
    assert_eq!(
        h.verify_email(&user.id).unwrap(),
        VerifyEmailResult::Success {
            user_id: user.id,
            email: Some(EMAIL.to_owned()),
        }
    );
}

#[test]
fn signs_the_user_in_when_the_throttle_reset_fails_after_the_code_is_spent() {
    let h = Harness::new(true);
    let user = h.sign_up();
    run(h.service.request_sign_in_code(EMAIL)).unwrap();
    h.faults.add("signInCodeThrottleReset");

    assert_eq!(
        h.verify_code(0),
        VerifySignInCodeResult::Success { user_id: user.id }
    );
}

#[test]
fn leaves_a_spent_sign_in_link_spent_when_the_app_fails_to_start_the_session() {
    let h = Harness::new(true);
    let user = h.sign_up();
    run(h
        .service
        .request_sign_in_link(EMAIL, SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(h.consume(0), link_success(&user.id));

    assert_eq!(
        h.consume(0),
        ConsumeSignInLinkResult::Invalid,
        "a session-start failure after success needs a fresh link"
    );
    run(h
        .service
        .request_sign_in_link(EMAIL, SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(h.consume(1), link_success(&user.id));
}
