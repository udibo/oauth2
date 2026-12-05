//! Drop-at-each-await tests (design decision M1). Every store, the lockout
//! and the limiter yield before each call, so the service's future stops at
//! each await in turn. For every `k` the future is polled `k` times and
//! dropped, and the state it leaves is checked.

use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Waker};
use std::time::SystemTime;

use super::*;
use crate::lockout::{
    AccountLockout, AccountLockoutLike, LockoutFailureResult, LockoutStatus, MemoryLockoutStore,
};
use crate::otp::{MemoryOtpStore, OtpRecord, OtpStore};
use crate::rate_limit::{RateLimitResult, RateLimiterLike};
use crate::token_flow::{TokenFlowRecord, TokenPurpose, TokenStatus};

const EMAIL: &str = "a@b.co";
const OLD_PASSWORD: &str = "hunter2hunter2";
const NEW_PASSWORD: &str = "newpassword1";
const MAX_STEPS: usize = 200;

/// Polls `future` at most `steps` times; `Some` when it finished.
fn poll_steps<F: Future>(future: F, steps: usize) -> Option<F::Output> {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..steps {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return Some(output);
        }
    }
    None
}

fn yield_in_every_store_call(store: &Arc<Store>) {
    let mut hooks = store.hooks();
    hooks.find_by_identifier = hook(|_: String| async {
        pause(1).await;
        None
    });
    hooks.find_by_email = hook(|_: String| async {
        pause(1).await;
        None
    });
    hooks.email_of = hook(|_: TestUser| async {
        pause(1).await;
        None
    });
    hooks.get_credential = hook(|_: String| async {
        pause(1).await;
        None
    });
    hooks.reset_credential = hook(|_: (String, PasswordCredential)| async {
        pause(1).await;
        None
    });
    hooks.replace_credential = hook(|_: ReplaceArgs| async {
        pause(1).await;
        None
    });
    hooks.mark_email_verified = hook(|_: (String, Option<String>)| async {
        pause(1).await;
        None
    });
    hooks.get_legacy_credential = hook(|_: String| async {
        pause(1).await;
        None
    });
}

struct YieldingTokens(MemoryTokenFlowStore);

#[async_trait]
impl TokenFlowStore for YieldingTokens {
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        pause(1).await;
        self.0.save(record).await
    }

    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError> {
        pause(1).await;
        self.0.get(token_hash).await
    }

    async fn mark_consumed(&self, token_hash: &str, at: SystemTime) -> Result<bool, IdentityError> {
        pause(1).await;
        self.0.mark_consumed(token_hash, at).await
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        pause(1).await;
        self.0.delete_by_subject(purpose, subject).await
    }

    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        pause(1).await;
        self.0.replace_pending(record).await
    }
}

struct YieldingOtp(MemoryOtpStore);

#[async_trait]
impl OtpStore for YieldingOtp {
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError> {
        pause(1).await;
        self.0.create(record).await
    }

    async fn find_active(
        &self,
        email: &str,
        purpose: &str,
    ) -> Result<Option<OtpRecord>, IdentityError> {
        pause(1).await;
        self.0.find_active(email, purpose).await
    }

    async fn record_attempt(&self, id: &str) -> Result<u32, IdentityError> {
        pause(1).await;
        self.0.record_attempt(id).await
    }

    async fn consume(&self, id: &str) -> Result<bool, IdentityError> {
        pause(1).await;
        self.0.consume(id).await
    }

    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError> {
        pause(1).await;
        self.0.invalidate_by_id(id).await
    }

    async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError> {
        pause(1).await;
        self.0.invalidate(email, purpose).await
    }
}

struct YieldingLockout(AccountLockout);

#[async_trait]
impl AccountLockoutLike for YieldingLockout {
    async fn status(&self, user_id: &str) -> Result<LockoutStatus, IdentityError> {
        pause(1).await;
        self.0.status(user_id).await
    }

    async fn reserve_attempt(&self, user_id: &str) -> Result<LockoutFailureResult, IdentityError> {
        pause(1).await;
        self.0.reserve_attempt(user_id).await
    }

    async fn release_attempt(&self, user_id: &str) -> Result<bool, IdentityError> {
        pause(1).await;
        self.0.release_attempt(user_id).await
    }

    async fn reset(&self, user_id: &str) -> Result<(), IdentityError> {
        pause(1).await;
        self.0.reset(user_id).await
    }
}

/// Counts checks per key and lets every one through.
#[derive(Default)]
struct CountingLimiter(Mutex<Vec<String>>);

impl CountingLimiter {
    fn checks(&self, key: &str) -> usize {
        self.0.lock().unwrap().iter().filter(|k| *k == key).count()
    }
}

#[async_trait]
impl RateLimiterLike for CountingLimiter {
    async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
        pause(1).await;
        self.0.lock().unwrap().push(key.to_owned());
        Ok(RateLimitResult::new(
            true,
            1,
            SystemTime::UNIX_EPOCH,
            Duration::ZERO,
        ))
    }

    async fn reset(&self, _key: &str) -> Result<(), IdentityError> {
        pause(1).await;
        Ok(())
    }
}

struct CountingHasher {
    inner: Arc<dyn PasswordHasherLike>,
    verifies: AtomicUsize,
}

#[async_trait]
impl PasswordHasherLike for CountingHasher {
    async fn hash(&self, password: &str) -> PasswordCredential {
        pause(1).await;
        self.inner.hash(password).await
    }

    async fn verify(&self, password: &str, credential: &PasswordCredential) -> bool {
        self.verifies.fetch_add(1, Ordering::SeqCst);
        pause(1).await;
        self.inner.verify(password, credential).await
    }

    fn needs_rehash(&self, credential: &PasswordCredential) -> bool {
        self.inner.needs_rehash(credential)
    }
}

struct Yielding {
    service: IdentityService<Store>,
    store: Arc<Store>,
    user: TestUser,
    tokens: TokenFlowService,
    lockout: Arc<YieldingLockout>,
    limiter: Arc<CountingLimiter>,
    hasher: Arc<CountingHasher>,
    resets: Outbox,
    codes: CodeOutbox,
}

impl Yielding {
    fn new() -> Self {
        let store = Store::new();
        let tokens = TokenFlowService::new(Arc::new(YieldingTokens(MemoryTokenFlowStore::new())));
        let lockout = Arc::new(YieldingLockout(
            AccountLockout::new(Arc::new(MemoryLockoutStore::new()))
                .with_max_attempts(NonZeroU32::new(100).unwrap()),
        ));
        let limiter = Arc::new(CountingLimiter::default());
        let hasher = Arc::new(CountingHasher {
            inner: fast_passwords(),
            verifies: AtomicUsize::new(0),
        });
        let (resets, codes): (Outbox, CodeOutbox) = Default::default();
        let mut delivery = hooks();
        delivery.send_password_reset = Some(resets.hook());
        delivery.send_sign_in_code = Some(codes.hook());
        let service = builder(&store)
            .passwords(hasher.clone())
            .tokens(tokens.clone())
            .sign_in_codes(
                Arc::new(YieldingOtp(MemoryOtpStore::new())),
                SignInCodes::default(),
            )
            .lockout(lockout.clone())
            .rate_limiter(limiter.clone())
            .delivery(delivery)
            .build()
            .unwrap();
        let user = sign_up(&service, OLD_PASSWORD, email(EMAIL));
        yield_in_every_store_call(&store);
        hasher.verifies.store(0, Ordering::SeqCst);
        Self {
            service,
            store,
            user,
            tokens,
            lockout,
            limiter,
            hasher,
            resets,
            codes,
        }
    }

    fn failures(&self) -> u32 {
        run(self.lockout.0.status(&self.user.id)).unwrap().failures
    }

    fn password_is(&self, password: &str) -> bool {
        let credential = self.store.credential(&self.user.id).unwrap();
        run(fast_passwords().verify(password, &credential))
    }
}

/// Drops `act` after every step count until it finishes, checking each
/// dropped state with `check(&made, steps)`. Answers the step count it
/// finished in.
fn drop_at_every_await(
    act: impl for<'a> Fn(&'a Yielding) -> BoxFutRef<'a>,
    check: impl Fn(&Yielding),
) -> usize {
    for steps in 0..MAX_STEPS {
        let made = Yielding::new();
        if poll_steps(act(&made), steps).is_some() {
            return steps;
        }
        check(&made);
    }
    panic!("the future did not finish in {MAX_STEPS} polls");
}

type BoxFutRef<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

#[test]
fn a_dropped_sign_in_never_checks_a_password_it_did_not_count() {
    for password in ["wrong", OLD_PASSWORD] {
        let steps = drop_at_every_await(
            |made| {
                Box::pin(async move {
                    let _ = made.service.sign_in(EMAIL, password).await;
                })
            },
            |made| {
                let failures = made.failures();
                assert!(failures <= 1);
                assert!(made.limiter.checks("signin:a@b.co") <= 1);
                if made.hasher.verifies.load(Ordering::SeqCst) > 0 {
                    assert_eq!(
                        failures, 1,
                        "a password reached the check with no failure reserved"
                    );
                }
                assert!(made.password_is(OLD_PASSWORD));
            },
        );
        assert!(
            steps > 4,
            "the yielding stores must stop the future: {steps}"
        );
    }
}

impl Yielding {
    fn with_reset_link(self) -> Self {
        run(self.service.request_password_reset(EMAIL)).unwrap();
        self
    }

    fn with_code(self) -> Self {
        run(self.service.request_sign_in_code(EMAIL)).unwrap();
        self
    }

    fn code(&self) -> String {
        self.codes.all()[0].code.expose_secret().to_owned()
    }
}

/// [`drop_at_every_await`] over a service prepared by `prepare`.
fn drop_prepared_at_every_await(
    prepare: fn(Yielding) -> Yielding,
    act: impl for<'a> Fn(&'a Yielding) -> BoxFutRef<'a>,
    check: impl Fn(&Yielding),
) -> usize {
    for steps in 0..MAX_STEPS {
        let made = prepare(Yielding::new());
        if poll_steps(act(&made), steps).is_some() {
            return steps;
        }
        check(&made);
    }
    panic!("the future did not finish in {MAX_STEPS} polls");
}

#[test]
fn a_dropped_reset_with_a_live_link_leaves_the_password_unchanged() {
    let steps = drop_prepared_at_every_await(
        Yielding::with_reset_link,
        |made| {
            Box::pin(async move {
                let _ = made
                    .service
                    .reset_password(&made.resets.token(0), NEW_PASSWORD)
                    .await;
            })
        },
        |made| {
            let link_live = matches!(
                run(made
                    .tokens
                    .inspect(TokenPurpose::PASSWORD_RESET, &made.resets.token(0)))
                .unwrap(),
                TokenStatus::Valid(_)
            );
            let (old, new) = (
                made.password_is(OLD_PASSWORD),
                made.password_is(NEW_PASSWORD),
            );
            assert!(old != new, "exactly one password works");
            if link_live {
                assert!(
                    old,
                    "the link stays live only while the password is unchanged"
                );
            }
        },
    );
    assert!(
        steps > 4,
        "the yielding stores must stop the future: {steps}"
    );
}

#[test]
fn a_dropped_code_check_either_leaves_the_code_or_spends_it_and_never_signs_in_twice() {
    let steps = drop_prepared_at_every_await(
        Yielding::with_code,
        |made| {
            Box::pin(async move {
                let _ = made.service.verify_sign_in_code(EMAIL, &made.code()).await;
            })
        },
        |made| {
            let again = run(made.service.verify_sign_in_code(EMAIL, &made.code())).unwrap();
            assert!(matches!(
                again,
                VerifySignInCodeResult::Success { .. } | VerifySignInCodeResult::Invalid
            ));
            assert_eq!(
                run(made.service.verify_sign_in_code(EMAIL, &made.code())).unwrap(),
                VerifySignInCodeResult::Invalid,
                "the code signs in at most once"
            );
        },
    );
    assert!(
        steps > 4,
        "the yielding stores must stop the future: {steps}"
    );
}
