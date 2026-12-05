//! `describe("IdentityService legacy verifier that did not check the
//! password")` and `describe("IdentityService resolveUnknownIdentifier that
//! did not check the password")`.
//!
//! Not ported: the two "does not log ... as a verifier that threw" cases and
//! "still counts an ordinary verifier throw as a wrong password". A Rust
//! verifier can only fail with [`PasswordNotCheckedError`]; any other
//! failure answers `Ok(false)`, which the wrong-password tests cover.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use futures_util::future::{join, join_all};

use super::rehash::CountingLockout;
use super::resolver::FnResolver;
use super::timing::{CostedHasher, FLOOR, NATIVE_KDF, VirtualTime};
use super::*;
use crate::lockout::{
    AccountLockout, DefaultAccountLockout, LockoutFailureResult, LockoutStatus, MemoryLockoutStore,
};

const MAX_ATTEMPTS: u32 = 3;
const IMPORTED: &str = "imported@b.co";
const PASSWORD: &str = "s3cret-pw";
const UNCHECKED: &str = "not-checked";

/// `switchableVerifier`, with `gateVerifier` built in: while `checking` is
/// off every verify fails as not checked; once `gate` is closed each call
/// waits for `open`. The password [`UNCHECKED`] is verified, then reported
/// as not checked.
#[derive(Default)]
struct Remote {
    checking: AtomicBool,
    calls: AtomicUsize,
    gated: AtomicBool,
    opened: AtomicBool,
    entered: AtomicUsize,
}

impl Remote {
    fn check(&self, checking: bool) {
        self.checking.store(checking, Ordering::SeqCst);
    }

    fn gate(&self) {
        self.gated.store(true, Ordering::SeqCst);
    }

    fn open(&self) {
        self.opened.store(true, Ordering::SeqCst);
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl LegacyPasswordVerifier for Remote {
    fn id(&self) -> &str {
        "remote"
    }

    fn can_verify(&self, phc: &str) -> bool {
        phc.starts_with("remote$")
    }

    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
        if self.gated.load(Ordering::SeqCst) {
            self.entered.fetch_add(1, Ordering::SeqCst);
            while !self.opened.load(Ordering::SeqCst) {
                pause(1).await;
            }
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.checking.load(Ordering::SeqCst) {
            return Err(PasswordNotCheckedError::new("budget spent"));
        }
        let matches = phc == format!("remote${password}");
        if password == UNCHECKED {
            return Err(PasswordNotCheckedError::default());
        }
        Ok(matches)
    }
}

struct NotChecked {
    service: IdentityService<Store>,
    store: Arc<Store>,
    user_id: String,
    remote: Arc<Remote>,
    lockout: Arc<DefaultAccountLockout>,
    events: Events,
}

impl NotChecked {
    fn sign_in(&self, password: &str) -> Option<String> {
        sign_in(&self.service, IMPORTED, password)
    }

    async fn attempt(&self, password: &str) -> Option<TestUser> {
        self.service.sign_in(IMPORTED, password).await.unwrap()
    }

    fn status(&self) -> LockoutStatus {
        run(self.lockout.status(&self.user_id)).unwrap()
    }

    fn lockout_failures(&self) -> Vec<u32> {
        self.events
            .of("lockout")
            .into_iter()
            .map(|event| match event {
                IdentityEvent::Lockout { failures, .. } => failures,
                _ => 0,
            })
            .collect()
    }

    fn assert_unlocked_and_still_signs_in(&self) {
        let status = self.status();
        assert!(
            !status.locked,
            "no password was checked, so no lock may stand"
        );
        assert_eq!(status.failures, 0);
        assert!(self.events.of("lockout").is_empty());
        self.remote.check(true);
        assert_eq!(self.sign_in(PASSWORD), Some(self.user_id.clone()));
    }
}

fn account_lockout() -> Arc<DefaultAccountLockout> {
    Arc::new(
        DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new()))
            .with_max_attempts(NonZeroU32::new(MAX_ATTEMPTS).unwrap())
            .with_lock_duration(Duration::from_secs(60)),
    )
}

fn make_not_checked_service(
    configure: impl FnOnce(IdentityServiceBuilder<Store>) -> IdentityServiceBuilder<Store>,
) -> NotChecked {
    let store = Store::new();
    let user_id = store.import_user(IMPORTED, &format!("remote${PASSWORD}"));
    let remote = Arc::new(Remote::default());
    let lockout = account_lockout();
    let events = Events::default();
    let service = configure(
        builder(&store)
            .legacy_verifiers(vec![remote.clone()])
            .lockout(lockout.clone())
            .event_hook(events.hook()),
    )
    .build()
    .unwrap();
    NotChecked {
        service,
        store,
        user_id,
        remote,
        lockout,
        events,
    }
}

async fn until(condition: impl Fn() -> bool) {
    while !condition() {
        pause(1).await;
    }
}

#[test]
fn leaves_the_account_unlocked_after_more_than_max_attempts_unchecked_attempts() {
    let made = make_not_checked_service(|b| b);

    for _ in 0..MAX_ATTEMPTS + 2 {
        assert_eq!(made.sign_in(PASSWORD), None);
    }

    assert_eq!(made.remote.calls(), MAX_ATTEMPTS as usize + 2);
    assert_eq!(
        made.status().failures,
        0,
        "an attempt whose password was never checked must not count toward the lockout"
    );
    made.assert_unlocked_and_still_signs_in();
}

#[test]
fn reports_a_distinct_sign_in_failed_reason_for_an_unchecked_attempt() {
    let made = make_not_checked_service(|b| b);

    made.sign_in(PASSWORD);
    made.remote.check(true);
    made.sign_in("wrong-pw");

    let failed = |reason| IdentityEvent::SignInFailed {
        identifier: IMPORTED.to_owned(),
        reason,
        user_id: Some(made.user_id.clone()),
    };
    assert_eq!(
        made.events.of("sign_in.failed"),
        vec![
            failed(SignInFailureReason::NotChecked),
            failed(SignInFailureReason::WrongPassword),
        ]
    );
}

#[test]
fn keeps_counting_the_wrong_passwords_around_an_unchecked_attempt() {
    let made = make_not_checked_service(|b| b);
    made.remote.check(true);

    made.sign_in("wrong-1");
    made.sign_in("wrong-2");
    made.remote.check(false);
    made.sign_in(PASSWORD);
    assert_eq!(made.status().failures, 2);
    made.remote.check(true);
    made.sign_in("wrong-3");

    assert!(made.status().locked);
    assert_eq!(made.lockout_failures(), [MAX_ATTEMPTS]);
}

#[test]
fn leaves_the_account_unlocked_when_max_attempts_unchecked_attempts_overlap() {
    let made = make_not_checked_service(|b| b);
    made.remote.gate();

    let attempts = join_all((0..MAX_ATTEMPTS).map(|_| made.attempt(PASSWORD)));
    let driver = async {
        until(|| made.remote.entered() == MAX_ATTEMPTS as usize).await;
        let locked = made.lockout.status(&made.user_id).await.unwrap().locked;
        made.remote.open();
        locked
    };
    let (results, locked_while_held) = run(join(attempts, driver));

    assert!(
        locked_while_held,
        "the last overlapping reservation reaches the threshold before any is released"
    );
    assert!(results.iter().all(Option::is_none));
    assert!(
        !made.status().locked,
        "releasing the attempt that reached the threshold must drop its lock"
    );
    made.assert_unlocked_and_still_signs_in();
}

#[test]
fn does_not_keep_a_sign_in_counted_that_reserved_after_an_unchecked_transient_lock_landed() {
    let made = make_not_checked_service(|b| b);
    let parked_reads = Arc::new(AtomicUsize::new(0));
    let unparked = Arc::new(AtomicBool::new(false));
    {
        let (reads, unparked) = (parked_reads.clone(), unparked.clone());
        made.store.hooks().get_legacy_credential = hook(move |_: String| {
            let (reads, unparked) = (reads.clone(), unparked.clone());
            async move {
                if reads.fetch_add(1, Ordering::SeqCst) < MAX_ATTEMPTS as usize {
                    until(|| unparked.load(Ordering::SeqCst)).await;
                }
                None
            }
        });
    }
    let late_settled = AtomicUsize::new(0);

    let late = join_all((0..MAX_ATTEMPTS).map(|_| async {
        let result = made.attempt(PASSWORD).await;
        late_settled.fetch_add(1, Ordering::SeqCst);
        result
    }));
    let unchecked = async {
        until(|| parked_reads.load(Ordering::SeqCst) == MAX_ATTEMPTS as usize).await;
        made.remote.gate();
        join_all((0..MAX_ATTEMPTS).map(|_| made.attempt(PASSWORD))).await
    };
    let driver = async {
        until(|| made.remote.entered() == MAX_ATTEMPTS as usize).await;
        unparked.store(true, Ordering::SeqCst);
        until(|| late_settled.load(Ordering::SeqCst) == MAX_ATTEMPTS as usize).await;
        made.remote.open();
    };
    let ((late, _), ()) = run(join(join(late, unchecked), driver));

    assert!(late.iter().all(Option::is_none));
    made.assert_unlocked_and_still_signs_in();
}

#[test]
fn announces_the_lock_once_when_an_unchecked_attempt_reached_the_threshold_and_it_survives() {
    let made = make_not_checked_service(|b| b.protection_mode(ProtectionMode::LogOnly));
    made.remote.check(true);
    made.sign_in("wrong-1");
    made.sign_in("wrong-2");
    made.remote.gate();

    let unchecked = made.attempt(UNCHECKED);
    let checked_while_held = async {
        until(|| made.remote.entered() == 1).await;
        made.attempt("wrong-3").await
    };
    let driver = async {
        until(|| made.remote.entered() == 2).await;
        made.remote.open();
    };
    run(join(join(unchecked, checked_while_held), driver));

    assert!(made.status().locked);
    assert_eq!(
        made.lockout_failures(),
        [MAX_ATTEMPTS],
        "the lock that stands must be announced, or no unlock email goes out"
    );
}

#[test]
fn does_not_announce_again_when_an_unchecked_attempt_is_released_over_an_announced_lock() {
    let made = make_not_checked_service(|b| b.protection_mode(ProtectionMode::LogOnly));
    made.remote.check(true);
    for _ in 0..MAX_ATTEMPTS {
        made.sign_in("wrong-pw");
    }
    made.remote.check(false);

    made.sign_in(PASSWORD);

    assert!(made.status().locked);
    assert_eq!(made.lockout_failures(), [MAX_ATTEMPTS]);
}

/// Delegates to an [`DefaultAccountLockout`], answering `release_attempt` with
/// `release`.
struct ReleaseAs {
    inner: Arc<DefaultAccountLockout>,
    release: fn() -> Result<bool, IdentityError>,
}

#[async_trait]
impl AccountLockout for ReleaseAs {
    async fn status(&self, user_id: &str) -> Result<LockoutStatus, IdentityError> {
        self.inner.status(user_id).await
    }

    async fn reserve_attempt(&self, user_id: &str) -> Result<LockoutFailureResult, IdentityError> {
        self.inner.reserve_attempt(user_id).await
    }

    async fn release_attempt(&self, _user_id: &str) -> Result<bool, IdentityError> {
        (self.release)()
    }

    async fn reset(&self, user_id: &str) -> Result<(), IdentityError> {
        self.inner.reset(user_id).await
    }
}

#[test]
fn announces_the_lock_before_returning_the_error_when_the_release_itself_fails() {
    let lockout = account_lockout();
    let made = make_not_checked_service(|b| {
        b.lockout(Arc::new(ReleaseAs {
            inner: lockout.clone(),
            release: || Err(failure("store down")),
        }))
    });

    for _ in 0..MAX_ATTEMPTS {
        let error = run(made.service.sign_in(IMPORTED, PASSWORD)).unwrap_err();
        assert_eq!(error.message(), "store down");
    }

    assert_eq!(made.lockout_failures(), [MAX_ATTEMPTS]);
}

#[test]
fn leaves_the_account_unlocked_when_a_flood_of_unchecked_attempts_is_refused_by_the_transient_lock()
{
    let made = make_not_checked_service(|b| b);
    made.remote.gate();

    let checked = join_all((0..MAX_ATTEMPTS).map(|_| made.attempt(PASSWORD)));
    let flood = async {
        until(|| made.remote.entered() == MAX_ATTEMPTS as usize).await;
        let refused = join_all((0..MAX_ATTEMPTS * 2).map(|_| made.attempt(PASSWORD))).await;
        let entered = made.remote.entered();
        made.remote.open();
        (refused, entered)
    };
    let (_, (refused, entered)) = run(join(checked, flood));

    assert!(refused.iter().all(Option::is_none));
    assert_eq!(refused.len(), MAX_ATTEMPTS as usize * 2);
    assert_eq!(
        entered, MAX_ATTEMPTS as usize,
        "a refused attempt never reaches the verifier"
    );
    let status = made.status();
    assert!(
        !status.locked,
        "attempts refused only by a lock no checked password created must not keep it"
    );
    assert_eq!(status.failures, 0);
    assert!(made.events.of("lockout").is_empty());
}

#[test]
fn never_keeps_a_failure_for_an_unchecked_attempt_on_a_counting_lockout() {
    let counting = Arc::new(CountingLockout::default());
    let made = make_not_checked_service(|b| b.lockout(counting.clone()));

    made.sign_in(PASSWORD);
    assert!(counting.failures().is_empty());
    made.remote.check(true);
    made.sign_in("wrong-pw");

    assert_eq!(counting.failures(), vec![made.user_id.clone()]);
}

#[test]
fn keeps_the_attempt_counted_and_reports_the_lock_when_the_lockout_cannot_release_it() {
    let lockout = account_lockout();
    let made = make_not_checked_service(|b| {
        b.lockout(Arc::new(ReleaseAs {
            inner: lockout.clone(),
            release: || Ok(false),
        }))
    });

    for _ in 0..MAX_ATTEMPTS {
        made.sign_in(PASSWORD);
    }

    assert!(run(lockout.status(&made.user_id)).unwrap().locked);
    assert_eq!(
        made.lockout_failures(),
        [MAX_ATTEMPTS],
        "a lock that stands must announce itself once, or no unlock email goes out"
    );
}

#[test]
fn refuses_an_unchecked_attempt_with_the_same_result_and_floor_a_wrong_password_gets() {
    let store = Store::new();
    store.import_user(IMPORTED, &format!("remote${PASSWORD}"));
    let remote = Arc::new(Remote::default());
    let time = VirtualTime::new();
    let clock = time.clone();
    let service = IdentityService::builder(store.clone(), time.sleep())
        .passwords(Arc::new(CostedHasher(time.clone())))
        .legacy_verifiers(vec![remote.clone()])
        .failed_sign_in_floor(FLOOR)
        .monotonic(Arc::new(move || clock.now()))
        .build()
        .unwrap();
    assert!(NATIVE_KDF < FLOOR);

    let unchecked = time.elapsed(async {
        assert!(service.sign_in(IMPORTED, PASSWORD).await.unwrap().is_none());
    });
    remote.check(true);
    let wrong = time.elapsed(async {
        assert!(
            service
                .sign_in(IMPORTED, "wrong-pw")
                .await
                .unwrap()
                .is_none()
        );
    });

    assert_eq!((unchecked, wrong), (FLOOR, FLOOR));
}

#[test]
fn refuses_an_unchecked_resolver_answer_like_an_unknown_identifier() {
    let store = Store::new();
    let events = Events::default();
    let service = builder(&store)
        .unknown_identifier_resolver(FnResolver::new(|_, _| async {
            Err(PasswordNotCheckedError::new("circuit open"))
        }))
        .event_hook(events.hook())
        .build()
        .unwrap();

    assert_eq!(sign_in(&service, "ghost@b.co", "pw-ghost"), None);

    assert_eq!(
        events.all(),
        vec![IdentityEvent::SignInFailed {
            identifier: "ghost@b.co".to_owned(),
            reason: SignInFailureReason::NotChecked,
            user_id: None,
        }]
    );
}
