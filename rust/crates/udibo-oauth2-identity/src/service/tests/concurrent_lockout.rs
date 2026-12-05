//! `describe("IdentityService lockout under concurrent sign-ins")`.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;
use crate::lockout::{DefaultAccountLockout, LockoutStatus, LockoutStore, MemoryLockoutStore};

const MAX_ATTEMPTS: u32 = 3;
const CONCURRENT_GUESSES: usize = 10;
const LOCK_DURATION: Duration = Duration::from_secs(60);

/// A hasher whose `verify` waits until released.
#[derive(Default)]
pub(in crate::service) struct GatedHasher {
    pub(in crate::service) verify_calls: AtomicUsize,
    released: AtomicBool,
}

impl GatedHasher {
    pub(in crate::service) fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
    }

    fn calls(&self) -> usize {
        self.verify_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PasswordHasher for GatedHasher {
    async fn hash(&self, password: &str) -> PasswordCredential {
        PasswordCredential::new(format!("gated:{password}"), "salt", None)
    }

    async fn verify(&self, password: &str, credential: &PasswordCredential) -> bool {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        while !self.released.load(Ordering::SeqCst) {
            pause(1).await;
        }
        credential.hash == format!("gated:{password}")
    }

    fn needs_rehash(&self, _credential: &PasswordCredential) -> bool {
        false
    }
}

struct Concurrent {
    service: IdentityService<Store>,
    events: Events,
    hasher: Arc<GatedHasher>,
    lockout: Arc<DefaultAccountLockout>,
    clock: Arc<ManualClock>,
}

fn make_concurrent_service(mode: ProtectionMode) -> Concurrent {
    let store = Store::new();
    let events = Events::default();
    let hasher = Arc::new(GatedHasher::default());
    let clock = ManualClock::new();
    let lockout = Arc::new(
        DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new()))
            .with_max_attempts(NonZeroU32::new(MAX_ATTEMPTS).unwrap())
            .with_lock_duration(LOCK_DURATION)
            .with_clock(clock.clone()),
    );
    let service = builder(&store)
        .passwords(hasher.clone())
        .lockout(lockout.clone())
        .protection_mode(mode)
        .event_hook(events.hook())
        .build()
        .unwrap();
    Concurrent {
        service,
        events,
        hasher,
        lockout,
        clock,
    }
}

fn sign_up_alice(service: &IdentityService<Store>) -> TestUser {
    sign_up(service, "hunter2hunter2", email("a@b.co"))
}

fn guess_concurrently(made: &Concurrent) -> Vec<Option<TestUser>> {
    let settled = AtomicUsize::new(0);
    let guesses = futures_util::future::join_all((0..CONCURRENT_GUESSES).map(|_| async {
        let result = made.service.sign_in("a@b.co", "wrong").await;
        settled.fetch_add(1, Ordering::SeqCst);
        result.unwrap()
    }));
    let release = async {
        while made.hasher.calls() + settled.load(Ordering::SeqCst) < CONCURRENT_GUESSES {
            pause(1).await;
        }
        made.hasher.release();
    };
    run(futures_util::future::join(guesses, release)).0
}

#[test]
fn lets_at_most_max_attempts_concurrent_guesses_reach_the_password_check() {
    let made = make_concurrent_service(ProtectionMode::Enforce);
    let user = sign_up_alice(&made.service);
    let results = guess_concurrently(&made);
    assert!(results.iter().all(Option::is_none));
    assert_eq!(
        made.hasher.calls(),
        MAX_ATTEMPTS as usize,
        "every guess past the budget must be refused before the password check"
    );
    let locked_until = made.clock.now() + LOCK_DURATION;
    assert_eq!(
        made.events.of("lockout"),
        vec![IdentityEvent::Lockout {
            user_id: user.id.clone(),
            identifier: "a@b.co".into(),
            failures: MAX_ATTEMPTS,
            locked_until: Some(locked_until),
            enforced: true,
        }]
    );
    let locked = made.events.of("sign_in.locked");
    assert_eq!(locked.len(), CONCURRENT_GUESSES - MAX_ATTEMPTS as usize);
    assert!(
        locked
            .iter()
            .all(|event| matches!(event, IdentityEvent::SignInLocked { enforced: true, .. }))
    );
    assert_eq!(
        made.events.of("sign_in.failed").len(),
        MAX_ATTEMPTS as usize
    );
    assert_eq!(
        run(made.lockout.status(&user.id)).unwrap().locked_until,
        Some(locked_until)
    );
}

#[test]
fn refuses_the_correct_password_once_concurrent_guesses_spent_the_budget() {
    let made = make_concurrent_service(ProtectionMode::Enforce);
    sign_up_alice(&made.service);
    guess_concurrently(&made);
    assert_eq!(sign_in(&made.service, "a@b.co", "hunter2hunter2"), None);
    assert_eq!(made.hasher.calls(), MAX_ATTEMPTS as usize);
}

#[test]
fn log_only_mode_verifies_every_concurrent_guess_and_still_locks_once() {
    let made = make_concurrent_service(ProtectionMode::LogOnly);
    let user = sign_up_alice(&made.service);
    guess_concurrently(&made);
    assert_eq!(made.hasher.calls(), CONCURRENT_GUESSES);
    let lockouts: Vec<(u32, bool)> = made
        .events
        .of("lockout")
        .into_iter()
        .map(|event| match event {
            IdentityEvent::Lockout {
                failures, enforced, ..
            } => (failures, enforced),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(lockouts, vec![(MAX_ATTEMPTS, false)]);
    let locked = made.events.of("sign_in.locked");
    assert_eq!(locked.len(), CONCURRENT_GUESSES - MAX_ATTEMPTS as usize);
    assert!(locked.iter().all(|event| matches!(
        event,
        IdentityEvent::SignInLocked {
            enforced: false,
            ..
        }
    )));
    assert_eq!(
        run(made.lockout.status(&user.id)).unwrap().failures,
        CONCURRENT_GUESSES as u32
    );
    assert!(sign_in(&made.service, "a@b.co", "hunter2hunter2").is_some());
    assert_eq!(
        run(made.lockout.status(&user.id)).unwrap(),
        LockoutStatus::new(false, 0, None)
    );
}

#[test]
fn log_only_mode_reports_an_account_the_status_read_already_found_locked_once_per_attempt() {
    let made = make_concurrent_service(ProtectionMode::LogOnly);
    sign_up_alice(&made.service);
    made.hasher.release();
    for _ in 0..MAX_ATTEMPTS {
        sign_in(&made.service, "a@b.co", "wrong");
    }
    assert!(made.events.of("sign_in.locked").is_empty());
    for _ in 0..2 {
        sign_in(&made.service, "a@b.co", "wrong");
    }
    let locked = made.events.of("sign_in.locked");
    assert_eq!(
        locked.len(),
        2,
        "the refused reservation must not report a lock the status read already reported"
    );
    assert!(locked.iter().all(|event| matches!(
        event,
        IdentityEvent::SignInLocked {
            enforced: false,
            ..
        }
    )));
}

struct ThrowingOnThreshold(AtomicUsize);

#[async_trait]
impl PasswordHasher for ThrowingOnThreshold {
    async fn hash(&self, password: &str) -> PasswordCredential {
        PasswordCredential::new(format!("plain:{password}"), "salt", None)
    }

    async fn verify(&self, password: &str, credential: &PasswordCredential) -> bool {
        let calls = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        if calls == MAX_ATTEMPTS as usize {
            panic!("verifier unavailable");
        }
        credential.hash == format!("plain:{password}")
    }

    fn needs_rehash(&self, _credential: &PasswordCredential) -> bool {
        false
    }
}

/// TypeScript's verifier throws on the threshold attempt; a Rust
/// `PasswordHasher::verify` cannot fail, so the attempt panics instead,
/// and the reservation must still lock the account.
#[test]
fn keeps_the_lock_when_the_attempt_that_reaches_the_threshold_panics() {
    let store = Store::new();
    let lockout = Arc::new(
        DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new()))
            .with_max_attempts(NonZeroU32::new(MAX_ATTEMPTS).unwrap())
            .with_lock_duration(LOCK_DURATION),
    );
    let service = builder(&store)
        .passwords(Arc::new(ThrowingOnThreshold(AtomicUsize::new(0))))
        .lockout(lockout.clone())
        .build()
        .unwrap();
    let user = sign_up_alice(&service);
    for _ in 0..MAX_ATTEMPTS - 1 {
        sign_in(&service, "a@b.co", "wrong");
    }
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sign_in(&service, "a@b.co", "wrong")
    }));
    assert!(panicked.is_err());
    sign_in(&service, "a@b.co", "wrong");
    assert!(run(lockout.status(&user.id)).unwrap().locked);
}

#[test]
fn signs_in_with_the_correct_password_on_the_attempt_that_reaches_the_threshold() {
    let made = make_concurrent_service(ProtectionMode::Enforce);
    let user = sign_up_alice(&made.service);
    made.hasher.release();
    for _ in 0..MAX_ATTEMPTS - 1 {
        sign_in(&made.service, "a@b.co", "wrong");
    }
    assert_eq!(
        sign_in(&made.service, "a@b.co", "hunter2hunter2"),
        Some(user.id.clone())
    );
    assert!(made.events.of("lockout").is_empty());
    assert_eq!(
        run(made.lockout.status(&user.id)).unwrap(),
        LockoutStatus::new(false, 0, None)
    );
}

#[test]
fn clears_the_reserved_attempt_when_the_sign_in_succeeds() {
    let made = make_concurrent_service(ProtectionMode::Enforce);
    let user = sign_up_alice(&made.service);
    made.hasher.release();
    for _ in 0..MAX_ATTEMPTS {
        assert!(sign_in(&made.service, "a@b.co", "hunter2hunter2").is_some());
    }
    for _ in 0..MAX_ATTEMPTS - 1 {
        sign_in(&made.service, "a@b.co", "wrong");
    }
    let status = run(made.lockout.status(&user.id)).unwrap();
    assert_eq!((status.locked, status.failures), (false, MAX_ATTEMPTS - 1));
}

#[test]
fn reserves_no_attempt_for_an_account_with_no_password() {
    let store = Store::new();
    store.hooks().get_credential = hook(|_| async { Some(Ok(None)) });
    let lockout_store = Arc::new(MemoryLockoutStore::new());
    let service = builder(&store)
        .lockout(Arc::new(
            DefaultAccountLockout::new(lockout_store.clone()).with_max_attempts(NonZeroU32::MIN),
        ))
        .build()
        .unwrap();
    let user = sign_up_alice(&service);
    for _ in 0..3 {
        sign_in(&service, "a@b.co", "anything");
    }
    assert_eq!(
        run(lockout_store.get(&user.id, SystemTime::now())).unwrap(),
        None
    );
}

struct RefusingLockout(Mutex<Vec<&'static str>>);

#[async_trait]
impl AccountLockout for RefusingLockout {
    async fn status(&self, _user_id: &str) -> Result<LockoutStatus, IdentityError> {
        Ok(LockoutStatus::new(false, 0, None))
    }

    async fn reserve_attempt(&self, _user_id: &str) -> Result<LockoutFailureResult, IdentityError> {
        self.0.lock().unwrap().push("reserve_attempt");
        Ok(LockoutFailureResult::new(
            4,
            true,
            false,
            Some(SystemTime::now() + LOCK_DURATION),
        ))
    }

    async fn release_attempt(&self, _user_id: &str) -> Result<bool, IdentityError> {
        self.0.lock().unwrap().push("release_attempt");
        Ok(true)
    }

    async fn reset(&self, _user_id: &str) -> Result<(), IdentityError> {
        Ok(())
    }
}

#[test]
fn refuses_through_a_custom_lockouts_reserve_attempt_before_checking_the_password() {
    let store = Store::new();
    let hasher = Arc::new(GatedHasher::default());
    hasher.release();
    let lockout = Arc::new(RefusingLockout(Mutex::new(Vec::new())));
    let service = builder(&store)
        .passwords(hasher.clone())
        .lockout(lockout.clone())
        .build()
        .unwrap();
    sign_up_alice(&service);
    assert_eq!(
        sign_in(&service, "a@b.co", "hunter2hunter2"),
        None,
        "a refused reservation must refuse even the correct password"
    );
    assert_eq!(hasher.calls(), 0);
    assert_eq!(
        *lockout.0.lock().unwrap(),
        vec!["reserve_attempt", "release_attempt"]
    );
}
