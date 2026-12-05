//! `describe("IdentityService password rehash on sign-in")` and the shared
//! helpers of the legacy-store tests.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::lockout::LockoutStatus;
use crate::password::{
    DEFAULT_PBKDF2_ITERATIONS, LEGACY_PBKDF2_ITERATIONS, PBKDF2_SHA256, PasswordHashParams,
    generate_salt, hash_password,
};

/// `fakeHashVerifier`: accepts `<prefix>$<password>`.
pub(in crate::service) struct FakeHashVerifier {
    pub(in crate::service) id: &'static str,
    pub(in crate::service) prefix: &'static str,
    pub(in crate::service) calls: AtomicUsize,
}

impl FakeHashVerifier {
    pub(in crate::service) fn new(id: &'static str, prefix: &'static str) -> Arc<Self> {
        Arc::new(Self {
            id,
            prefix,
            calls: AtomicUsize::new(0),
        })
    }

    pub(in crate::service) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl LegacyPasswordVerifier for FakeHashVerifier {
    fn id(&self) -> &str {
        self.id
    }

    fn can_verify(&self, phc: &str) -> bool {
        phc.starts_with(&format!("{}$", self.prefix))
    }

    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(phc == format!("{}${password}", self.prefix))
    }
}

/// `countingLockout`: records each reserved failure by user id.
#[derive(Default)]
pub(in crate::service) struct CountingLockout(pub(in crate::service) Mutex<Vec<String>>);

impl CountingLockout {
    fn uncount(&self, user_id: &str) -> bool {
        let mut failures = self.0.lock().unwrap();
        match failures.iter().rposition(|id| id == user_id) {
            Some(index) => {
                failures.remove(index);
                true
            }
            None => false,
        }
    }

    pub(in crate::service) fn failures(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait]
impl AccountLockoutLike for CountingLockout {
    async fn status(&self, _user_id: &str) -> Result<LockoutStatus, IdentityError> {
        Ok(LockoutStatus::new(false, 0, None))
    }

    async fn reserve_attempt(&self, user_id: &str) -> Result<LockoutFailureResult, IdentityError> {
        self.0.lock().unwrap().push(user_id.to_owned());
        Ok(LockoutFailureResult::new(1, false, false, None))
    }

    async fn release_attempt(&self, user_id: &str) -> Result<bool, IdentityError> {
        Ok(self.uncount(user_id))
    }

    async fn reset(&self, user_id: &str) -> Result<(), IdentityError> {
        self.uncount(user_id);
        Ok(())
    }
}

/// `trackReplaceCredential`: counts compare-and-set calls and wins,
/// pausing before each so overlapping sign-ins interleave.
#[derive(Default)]
pub(in crate::service) struct Tracked {
    pub(in crate::service) calls: AtomicUsize,
    pub(in crate::service) wins: AtomicUsize,
}

pub(in crate::service) fn track_replace_credential(store: &Arc<Store>) -> Arc<Tracked> {
    let tracked = Arc::new(Tracked::default());
    let counter = tracked.clone();
    let inner = store.clone();
    store.hooks().replace_credential = hook(
        move |(user_id, expected, credential, binding): ReplaceArgs| {
            let counter = counter.clone();
            let inner = inner.clone();
            async move {
                counter.calls.fetch_add(1, Ordering::SeqCst);
                pause(1).await;
                let won = inner.replace_default(&user_id, expected.as_ref(), credential, &binding);
                if won {
                    counter.wins.fetch_add(1, Ordering::SeqCst);
                }
                Some(Ok(won))
            }
        },
    );
    tracked
}

fn seed_legacy_user(store: &Arc<Store>) -> (TestUser, PasswordCredential) {
    let salt = generate_salt(16);
    let credential = PasswordCredential::new(
        hash_password("hunter2hunter2", &salt, LEGACY_PBKDF2_ITERATIONS),
        salt,
        None,
    );
    let user = run(store.create(email("a@b.co"), credential.clone())).unwrap();
    (user, credential)
}

fn default_builder(store: &Arc<Store>) -> IdentityServiceBuilder<Store> {
    builder(store).passwords(Arc::new(PasswordIdentityService::new()))
}

#[test]
fn verifies_a_credential_stored_without_params_against_the_original_work_factor() {
    let store = Store::new();
    let (user, _) = seed_legacy_user(&store);
    let service = default_builder(&store).build().unwrap();
    assert_eq!(sign_in(&service, "a@b.co", "hunter2hunter2"), Some(user.id));
}

#[test]
fn rehashes_a_credential_weaker_than_the_current_configuration_after_it_verifies() {
    let store = Store::new();
    let (user, credential) = seed_legacy_user(&store);
    let service = default_builder(&store).build().unwrap();
    sign_in(&service, "a@b.co", "hunter2hunter2");
    let stored = store.credential(&user.id).unwrap();
    assert_eq!(
        stored.params,
        Some(PasswordHashParams::new(
            PBKDF2_SHA256,
            DEFAULT_PBKDF2_ITERATIONS
        ))
    );
    assert_ne!(
        stored.hash, credential.hash,
        "the stored hash must be replaced, not just re-labelled"
    );
}

#[test]
fn still_rejects_the_wrong_password_after_a_credential_has_been_rehashed() {
    let store = Store::new();
    seed_legacy_user(&store);
    let service = default_builder(&store).build().unwrap();
    sign_in(&service, "a@b.co", "hunter2hunter2");
    assert_eq!(sign_in(&service, "a@b.co", "wrong-password"), None);
    assert!(sign_in(&service, "a@b.co", "hunter2hunter2").is_some());
}

#[test]
fn leaves_a_credential_already_at_the_current_work_factor_untouched() {
    let store = Store::new();
    let passwords = fast_passwords();
    let hashed = run(passwords.hash("hunter2hunter2"));
    run(store.create(email("a@b.co"), hashed)).unwrap();
    let tracked = track_replace_credential(&store);
    let service = builder(&store).passwords(passwords).build().unwrap();
    sign_in(&service, "a@b.co", "hunter2hunter2");
    assert_eq!(tracked.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn rejects_an_unavailable_credential_read_after_losing_a_rehash_comparison() {
    let store = Store::new();
    seed_legacy_user(&store);
    let inner = store.clone();
    store.hooks().replace_credential = hook(move |_| {
        inner.hooks().get_credential =
            hook(|_| async { Some(Err(failure("credential read unavailable"))) });
        async { Some(Ok(false)) }
    });
    let events = Events::default();
    let lockout = Arc::new(CountingLockout::default());
    let service = default_builder(&store)
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();
    let error = run(service.sign_in("a@b.co", "hunter2hunter2")).unwrap_err();
    assert_eq!(error.message(), "credential read unavailable");
    assert!(events.all().is_empty());
    assert_eq!(
        lockout.failures().len(),
        1,
        "an attempt that fails stays counted toward the lockout"
    );
}

#[test]
fn signs_the_user_in_even_when_persisting_the_rehash_fails() {
    let store = Store::new();
    let (user, _) = seed_legacy_user(&store);
    store.hooks().replace_credential = hook(|_| async { Some(Err(failure("db down"))) });
    let service = default_builder(&store).build().unwrap();
    assert_eq!(sign_in(&service, "a@b.co", "hunter2hunter2"), Some(user.id));
}

#[test]
fn signs_in_both_overlapping_correct_sign_ins_when_only_one_rehash_can_win() {
    let store = Store::new();
    let (user, _) = seed_legacy_user(&store);
    let tracked = track_replace_credential(&store);
    let events = Events::default();
    let lockout = Arc::new(CountingLockout::default());
    let service = default_builder(&store)
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();
    let (first, second) = run(futures_util::future::join(
        service.sign_in("a@b.co", "hunter2hunter2"),
        service.sign_in("a@b.co", "hunter2hunter2"),
    ));
    assert_eq!(tracked.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        tracked.wins.load(Ordering::SeqCst),
        1,
        "exactly one rehash may win the race"
    );
    assert_eq!(
        [first.unwrap().map(|u| u.id), second.unwrap().map(|u| u.id)],
        [Some(user.id.clone()), Some(user.id.clone())],
        "the compare-and-set loser verified the same correct password"
    );
    assert_eq!(events.kinds(), ["sign_in.succeeded", "sign_in.succeeded"]);
    assert!(
        lockout.failures().is_empty(),
        "a lost rehash race is not a failed attempt"
    );
    assert_eq!(
        store
            .credential(&user.id)
            .unwrap()
            .params
            .unwrap()
            .iterations,
        DEFAULT_PBKDF2_ITERATIONS
    );
}

#[test]
fn still_rejects_the_sign_in_when_the_compare_and_set_misses_because_the_password_changed() {
    let store = Store::new();
    let (user, _) = seed_legacy_user(&store);
    let changed = run(fast_passwords().hash("changed-pw-1234"));
    let inner = store.clone();
    let written = changed.clone();
    store.hooks().replace_credential = hook(
        move |(user_id, expected, credential, binding): ReplaceArgs| {
            inner.state().creds.insert(user_id.clone(), written.clone());
            let won = inner.replace_default(&user_id, expected.as_ref(), credential, &binding);
            async move { Some(Ok(won)) }
        },
    );
    let events = Events::default();
    let lockout = Arc::new(CountingLockout::default());
    let service = default_builder(&store)
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();
    assert_eq!(sign_in(&service, "a@b.co", "hunter2hunter2"), None);
    assert_eq!(
        events.of("sign_in.failed"),
        vec![IdentityEvent::SignInFailed {
            identifier: "a@b.co".into(),
            reason: SignInFailureReason::WrongPassword,
            user_id: Some(user.id.clone()),
        }]
    );
    assert_eq!(lockout.failures(), vec![user.id.clone()]);
    assert_eq!(
        store.credential(&user.id),
        Some(changed),
        "the miss must not write"
    );
    assert!(sign_in(&service, "a@b.co", "changed-pw-1234").is_some());
}

#[test]
fn rejects_the_sign_in_when_the_compare_and_set_misses_and_the_credential_is_then_absent() {
    let store = Store::new();
    let (user, _) = seed_legacy_user(&store);
    let inner = store.clone();
    store.hooks().replace_credential = hook(
        move |(user_id, expected, credential, binding): ReplaceArgs| {
            inner.remove_credential(&user_id);
            let won = inner.replace_default(&user_id, expected.as_ref(), credential, &binding);
            async move { Some(Ok(won)) }
        },
    );
    let events = Events::default();
    let lockout = Arc::new(CountingLockout::default());
    let service = default_builder(&store)
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();
    assert_eq!(
        sign_in(&service, "a@b.co", "hunter2hunter2"),
        None,
        "an absent credential authenticates nobody"
    );
    assert_eq!(events.of("sign_in.failed").len(), 1);
    assert!(events.of("sign_in.succeeded").is_empty());
    assert_eq!(lockout.failures(), vec![user.id.clone()]);
    assert_eq!(store.credential(&user.id), None, "the miss must not write");
}
