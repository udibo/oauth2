//! `describe("IdentityService failed sign-in timing")`, on virtual time: the
//! costed hasher and verifier and the floor's sleep advance one clock that
//! the service reads instead of `Instant::now`. TypeScript's out-of-range
//! floor case has no counterpart: a `Duration` cannot be negative.

use std::collections::BTreeMap;
use std::time::Instant;

use super::*;
use crate::lockout::LockoutStatus;

const DEFAULT_FLOOR: Duration = Duration::from_millis(250);
pub(in crate::service) const FLOOR: Duration = Duration::from_millis(150);
pub(in crate::service) const NATIVE_KDF: Duration = Duration::from_millis(6);
const LEGACY_KDF: Duration = Duration::from_millis(120);

#[derive(Clone)]
pub(in crate::service) struct VirtualTime {
    base: Instant,
    elapsed: Arc<Mutex<Duration>>,
}

impl VirtualTime {
    pub(in crate::service) fn new() -> Self {
        Self {
            base: Instant::now(),
            elapsed: Arc::default(),
        }
    }

    pub(in crate::service) fn spend(&self, duration: Duration) {
        *self.elapsed.lock().unwrap() += duration;
    }

    pub(in crate::service) fn now(&self) -> Instant {
        self.base + *self.elapsed.lock().unwrap()
    }

    pub(in crate::service) fn sleep(&self) -> Sleep {
        let time = self.clone();
        Arc::new(move |duration| {
            time.spend(duration);
            Box::pin(async {})
        })
    }

    pub(in crate::service) fn elapsed<T>(&self, future: impl Future<Output = T>) -> Duration {
        let started = self.now();
        run(future);
        self.now() - started
    }
}

pub(in crate::service) struct CostedHasher(pub(in crate::service) VirtualTime);

#[async_trait]
impl PasswordHasher for CostedHasher {
    async fn hash(&self, password: &str) -> PasswordCredential {
        self.0.spend(NATIVE_KDF);
        PasswordCredential::new(format!("costed:{password}"), "salt", None)
    }

    async fn verify(&self, password: &str, credential: &PasswordCredential) -> bool {
        self.0.spend(NATIVE_KDF);
        credential.hash == format!("costed:{password}")
    }

    fn needs_rehash(&self, _credential: &PasswordCredential) -> bool {
        false
    }
}

struct CostedVerifier(VirtualTime);

#[async_trait]
impl LegacyPasswordVerifier for CostedVerifier {
    fn id(&self) -> &str {
        "costed-legacy"
    }

    fn can_verify(&self, phc: &str) -> bool {
        phc.starts_with("costed-legacy$")
    }

    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
        self.0.spend(LEGACY_KDF);
        Ok(phc == format!("costed-legacy${password}"))
    }
}

pub(in crate::service) struct UncheckedVerifier;

#[async_trait]
impl LegacyPasswordVerifier for UncheckedVerifier {
    fn id(&self) -> &str {
        "unchecked"
    }

    fn can_verify(&self, phc: &str) -> bool {
        phc.starts_with("unchecked$")
    }

    async fn verify(&self, _password: &str, _phc: &str) -> Result<bool, PasswordNotCheckedError> {
        Err(PasswordNotCheckedError::new("not checked"))
    }
}

#[derive(Default)]
pub(in crate::service) struct LockoutHolding {
    pub(in crate::service) user_id: Mutex<String>,
    pub(in crate::service) over_budget_user_id: Mutex<String>,
}

#[async_trait]
impl AccountLockout for LockoutHolding {
    async fn status(&self, user_id: &str) -> Result<LockoutStatus, IdentityError> {
        Ok(if *self.user_id.lock().unwrap() == user_id {
            LockoutStatus::new(true, 3, Some(SystemTime::now() + Duration::from_secs(60)))
        } else {
            LockoutStatus::new(false, 0, None)
        })
    }

    async fn reserve_attempt(&self, user_id: &str) -> Result<LockoutFailureResult, IdentityError> {
        Ok(if *self.over_budget_user_id.lock().unwrap() == user_id {
            LockoutFailureResult::new(
                4,
                true,
                false,
                Some(SystemTime::now() + Duration::from_secs(60)),
            )
        } else {
            LockoutFailureResult::new(1, false, false, None)
        })
    }

    async fn release_attempt(&self, _user_id: &str) -> Result<bool, IdentityError> {
        Ok(true)
    }

    async fn reset(&self, _user_id: &str) -> Result<(), IdentityError> {
        Ok(())
    }
}

struct Timing {
    service: IdentityService<Store>,
    store: Arc<Store>,
    time: VirtualTime,
    locked: Arc<LockoutHolding>,
}

fn make_timing_service(floor: Duration) -> Timing {
    let store = Store::new();
    let time = VirtualTime::new();
    let locked = Arc::new(LockoutHolding::default());
    let clock = time.clone();
    let service = IdentityService::builder(store.clone(), time.sleep())
        .passwords(Arc::new(CostedHasher(time.clone())))
        .legacy_verifiers(vec![
            Arc::new(CostedVerifier(time.clone())),
            Arc::new(UncheckedVerifier),
        ])
        .failed_sign_in_floor(floor)
        .lockout(locked.clone())
        .monotonic(Arc::new(move || clock.now()))
        .build()
        .unwrap();
    Timing {
        service,
        store,
        time,
        locked,
    }
}

fn costed(password: &str) -> PasswordCredential {
    PasswordCredential::new(format!("costed:{password}"), "salt", None)
}

fn seed_branches(made: &Timing) -> BTreeMap<&'static str, &'static str> {
    let store = &made.store;
    run(store.create(email("native@b.co"), costed("right-password"))).unwrap();
    store.import_user("imported@b.co", "costed-legacy$right-password");
    store.import_user("unreadable@b.co", "no-verifier-claims-this");
    store.import_user("unchecked@b.co", "unchecked$right-password");
    let passwordless = run(store.create(email("none@b.co"), costed("x"))).unwrap();
    store.remove_credential(&passwordless.id);
    let locked = run(store.create(email("locked@b.co"), costed("right-password"))).unwrap();
    *made.locked.user_id.lock().unwrap() = locked.id;
    let over = run(store.create(email("over-budget@b.co"), costed("right-password"))).unwrap();
    *made.locked.over_budget_user_id.lock().unwrap() = over.id;
    BTreeMap::from([
        ("unknown identifier", "ghost@b.co"),
        ("wrong native password", "native@b.co"),
        ("wrong imported password", "imported@b.co"),
        ("imported hash no verifier claims", "unreadable@b.co"),
        ("imported password not checked", "unchecked@b.co"),
        ("account with no password at all", "none@b.co"),
        ("locked account", "locked@b.co"),
        ("attempt refused by its reservation", "over-budget@b.co"),
    ])
}

#[test]
fn holds_every_rejected_branch_to_the_floor_measured_from_entry() {
    let made = make_timing_service(FLOOR);
    for (branch, identifier) in seed_branches(&made) {
        let took = made.time.elapsed(async {
            assert!(
                made.service
                    .sign_in(identifier, "wrong-password")
                    .await
                    .unwrap()
                    .is_none()
            );
        });
        assert_eq!(took, FLOOR, "{branch} returned off the floor");
    }
}

#[test]
fn spends_a_password_hash_on_an_attempt_its_reservation_refuses() {
    let made = make_timing_service(Duration::ZERO);
    let branches = seed_branches(&made);
    for branch in [
        "wrong native password",
        "attempt refused by its reservation",
    ] {
        assert_eq!(
            made.time
                .elapsed(made.service.sign_in(branches[branch], "wrong-password")),
            NATIVE_KDF,
            "{branch}: with no floor to hide behind, a refusal that skipped the hash would return visibly sooner"
        );
    }
}

#[test]
fn spends_a_password_hash_on_an_attempt_whose_password_was_not_checked() {
    let made = make_timing_service(Duration::ZERO);
    let branches = seed_branches(&made);
    for branch in [
        "imported hash no verifier claims",
        "imported password not checked",
    ] {
        assert_eq!(
            made.time
                .elapsed(made.service.sign_in(branches[branch], "wrong-password")),
            NATIVE_KDF,
            "{branch}"
        );
    }
}

#[test]
fn floors_a_rejection_at_250ms_with_no_option_set() {
    let store = Store::new();
    let time = VirtualTime::new();
    let clock = time.clone();
    let service = IdentityService::builder(store, time.sleep())
        .passwords(Arc::new(CostedHasher(time.clone())))
        .monotonic(Arc::new(move || clock.now()))
        .build()
        .unwrap();
    assert_eq!(
        time.elapsed(service.sign_in("ghost@b.co", "wrong-password")),
        DEFAULT_FLOOR
    );
}

#[test]
fn does_not_delay_a_successful_sign_in() {
    let made = make_timing_service(Duration::from_secs(5));
    run(made
        .store
        .create(email("native@b.co"), costed("right-password")))
    .unwrap();
    let took = made.time.elapsed(async {
        assert!(
            made.service
                .sign_in("native@b.co", "right-password")
                .await
                .unwrap()
                .is_some()
        );
    });
    assert!(took < Duration::from_secs(5));
}

#[test]
fn measures_the_floor_with_the_real_clock_by_default() {
    let store = Store::new();
    let service = IdentityService::builder(store, thread_sleep())
        .passwords(fast_passwords())
        .failed_sign_in_floor(Duration::from_millis(50))
        .build()
        .unwrap();
    let started = Instant::now();
    assert_eq!(sign_in(&service, "ghost@b.co", "x"), None);
    assert!(started.elapsed() >= Duration::from_millis(50));
}

#[test]
fn holds_request_answers_for_unknown_emails_to_the_floor() {
    let store = Store::new();
    let time = VirtualTime::new();
    let clock = time.clone();
    let mut delivery = hooks();
    delivery.send_sign_in_link = Some(Outbox::default().hook());
    delivery.send_sign_in_code = Some(CodeOutbox::default().hook());
    let service = IdentityService::builder(store, time.sleep())
        .passwords(Arc::new(CostedHasher(time.clone())))
        .monotonic(Arc::new(move || clock.now()))
        .failed_sign_in_floor(FLOOR)
        .tokens(tokens())
        .sign_in_codes(
            Arc::new(crate::otp::MemoryOtpStore::new()),
            SignInCodes::default(),
        )
        .delivery(delivery)
        .base_url("https://app.example")
        .build()
        .unwrap();
    assert_eq!(
        time.elapsed(service.request_password_reset("ghost@b.co")),
        FLOOR
    );
    assert_eq!(
        time.elapsed(service.request_sign_in_link("ghost@b.co", Default::default())),
        FLOOR
    );
    assert_eq!(
        time.elapsed(service.request_sign_in_code("ghost@b.co")),
        FLOOR
    );
}

#[cfg(feature = "argon2")]
#[test]
fn mixed_refusals_run_the_same_derivations() {
    use crate::password::{DERIVATIONS, MixedPasswordHasher, PBKDF2_SHA256, PasswordHashParams};
    for hasher in [
        MixedPasswordHasher::default(),
        MixedPasswordHasher::write_argon2id(),
    ] {
        let store = Store::new();
        let hasher = hasher.with_iterations(std::num::NonZeroU32::new(8).unwrap());
        let service = IdentityService::builder(store.clone(), VirtualTime::new().sleep())
            .passwords(Arc::new(hasher))
            .failed_sign_in_floor(Duration::ZERO)
            .build()
            .unwrap();
        let mut argon = PasswordHashParams::new("argon2id", 2);
        argon.settings = Some("v=19,m=32768,p=1".to_owned());
        let blank = run(store.create(email("none@b.co"), costed("unused"))).unwrap();
        store.remove_credential(&blank.id);
        for (name, p) in [
            ("pb@b.co", PasswordHashParams::new(PBKDF2_SHA256, 8)),
            ("argon@b.co", argon),
            ("bad@b.co", PasswordHashParams::new("argon2id", 2)),
        ] {
            run(store.create(
                email(name),
                PasswordCredential::new("0".repeat(64), "0".repeat(32), Some(p)),
            ))
            .unwrap();
        }
        for name in [
            "ghost@b.co",
            "none@b.co",
            "pb@b.co",
            "argon@b.co",
            "bad@b.co",
        ] {
            DERIVATIONS.with_borrow_mut(Vec::clear);
            assert!(run(service.sign_in(name, "wrong")).unwrap().is_none());
            DERIVATIONS.with_borrow(|calls| {
                assert_eq!(
                    calls,
                    &[
                        ("pb", 8),
                        ("pb", 1),
                        ("argon", 19456),
                        ("argon", 32768),
                        ("argon", 65536)
                    ],
                    "{name}"
                )
            });
        }
    }
}
