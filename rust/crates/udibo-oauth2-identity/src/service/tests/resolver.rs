//! `describe("IdentityService resolveUnknownIdentifier")`. A Rust resolver
//! answers `Ok(None)` for any failure after the password left the process
//! (TypeScript's throw), so the cases about logging a thrown error have no
//! counterpart: the service never sees one.

use std::sync::atomic::{AtomicBool, Ordering};

use super::timing::{CostedHasher, FLOOR, LockoutHolding, NATIVE_KDF, VirtualTime};
use super::*;
use crate::lockout::LockoutStatus;

const RESOLVER: Duration = Duration::from_millis(40);

type ResolveFn = dyn Fn(String, String) -> BoxFut<Result<Option<TestUser>, PasswordNotCheckedError>>
    + Send
    + Sync;

pub(in crate::service) struct FnResolver {
    resolve: Box<ResolveFn>,
    pub(in crate::service) calls: Mutex<Vec<(String, String)>>,
}

impl FnResolver {
    pub(in crate::service) fn new<F, Fut>(resolve: F) -> Arc<Self>
    where
        F: Fn(String, String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<TestUser>, PasswordNotCheckedError>> + Send + 'static,
    {
        Arc::new(Self {
            resolve: Box::new(move |identifier, password| Box::pin(resolve(identifier, password))),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub(in crate::service) fn refusing() -> Arc<Self> {
        Self::new(|_, _| async { Ok(None) })
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl UnknownIdentifierResolver<TestUser> for FnResolver {
    async fn resolve(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<Option<TestUser>, PasswordNotCheckedError> {
        self.calls
            .lock()
            .unwrap()
            .push((identifier.to_owned(), password.to_owned()));
        (self.resolve)(identifier.to_owned(), password.to_owned()).await
    }
}

/// `provision`: creates the user with the submitted password.
fn provision(
    store: &Arc<Store>,
    hasher: Arc<dyn PasswordHasher>,
    on_create: impl Fn(&TestUser) + Send + Sync + 'static,
) -> Arc<FnResolver> {
    let store = store.clone();
    let on_create = Arc::new(on_create);
    FnResolver::new(move |identifier, password| {
        let store = store.clone();
        let hasher = hasher.clone();
        let on_create = on_create.clone();
        async move {
            let credential = hasher.hash(&password).await;
            let user = store.create(email(&identifier), credential).await.unwrap();
            on_create(&user);
            Ok(Some(user))
        }
    })
}

struct ResolverService {
    store: Arc<Store>,
    service: IdentityService<Store>,
    events: Events,
}

fn make_resolver_service(
    store: Arc<Store>,
    resolver: Arc<FnResolver>,
    configure: impl FnOnce(IdentityServiceBuilder<Store>) -> IdentityServiceBuilder<Store>,
) -> ResolverService {
    let events = Events::default();
    let service = configure(
        builder(&store)
            .unknown_identifier_resolver(resolver)
            .event_hook(events.hook()),
    )
    .build()
    .unwrap();
    ResolverService {
        store,
        service,
        events,
    }
}

fn hashed(password: &str) -> PasswordCredential {
    let salt = crate::password::generate_salt(16);
    PasswordCredential::new(
        crate::password::hash_password(password, &salt, 1_000),
        salt,
        Some(crate::password::PasswordHashParams::new(
            crate::password::PBKDF2_SHA256,
            1_000,
        )),
    )
}

#[test]
fn is_not_consulted_when_the_identifier_finds_an_account() {
    let resolver = FnResolver::refusing();
    let made = make_resolver_service(Store::new(), resolver.clone(), |b| b);
    run(made
        .store
        .create(email("known@b.co"), hashed("right-password")))
    .unwrap();
    assert_eq!(sign_in(&made.service, "known@b.co", "wrong-password"), None);
    assert!(resolver.calls().is_empty());
}

#[test]
fn an_empty_identifier_names_no_account_and_never_reaches_the_resolver() {
    let resolver = FnResolver::refusing();
    let made = make_resolver_service(Store::new(), resolver.clone(), |b| b);
    run(made.store.create(email(""), hashed("right-password"))).unwrap();
    for identifier in ["", " \t\n"] {
        assert_eq!(sign_in(&made.service, identifier, "right-password"), None);
    }
    assert!(resolver.calls().is_empty());
}

#[test]
fn is_consulted_after_the_throttle() {
    let resolver = FnResolver::refusing();
    let made = make_resolver_service(Store::new(), resolver.clone(), |b| {
        b.rate_limiter(limiter(1))
    });
    sign_in(&made.service, "ghost@b.co", "pw");
    assert!(run(made.service.sign_in("ghost@b.co", "pw")).is_err());
    assert_eq!(resolver.calls().len(), 1);
}

#[test]
fn receives_the_trimmed_identifier_and_the_password_as_submitted() {
    let resolver = FnResolver::refusing();
    let made = make_resolver_service(Store::new(), resolver.clone(), |b| b);
    sign_in(&made.service, "  ghost@b.co ", " pw with spaces ");
    assert_eq!(
        resolver.calls(),
        vec![("ghost@b.co".to_owned(), " pw with spaces ".to_owned())]
    );
}

#[test]
fn signs_in_the_user_it_returns() {
    let store = Store::new();
    let created = Arc::new(Mutex::new(None));
    let seen = created.clone();
    let resolver = provision(&store, fast_passwords(), move |user| {
        *seen.lock().unwrap() = Some(user.clone());
    });
    let made = make_resolver_service(store, resolver, |b| b);
    let user = run(made.service.sign_in("new@b.co", "pw-remote")).unwrap();
    let created = created.lock().unwrap().clone().unwrap();
    assert_eq!(user, Some(created.clone()));
    assert_eq!(
        made.events.all(),
        vec![IdentityEvent::SignInSucceeded {
            user_id: created.id,
            identifier: "new@b.co".into(),
        }]
    );
}

#[test]
fn returns_the_stored_account_not_the_object_the_resolver_returned() {
    let store = Store::new();
    let inner = store.clone();
    let resolver = FnResolver::new(move |identifier, _| {
        let inner = inner.clone();
        async move {
            let created = inner
                .create(email(&identifier), hashed("pw-remote"))
                .await
                .unwrap();
            Ok(Some(TestUser {
                email: Some("other@b.co".into()),
                ..created
            }))
        }
    });
    let made = make_resolver_service(store.clone(), resolver, |b| b);
    let user = run(made.service.sign_in("new@b.co", "pw-remote"))
        .unwrap()
        .unwrap();
    assert_eq!(user.email.as_deref(), Some("new@b.co"));
}

struct ResetRecordingLockout(Mutex<Vec<String>>);

#[async_trait]
impl AccountLockout for ResetRecordingLockout {
    async fn status(&self, _user_id: &str) -> Result<LockoutStatus, IdentityError> {
        Ok(LockoutStatus::new(false, 0, None))
    }

    async fn reserve_attempt(&self, _user_id: &str) -> Result<LockoutFailureResult, IdentityError> {
        Ok(LockoutFailureResult::new(1, false, false, None))
    }

    async fn release_attempt(&self, _user_id: &str) -> Result<bool, IdentityError> {
        Ok(true)
    }

    async fn reset(&self, user_id: &str) -> Result<(), IdentityError> {
        self.0.lock().unwrap().push(user_id.to_owned());
        Ok(())
    }
}

#[test]
fn resets_the_identifiers_throttle_and_the_accounts_lockout_count_when_its_user_signs_in() {
    let store = Store::new();
    let accept = Arc::new(AtomicBool::new(false));
    let provisioner = provision(&store, fast_passwords(), |_| {});
    let gate = accept.clone();
    let resolver = FnResolver::new(move |identifier, password| {
        let gate = gate.clone();
        let provisioner = provisioner.clone();
        async move {
            if gate.load(Ordering::SeqCst) {
                provisioner.resolve(&identifier, &password).await
            } else {
                Ok(None)
            }
        }
    });
    let lockout = Arc::new(ResetRecordingLockout(Mutex::new(Vec::new())));
    let made = make_resolver_service(store, resolver, |b| {
        b.rate_limiter(limiter(2)).lockout(lockout.clone())
    });
    sign_in(&made.service, "new@b.co", "pw");
    accept.store(true, Ordering::SeqCst);
    let user = sign_in(&made.service, "new@b.co", "pw").unwrap();
    assert_eq!(*lockout.0.lock().unwrap(), vec![user]);
    sign_in(&made.service, "new@b.co", "wrong");
    assert_eq!(
        run(made.service.sign_in("new@b.co", "wrong")).unwrap(),
        None,
        "a third failure inside a limit of 2 fails unless the success reset the window"
    );
}

#[test]
fn refuses_an_existing_account_that_the_submitted_identifier_does_not_find() {
    let store = Store::new();
    let victim = run(store.create(email("victim@b.co"), hashed("old-leaked-pw"))).unwrap();
    let resolver = FnResolver::new(move |_, _| {
        let victim = victim.clone();
        async move { Ok(Some(victim)) }
    });
    let made = make_resolver_service(store, resolver, |b| b);
    assert_eq!(sign_in(&made.service, "Victim@b.co", "old-leaked-pw"), None);
    assert_eq!(
        made.events.all(),
        vec![IdentityEvent::SignInFailed {
            identifier: "Victim@b.co".into(),
            reason: SignInFailureReason::UnknownIdentifier,
            user_id: None,
        }]
    );
}

#[test]
fn refuses_a_different_account_than_the_one_the_identifier_now_finds() {
    let store = Store::new();
    let other = run(store.create(email("other@b.co"), hashed("shared-pw"))).unwrap();
    let inner = store.clone();
    let resolver = FnResolver::new(move |identifier, password| {
        let inner = inner.clone();
        let other = other.clone();
        async move {
            inner
                .create(email(&identifier), hashed(&password))
                .await
                .unwrap();
            Ok(Some(other))
        }
    });
    let made = make_resolver_service(store, resolver, |b| b);
    assert_eq!(sign_in(&made.service, "new@b.co", "shared-pw"), None);
    assert!(made.events.of("sign_in.succeeded").is_empty());
}

#[test]
fn refuses_an_account_whose_stored_credential_rejects_the_submitted_password() {
    let store = Store::new();
    let inner = store.clone();
    let resolver = FnResolver::new(move |identifier, _| {
        let inner = inner.clone();
        async move {
            Ok(Some(
                inner
                    .create(email(&identifier), hashed("a-different-password"))
                    .await
                    .unwrap(),
            ))
        }
    });
    let made = make_resolver_service(store, resolver, |b| b);
    assert_eq!(sign_in(&made.service, "new@b.co", "pw-remote"), None);
    assert!(made.events.of("sign_in.succeeded").is_empty());
    assert_eq!(
        made.events.of("sign_in.failed"),
        vec![IdentityEvent::SignInFailed {
            identifier: "new@b.co".into(),
            reason: SignInFailureReason::UnknownIdentifier,
            user_id: None,
        }]
    );
}

#[test]
fn refuses_an_account_with_no_stored_credential() {
    let store = Store::new();
    let inner = store.clone();
    let resolver = FnResolver::new(move |identifier, _| {
        let inner = inner.clone();
        async move {
            let user = inner
                .create(email(&identifier), hashed("pw"))
                .await
                .unwrap();
            inner.remove_credential(&user.id);
            Ok(Some(user))
        }
    });
    let made = make_resolver_service(store, resolver, |b| b);
    assert_eq!(sign_in(&made.service, "new@b.co", "pw"), None);
}

#[test]
fn refuses_a_returned_account_that_is_locked_held_to_the_floor() {
    let store = Store::new();
    let time = VirtualTime::new();
    let hasher: Arc<dyn PasswordHasher> = Arc::new(CostedHasher(time.clone()));
    let locked = Arc::new(LockoutHolding::default());
    let marker = locked.clone();
    let resolver = provision(&store, hasher.clone(), move |user| {
        *marker.user_id.lock().unwrap() = user.id.clone();
    });
    let events = Events::default();
    let clock = time.clone();
    let service = IdentityService::builder(store, time.sleep())
        .passwords(hasher)
        .failed_sign_in_floor(FLOOR)
        .lockout(locked.clone())
        .event_hook(events.hook())
        .unknown_identifier_resolver(resolver)
        .monotonic(Arc::new(move || clock.now()))
        .build()
        .unwrap();
    let result = Mutex::new(None);
    let took = time.elapsed(async {
        *result.lock().unwrap() = Some(service.sign_in("new@b.co", "pw").await.unwrap());
    });
    assert_eq!(result.into_inner().unwrap(), Some(None));
    assert_eq!(took, FLOOR);
    assert!(events.of("sign_in.succeeded").is_empty());
    assert_eq!(
        events.of("sign_in.locked"),
        vec![IdentityEvent::SignInLocked {
            user_id: locked.user_id.lock().unwrap().clone(),
            identifier: "new@b.co".into(),
            enforced: true,
        }]
    );
}

#[test]
fn signs_in_a_locked_returned_account_under_log_only_reporting_the_lock() {
    let store = Store::new();
    let locked = Arc::new(LockoutHolding::default());
    let marker = locked.clone();
    let resolver = provision(&store, fast_passwords(), move |user| {
        *marker.user_id.lock().unwrap() = user.id.clone();
    });
    let made = make_resolver_service(store, resolver, |b| {
        b.protection_mode(ProtectionMode::LogOnly)
            .lockout(locked.clone())
    });
    let user = sign_in(&made.service, "new@b.co", "pw").unwrap();
    assert_eq!(
        made.events.all(),
        vec![
            IdentityEvent::SignInLocked {
                user_id: user.clone(),
                identifier: "new@b.co".into(),
                enforced: false,
            },
            IdentityEvent::SignInSucceeded {
                user_id: user,
                identifier: "new@b.co".into(),
            },
        ]
    );
}

#[test]
fn emits_the_same_unknown_identifier_failure_as_having_no_resolver_when_it_refuses() {
    let failed = |resolver: Option<Arc<FnResolver>>| {
        let store = Store::new();
        let events = Events::default();
        let mut builder = builder(&store).event_hook(events.hook());
        if let Some(resolver) = resolver {
            builder = builder.unknown_identifier_resolver(resolver);
        }
        let service = builder.build().unwrap();
        assert_eq!(sign_in(&service, "ghost@b.co", "pw-ghost"), None);
        events.all()
    };
    let without = failed(None);
    assert_eq!(
        without,
        vec![IdentityEvent::SignInFailed {
            identifier: "ghost@b.co".into(),
            reason: SignInFailureReason::UnknownIdentifier,
            user_id: None,
        }]
    );
    assert_eq!(failed(Some(FnResolver::refusing())), without);
}

#[test]
fn holds_a_refusal_to_the_failed_sign_in_floor_measured_from_entry() {
    let time = VirtualTime::new();
    let slow = time.clone();
    let resolver = FnResolver::new(move |_, _| {
        slow.spend(RESOLVER);
        async { Ok(None) }
    });
    let clock = time.clone();
    let service = IdentityService::builder(Store::new(), time.sleep())
        .passwords(Arc::new(CostedHasher(time.clone())))
        .failed_sign_in_floor(FLOOR)
        .unknown_identifier_resolver(resolver)
        .monotonic(Arc::new(move || clock.now()))
        .build()
        .unwrap();
    assert_eq!(time.elapsed(service.sign_in("ghost@b.co", "pw")), FLOOR);
}

#[test]
fn still_spends_the_equalizing_hash_after_a_refusal() {
    let time = VirtualTime::new();
    let slow = time.clone();
    let resolver = FnResolver::new(move |_, _| {
        slow.spend(RESOLVER);
        async { Ok(None) }
    });
    let clock = time.clone();
    let service = IdentityService::builder(Store::new(), time.sleep())
        .passwords(Arc::new(CostedHasher(time.clone())))
        .failed_sign_in_floor(Duration::ZERO)
        .unknown_identifier_resolver(resolver)
        .monotonic(Arc::new(move || clock.now()))
        .build()
        .unwrap();
    assert_eq!(
        time.elapsed(service.sign_in("ghost@b.co", "pw")),
        RESOLVER + NATIVE_KDF,
        "with no floor, a refusal that skipped the hash would return sooner"
    );
}
