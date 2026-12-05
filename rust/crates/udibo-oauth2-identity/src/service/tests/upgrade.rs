//! `describe("IdentityService upgrade-on-login")`.

use std::sync::atomic::Ordering;

use super::rehash::{CountingLockout, FakeHashVerifier, track_replace_credential};
use super::*;
use crate::migration::Pbkdf2Verifier;

fn bcrypt() -> Arc<FakeHashVerifier> {
    FakeHashVerifier::new("bcrypt", "fakebcrypt")
}

#[test]
fn verifies_an_imported_hash_via_a_custom_verifier_rehashes_and_emits() {
    let store = Store::new();
    let user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let bcrypt = bcrypt();
    let events = Events::default();
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt.clone()])
        .event_hook(events.hook())
        .build()
        .unwrap();
    assert_eq!(
        sign_in(&service, "dev@b.co", "s3cret-pw"),
        Some(user_id.clone())
    );
    let upgraded = store.credential(&user_id).unwrap();
    assert_eq!(upgraded.hash.len(), 64);
    assert_eq!(upgraded.salt.len(), 32);
    assert_eq!(store.legacy(&user_id), None);
    assert_eq!(bcrypt.calls(), 1);
    assert_eq!(events.kinds(), ["password.upgraded", "sign_in.succeeded"]);
    assert!(matches!(
        events.last("password.upgraded"),
        IdentityEvent::PasswordUpgraded { verifier_id, .. } if verifier_id == "bcrypt"
    ));
}

struct RemovingDuringVerify {
    store: Arc<Store>,
    user_id: String,
}

#[async_trait]
impl LegacyPasswordVerifier for RemovingDuringVerify {
    fn id(&self) -> &str {
        "bcrypt"
    }

    fn can_verify(&self, phc: &str) -> bool {
        phc.starts_with("fakebcrypt$")
    }

    async fn verify(&self, password: &str, phc: &str) -> Result<bool, PasswordNotCheckedError> {
        self.store.state().legacy.remove(&self.user_id);
        Ok(phc == format!("fakebcrypt${password}"))
    }
}

#[test]
fn does_not_write_back_an_imported_password_removed_while_its_verify_ran() {
    let store = Store::new();
    let user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let service = builder(&store)
        .legacy_verifiers(vec![Arc::new(RemovingDuringVerify {
            store: store.clone(),
            user_id: user_id.clone(),
        })])
        .build()
        .unwrap();
    assert_eq!(sign_in(&service, "dev@b.co", "s3cret-pw"), None);
    assert_eq!(
        store.credential(&user_id),
        None,
        "the removal must win: no native hash of the removed password"
    );
}

#[test]
fn binds_the_upgrade_write_to_the_imported_hash_it_verified() {
    let store = Store::new();
    store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let bindings = Arc::new(Mutex::new(Vec::new()));
    let recorded = bindings.clone();
    store.hooks().replace_credential = hook(move |(_, _, _, binding): ReplaceArgs| {
        recorded.lock().unwrap().push(binding);
        async { None }
    });
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt()])
        .build()
        .unwrap();
    assert!(sign_in(&service, "dev@b.co", "s3cret-pw").is_some());
    assert_eq!(
        *bindings.lock().unwrap(),
        vec![ReplaceCredentialBinding::legacy("fakebcrypt$s3cret-pw")]
    );
}

#[test]
fn reset_password_clears_the_imported_hash_so_the_old_password_cannot_resurrect_it() {
    let store = Store::new();
    let user_id = store.import_user("reset@b.co", "fakebcrypt$old-pw");
    let resets = Outbox::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(resets.hook());
    let service = builder(&store)
        .tokens(tokens())
        .legacy_verifiers(vec![bcrypt()])
        .delivery(delivery)
        .build()
        .unwrap();
    run(service.request_password_reset("reset@b.co")).unwrap();
    assert!(
        run(service.reset_password(&resets.token(0), "brand-new-pw-1"))
            .unwrap()
            .is_some()
    );
    assert_eq!(store.legacy(&user_id), None);
    assert_eq!(sign_in(&service, "reset@b.co", "old-pw"), None);
    assert!(sign_in(&service, "reset@b.co", "brand-new-pw-1").is_some());
}

#[test]
fn rejects_an_unavailable_credential_read_after_losing_an_imported_upgrade_comparison() {
    let store = Store::new();
    store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let inner = store.clone();
    store.hooks().replace_credential = hook(move |_| {
        inner.hooks().get_credential =
            hook(|_| async { Some(Err(failure("credential read unavailable"))) });
        async { Some(Ok(false)) }
    });
    let events = Events::default();
    let lockout = Arc::new(CountingLockout::default());
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt()])
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();
    let error = run(service.sign_in("dev@b.co", "s3cret-pw")).unwrap_err();
    assert_eq!(error.message(), "credential read unavailable");
    assert!(events.all().is_empty());
    assert_eq!(
        lockout.failures().len(),
        1,
        "an attempt that fails stays counted toward the lockout"
    );
}

#[test]
fn signs_in_but_does_not_emit_password_upgraded_when_the_upgrade_persist_fails() {
    let store = Store::new();
    let user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    store.hooks().replace_credential = hook(|_| async { Some(Err(failure("db down"))) });
    let events = Events::default();
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt()])
        .event_hook(events.hook())
        .build()
        .unwrap();
    assert_eq!(sign_in(&service, "dev@b.co", "s3cret-pw"), Some(user_id));
    assert_eq!(events.kinds(), ["sign_in.succeeded"]);
}

#[test]
fn signs_in_both_overlapping_correct_sign_ins_on_an_imported_hash_and_upgrades_it_once() {
    let store = Store::new();
    let user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let tracked = track_replace_credential(&store);
    let events = Events::default();
    let lockout = Arc::new(CountingLockout::default());
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt()])
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();
    let (first, second) = run(futures_util::future::join(
        service.sign_in("dev@b.co", "s3cret-pw"),
        service.sign_in("dev@b.co", "s3cret-pw"),
    ));
    assert_eq!(tracked.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        tracked.wins.load(Ordering::SeqCst),
        1,
        "exactly one upgrade may win the race"
    );
    assert_eq!(
        [first.unwrap().map(|u| u.id), second.unwrap().map(|u| u.id)],
        [Some(user_id.clone()), Some(user_id.clone())],
        "the compare-and-set loser verified the same correct password"
    );
    assert_eq!(events.of("password.upgraded").len(), 1);
    assert_eq!(events.of("sign_in.succeeded").len(), 2);
    assert!(events.of("sign_in.failed").is_empty());
    assert!(
        lockout.failures().is_empty(),
        "a lost upgrade race is not a failed attempt"
    );
    assert!(store.credential(&user_id).is_some());
    assert_eq!(store.legacy(&user_id), None);
}

#[test]
fn still_rejects_the_imported_hash_sign_in_when_a_different_password_was_set() {
    let store = Store::new();
    let user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let changed = run(fast_passwords().hash("changed-pw-1234"));
    let inner = store.clone();
    let written = changed.clone();
    store.hooks().replace_credential =
        hook(move |(id, expected, credential, binding): ReplaceArgs| {
            inner.state().creds.insert(id.clone(), written.clone());
            let won = inner.replace_default(&id, expected.as_ref(), credential, &binding);
            async move { Some(Ok(won)) }
        });
    let events = Events::default();
    let lockout = Arc::new(CountingLockout::default());
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt()])
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();
    assert_eq!(sign_in(&service, "dev@b.co", "s3cret-pw"), None);
    assert_eq!(
        events.kinds(),
        ["sign_in.failed"],
        "a miss that fails re-verification upgrades nothing"
    );
    assert!(matches!(
        events.last("sign_in.failed"),
        IdentityEvent::SignInFailed {
            reason: SignInFailureReason::WrongPassword,
            ..
        }
    ));
    assert_eq!(lockout.failures(), vec![user_id.clone()]);
    assert_eq!(
        store.credential(&user_id),
        Some(changed),
        "the miss must not write"
    );
    assert_eq!(
        store.legacy(&user_id).as_deref(),
        Some("fakebcrypt$s3cret-pw")
    );
}

#[test]
fn reset_password_still_revokes_sessions_and_completes_when_clear_legacy_credential_fails() {
    let store = Store::new();
    let user_id = store.import_user("reset@b.co", "fakebcrypt$old-pw");
    store.hooks().clear_legacy_credential = hook(|_| async { Some(Err(failure("hook broke"))) });
    let revoked = Arc::new(Mutex::new(Vec::new()));
    let resets = Outbox::default();
    let events = Events::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(resets.hook());
    let service = builder(&store)
        .tokens(tokens())
        .sessions(Arc::new(RecordingSessions(revoked.clone())))
        .delivery(delivery)
        .event_hook(events.hook())
        .build()
        .unwrap();
    run(service.request_password_reset("reset@b.co")).unwrap();
    assert_eq!(
        run(service.reset_password(&resets.token(0), "brand-new-pw-1")).unwrap(),
        Some(user_id.clone())
    );
    assert_eq!(*revoked.lock().unwrap(), vec![user_id]);
    events.last("password_reset.completed");
}

#[test]
fn uses_the_native_path_on_the_next_sign_in() {
    let store = Store::new();
    store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let bcrypt = bcrypt();
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt.clone()])
        .build()
        .unwrap();
    assert!(sign_in(&service, "dev@b.co", "s3cret-pw").is_some());
    assert_eq!(bcrypt.calls(), 1);
    assert!(sign_in(&service, "dev@b.co", "s3cret-pw").is_some());
    assert_eq!(bcrypt.calls(), 1);
}

#[test]
fn never_consults_a_stale_legacy_hash_once_a_native_credential_exists() {
    let store = Store::new();
    let bcrypt = bcrypt();
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt.clone()])
        .build()
        .unwrap();
    let user = sign_up(&service, "current-native-pw", email("dev@b.co"));
    store.set_legacy(&user.id, "fakebcrypt$old-legacy-pw");
    assert_eq!(
        sign_in(&service, "dev@b.co", "old-legacy-pw"),
        None,
        "the old imported password must not resurrect via the legacy path"
    );
    assert_eq!(
        bcrypt.calls(),
        0,
        "the legacy verifier is never consulted when a native credential exists"
    );
    assert!(sign_in(&service, "dev@b.co", "current-native-pw").is_some());
}

#[test]
fn wrong_password_does_not_upgrade_and_fails_uniformly() {
    let store = Store::new();
    let user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let events = Events::default();
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt()])
        .event_hook(events.hook())
        .build()
        .unwrap();
    assert_eq!(sign_in(&service, "dev@b.co", "wrong"), None);
    assert_eq!(store.credential(&user_id), None);
    assert_eq!(
        store.legacy(&user_id).as_deref(),
        Some("fakebcrypt$s3cret-pw")
    );
    assert_eq!(events.kinds(), ["sign_in.failed"]);
}

#[test]
fn selects_the_verifier_whose_can_verify_matches_and_none_matching_fails() {
    let store = Store::new();
    let bcrypt_id = store.import_user("b@b.co", "fakebcrypt$pw-one");
    let argon_id = store.import_user("a@b.co", "fakeargon$pw-two");
    let orphan_id = store.import_user("o@b.co", "unknownfmt$pw-three");
    let bcrypt = bcrypt();
    let argon = FakeHashVerifier::new("argon2", "fakeargon");
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt.clone(), argon.clone()])
        .build()
        .unwrap();
    assert!(sign_in(&service, "b@b.co", "pw-one").is_some());
    assert!(sign_in(&service, "a@b.co", "pw-two").is_some());
    assert_eq!(bcrypt.calls(), 1);
    assert_eq!(argon.calls(), 1);
    assert!(store.credential(&bcrypt_id).is_some());
    assert!(store.credential(&argon_id).is_some());
    assert_eq!(sign_in(&service, "o@b.co", "pw-three"), None);
    assert_eq!(store.credential(&orphan_id), None);
}

#[test]
fn verifies_and_upgrades_a_built_in_pbkdf2_django_imported_hash() {
    let store = Store::new();
    let user_id = store.import_user(
        "dj@b.co",
        "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
    );
    let service = builder(&store)
        .legacy_verifiers(vec![Arc::new(Pbkdf2Verifier::new())])
        .build()
        .unwrap();
    assert!(sign_in(&service, "dj@b.co", "correct horse battery staple").is_some());
    assert!(store.credential(&user_id).is_some());
    assert_eq!(store.legacy(&user_id), None);
}

#[test]
fn without_legacy_verifiers_an_imported_only_user_has_no_usable_password() {
    let store = Store::new();
    store.import_user("dev@b.co", "fakebcrypt$s3cret-pw");
    let service = builder(&store).build().unwrap();
    assert_eq!(sign_in(&service, "dev@b.co", "s3cret-pw"), None);
}

#[test]
fn treats_an_empty_imported_hash_as_no_password_and_counts_no_failure() {
    let store = Store::new();
    let user_id = store.import_user("dev@b.co", "");
    let events = Events::default();
    let lockout = Arc::new(CountingLockout::default());
    let service = builder(&store)
        .legacy_verifiers(vec![bcrypt()])
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();

    assert_eq!(sign_in(&service, "dev@b.co", "x"), None);

    assert_eq!(
        events.of("sign_in.failed"),
        [IdentityEvent::SignInFailed {
            identifier: "dev@b.co".to_owned(),
            reason: SignInFailureReason::NoPassword,
            user_id: Some(user_id),
        }]
    );
    assert!(lockout.failures().is_empty());
}

#[cfg(all(feature = "argon2", feature = "bcrypt", feature = "scrypt"))]
#[test]
fn upgrades_bcrypt_argon2_and_scrypt_hashes_with_the_built_in_verifiers() {
    use crate::migration::{Argon2Verifier, BcryptVerifier, ScryptVerifier};

    let imported = [
        (
            "bcrypt",
            "$2b$04$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm",
        ),
        (
            "argon2",
            "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
        ),
        (
            "scrypt",
            "$scrypt$ln=10,r=8,p=1$TmFDbC1zYWx0LTE2Ynl0ZQ$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk",
        ),
    ];
    for (format, hash) in imported {
        let store = Store::new();
        let email = format!("{format}@b.co");
        let user_id = store.import_user(&email, hash);
        let events = Events::default();
        let service = builder(&store)
            .legacy_verifiers(vec![
                Arc::new(BcryptVerifier::new()),
                Arc::new(Argon2Verifier::new()),
                Arc::new(ScryptVerifier::new()),
            ])
            .event_hook(events.hook())
            .build()
            .unwrap();
        assert_eq!(sign_in(&service, &email, "wrong"), None, "{format}");
        assert_eq!(store.legacy(&user_id).as_deref(), Some(hash), "{format}");
        assert_eq!(
            sign_in(&service, &email, "password"),
            Some(user_id.clone()),
            "{format}"
        );
        assert_eq!(store.legacy(&user_id), None, "{format}");
        assert_eq!(sign_in(&service, &email, "password"), Some(user_id.clone()));
        assert!(matches!(
            events.last("password.upgraded"),
            IdentityEvent::PasswordUpgraded { verifier_id, .. } if verifier_id == format
        ));
    }
}
