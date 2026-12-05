//! `describe("IdentityService")`. The two non-string-password cases have no
//! Rust counterpart: `&str` cannot hold another type.

use super::*;

#[test]
fn sign_up_applies_the_default_password_policy_when_none_is_configured() {
    let made = make_service();
    for password in ["short".to_owned(), "a".repeat(257)] {
        assert_eq!(
            code(run(made.service.sign_up(&password, email("a@b.co")))),
            IdentityErrorCode::WeakPassword,
            "{}-character password must not reach the hash",
            password.len()
        );
    }
    sign_up(&made.service, &"a".repeat(256), email("a@b.co"));
}

#[test]
fn reset_password_applies_the_default_password_policy_without_burning_the_token() {
    let made = make_service();
    sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_password_reset("a@b.co")).unwrap();
    let token = made.resets.token(0);
    for password in ["short".to_owned(), "a".repeat(257)] {
        assert_eq!(
            code(run(made.service.reset_password(&token, &password))),
            IdentityErrorCode::WeakPassword
        );
    }
    assert!(
        run(made.service.reset_password(&token, "goodpass1"))
            .unwrap()
            .is_some()
    );
    assert!(sign_in(&made.service, "a@b.co", "goodpass1").is_some());
}

#[test]
fn sign_up_creates_a_user_and_sign_in_verifies_credentials() {
    let made = make_service();
    let user = sign_up(
        &made.service,
        "hunter2hunter2",
        email_and_username("a@b.co", "alice"),
    );
    assert_eq!(
        sign_in(&made.service, "a@b.co", "hunter2hunter2"),
        Some(user.id.clone())
    );
    assert_eq!(
        sign_in(&made.service, "alice", "hunter2hunter2"),
        Some(user.id.clone())
    );
    assert_eq!(sign_in(&made.service, "a@b.co", "nope"), None);
    assert_eq!(sign_in(&made.service, "ghost", "hunter2hunter2"), None);
}

struct CountingHasher {
    inner: Arc<dyn PasswordHasherLike>,
    hashes: Mutex<u32>,
}

#[async_trait]
impl PasswordHasherLike for CountingHasher {
    async fn hash(&self, password: &str) -> PasswordCredential {
        *self.hashes.lock().unwrap() += 1;
        self.inner.hash(password).await
    }

    async fn verify(&self, password: &str, credential: &PasswordCredential) -> bool {
        self.inner.verify(password, credential).await
    }

    fn needs_rehash(&self, credential: &PasswordCredential) -> bool {
        self.inner.needs_rehash(credential)
    }
}

#[test]
fn sign_in_spends_a_hash_even_when_the_user_has_no_stored_credential() {
    let store = Store::new();
    store.insert(
        TestUser {
            id: "u1".into(),
            email: Some("sso@b.co".into()),
            username: None,
        },
        None,
    );
    let hasher = Arc::new(CountingHasher {
        inner: fast_passwords(),
        hashes: Mutex::new(0),
    });
    let service = builder(&store).passwords(hasher.clone()).build().unwrap();
    assert_eq!(sign_in(&service, "sso@b.co", "whatever12"), None);
    assert_eq!(*hasher.hashes.lock().unwrap(), 1);
}

#[test]
fn password_reset_is_enumeration_safe_and_rotates_the_credential_and_sessions() {
    let made = make_service();
    sign_up(
        &made.service,
        "oldpassword1",
        email_and_username("a@b.co", "alice"),
    );
    run(made.service.request_password_reset("nobody@b.co")).unwrap();
    assert_eq!(made.resets.len(), 0);

    run(made.service.request_password_reset("a@b.co")).unwrap();
    assert_eq!(made.resets.len(), 1);
    assert_eq!(made.verifications.len(), 0);
    let token = made.resets.token(0);
    assert_eq!(
        made.resets.all()[0].url.as_deref(),
        Some(format!("https://app.example/reset-password?token={token}").as_str())
    );

    let result = run(made.service.reset_password(&token, "newpassword1")).unwrap();
    assert!(result.is_some());
    assert_eq!(made.revoked.lock().unwrap().len(), 1);
    assert_eq!(sign_in(&made.service, "a@b.co", "oldpassword1"), None);
    assert_eq!(sign_in(&made.service, "a@b.co", "newpassword1"), result);
    assert_eq!(
        run(made.service.reset_password(&token, "again12345")).unwrap(),
        None
    );
}

#[test]
fn email_verification_delivers_a_link_and_marks_verified_on_consume() {
    let made = make_service();
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_email_verification(&user.id, "a@b.co")).unwrap();
    assert_eq!(made.verifications.len(), 1);
    let token = made.verifications.token(0);
    assert_eq!(
        made.verifications.all()[0].url.as_deref(),
        Some(format!("https://app.example/verify-email?token={token}").as_str())
    );
    assert_eq!(
        run(made.service.verify_email(&token, Some(&user.id))).unwrap(),
        VerifyEmailResult::Success {
            user_id: user.id.clone(),
            email: Some("a@b.co".into()),
        }
    );
    assert_eq!(made.store.verified(), vec![user.id.clone()]);
    assert_eq!(
        run(made.service.verify_email(&token, Some(&user.id))).unwrap(),
        VerifyEmailResult::Invalid
    );
    assert_eq!(
        run(made.service.verify_email("garbage", Some(&user.id))).unwrap(),
        VerifyEmailResult::Invalid
    );
}

#[test]
fn verify_email_passes_the_address_the_token_was_issued_for() {
    let made = make_service();
    let user = sign_up(
        &made.service,
        "hunter2hunter2",
        email("attacker@evil.example"),
    );
    run(made
        .service
        .request_email_verification(&user.id, "attacker@evil.example"))
    .unwrap();
    let token = made.verifications.token(0);
    made.store.change_email(&user.id, "victim@corp.example");
    assert!(matches!(
        run(made.service.verify_email(&token, Some(&user.id))).unwrap(),
        VerifyEmailResult::Success { .. }
    ));
    assert!(made.store.verified().is_empty());
}

fn service_with_clock() -> (Made, Arc<ManualClock>) {
    let clock = ManualClock::new();
    let store = Store::new();
    let resets = Outbox::default();
    let verifications = Outbox::default();
    let revoked = Arc::new(Mutex::new(Vec::new()));
    let mut delivery = hooks();
    delivery.send_password_reset = Some(resets.hook());
    delivery.send_email_verification = Some(verifications.hook());
    let service = builder(&store)
        .tokens(tokens_on(&clock))
        .sessions(Arc::new(RecordingSessions(revoked.clone())))
        .delivery(delivery)
        .base_url("https://app.example")
        .build()
        .unwrap();
    (
        Made {
            service,
            store,
            resets,
            verifications,
            revoked,
        },
        clock,
    )
}

#[test]
fn verify_email_reports_an_expired_token_distinctly() {
    let (made, clock) = service_with_clock();
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_email_verification(&user.id, "a@b.co")).unwrap();
    let token = made.verifications.token(0);
    clock.advance(Duration::from_secs(24 * 60 * 60 + 1));
    assert_eq!(
        run(made.service.verify_email(&token, Some(&user.id))).unwrap(),
        VerifyEmailResult::Expired
    );
}

#[test]
fn verify_email_asks_a_request_with_no_session_to_sign_in_and_keeps_the_link() {
    let made = make_service();
    let owner = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_email_verification(&owner.id, "a@b.co")).unwrap();
    let token = made.verifications.token(0);
    for session in [None, Some("")] {
        assert_eq!(
            run(made.service.verify_email(&token, session)).unwrap(),
            VerifyEmailResult::SignInRequired
        );
    }
    assert!(
        made.store.verified().is_empty(),
        "a click with no session must not vouch"
    );
    assert_eq!(
        run(made.service.verify_email(&token, Some(&owner.id))).unwrap(),
        VerifyEmailResult::Success {
            user_id: owner.id.clone(),
            email: Some("a@b.co".into()),
        }
    );
    assert_eq!(made.store.verified(), vec![owner.id]);
}

#[test]
fn verify_email_refuses_another_accounts_session_and_keeps_the_link() {
    let made = make_service();
    let owner = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    let other = sign_up(&made.service, "hunter2hunter2", email("other@b.co"));
    run(made.service.request_email_verification(&owner.id, "a@b.co")).unwrap();
    let token = made.verifications.token(0);
    assert_eq!(
        run(made.service.verify_email(&token, Some(&other.id))).unwrap(),
        VerifyEmailResult::WrongAccount
    );
    assert!(made.store.verified().is_empty());
    assert!(matches!(
        run(made.service.verify_email(&token, Some(&owner.id))).unwrap(),
        VerifyEmailResult::Success { .. }
    ));
    assert_eq!(made.store.verified(), vec![owner.id]);
}

#[test]
fn verify_email_reports_an_expired_spent_or_unknown_link_whatever_session_presents_it() {
    let (made, clock) = service_with_clock();
    let owner = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_email_verification(&owner.id, "a@b.co")).unwrap();
    let spent = made.verifications.token(0);
    assert!(matches!(
        run(made.service.verify_email(&spent, Some(&owner.id))).unwrap(),
        VerifyEmailResult::Success { .. }
    ));
    run(made.service.request_email_verification(&owner.id, "a@b.co")).unwrap();
    let expiring = made.verifications.token(1);
    for session in [None, Some("someone-else"), Some(owner.id.as_str())] {
        assert_eq!(
            run(made.service.verify_email(&spent, session)).unwrap(),
            VerifyEmailResult::Invalid
        );
        assert_eq!(
            run(made.service.verify_email("garbage", session)).unwrap(),
            VerifyEmailResult::Invalid
        );
    }
    clock.advance(Duration::from_secs(24 * 60 * 60 + 1));
    for session in [None, Some("someone-else")] {
        assert_eq!(
            run(made.service.verify_email(&expiring, session)).unwrap(),
            VerifyEmailResult::Expired
        );
    }
}

#[test]
fn invalidates_the_minted_token_and_stays_uniform_when_delivery_throws() {
    let store = Store::new();
    let outbox = Outbox::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(outbox.failing("mailer down"));
    let service = builder(&store)
        .tokens(tokens())
        .delivery(delivery)
        .build()
        .unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_password_reset("a@b.co")).unwrap();
    let token = outbox.token(0);
    assert!(!token.is_empty());
    assert_eq!(
        run(service.reset_password(&token, "newpassword1")).unwrap(),
        None
    );
}

/// A token store whose next `mark_consumed` fails.
pub(in crate::service) struct FailNextConsume {
    pub(in crate::service) inner: MemoryTokenFlowStore,
    pub(in crate::service) fail: Mutex<bool>,
}

#[async_trait]
impl TokenFlowStore for FailNextConsume {
    async fn save(&self, record: crate::token_flow::TokenFlowRecord) -> Result<(), IdentityError> {
        self.inner.save(record).await
    }

    async fn get(
        &self,
        token_hash: &str,
    ) -> Result<Option<crate::token_flow::TokenFlowRecord>, IdentityError> {
        self.inner.get(token_hash).await
    }

    async fn mark_consumed(&self, token_hash: &str, at: SystemTime) -> Result<bool, IdentityError> {
        if std::mem::take(&mut *self.fail.lock().unwrap()) {
            return Err(failure("store down"));
        }
        self.inner.mark_consumed(token_hash, at).await
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        self.inner.delete_by_subject(purpose, subject).await
    }

    async fn replace_pending(
        &self,
        record: crate::token_flow::TokenFlowRecord,
    ) -> Result<(), IdentityError> {
        self.inner.replace_pending(record).await
    }
}

#[test]
fn reports_invalidated_false_and_leaves_the_token_live_when_cleanup_fails_too() {
    let store = Store::new();
    let outbox = Outbox::default();
    let events = Events::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(outbox.failing("mailer down"));
    let service = builder(&store)
        .tokens(TokenFlowService::new(Arc::new(FailNextConsume {
            inner: MemoryTokenFlowStore::new(),
            fail: Mutex::new(true),
        })))
        .delivery(delivery)
        .event_hook(events.hook())
        .build()
        .unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_password_reset("a@b.co")).unwrap();
    assert_eq!(
        events.last("delivery.failed"),
        IdentityEvent::DeliveryFailed {
            hook: DeliveryHookName::SendPasswordReset,
            invalidated: false,
            error: "mailer down".into(),
        }
    );
    assert!(
        run(service.reset_password(&outbox.token(0), "newpassword1"))
            .unwrap()
            .is_some(),
        "invalidated: false means exactly this: an undelivered token stays live"
    );
}

#[test]
fn verify_email_leaves_the_link_usable_when_mark_email_verified_fails() {
    let store = Store::new();
    let fail_next = Arc::new(Mutex::new(true));
    store.hooks().mark_email_verified = hook(move |_| {
        let fail_next = fail_next.clone();
        async move {
            std::mem::take(&mut *fail_next.lock().unwrap()).then(|| Err(failure("db write failed")))
        }
    });
    let outbox = Outbox::default();
    let mut delivery = hooks();
    delivery.send_email_verification = Some(outbox.hook());
    let service = builder(&store)
        .tokens(tokens())
        .delivery(delivery)
        .build()
        .unwrap();
    let user = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_email_verification(&user.id, "a@b.co")).unwrap();
    let token = outbox.token(0);
    let error = run(service.verify_email(&token, Some(&user.id))).unwrap_err();
    assert_eq!(error.message(), "db write failed");
    assert!(matches!(
        run(service.verify_email(&token, Some(&user.id))).unwrap(),
        VerifyEmailResult::Success { .. }
    ));
    assert_eq!(store.verified(), vec![user.id]);
}

/// `makeEventService`: every link hook recording, sessions, events.
pub(in crate::service) struct EventService {
    pub(in crate::service) service: IdentityService<Store>,
    pub(in crate::service) events: Events,
    pub(in crate::service) resets: Outbox,
    pub(in crate::service) verifications: Outbox,
}

pub(in crate::service) struct FixedSessions(pub(in crate::service) Result<u64, &'static str>);

#[async_trait]
impl RevocableSessionService for FixedSessions {
    async fn revoke_all_by_user(&self, _user_id: &str) -> Result<u64, IdentityError> {
        self.0.map_err(failure)
    }

    async fn revoke_others(&self, _user_id: &str, _keep: &str) -> Result<u64, IdentityError> {
        Ok(0)
    }
}

pub(in crate::service) fn make_event_service(
    configure: impl FnOnce(IdentityServiceBuilder<Store>) -> IdentityServiceBuilder<Store>,
) -> EventService {
    let store = Store::new();
    let events = Events::default();
    let (resets, verifications, unlocks, links): (Outbox, Outbox, Outbox, Outbox) =
        Default::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(Outbox::hook(&resets));
    delivery.send_email_verification = Some(Outbox::hook(&verifications));
    delivery.send_account_unlock = Some(Outbox::hook(&unlocks));
    delivery.send_sign_in_link = Some(Outbox::hook(&links));
    let builder = builder(&store)
        .tokens(tokens())
        .sessions(Arc::new(FixedSessions(Ok(1))))
        .delivery(delivery)
        .event_hook(events.hook());
    EventService {
        service: configure(builder).build().unwrap(),
        events,
        resets,
        verifications,
    }
}

#[test]
fn reset_password_reports_failed_and_returns_the_error_when_session_revocation_fails() {
    let made = make_event_service(|builder| {
        builder.sessions(Arc::new(FixedSessions(Err("session store down"))))
    });
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_password_reset("a@b.co")).unwrap();
    let error = run(made
        .service
        .reset_password(&made.resets.token(0), "newpassword1"))
    .unwrap_err();
    assert_eq!(error.message(), "session store down");
    assert!(made.events.of("password_reset.completed").is_empty());
    assert_eq!(
        made.events.last("password_reset.failed"),
        IdentityEvent::PasswordResetFailed {
            reason: PasswordResetFailureReason::SessionRevocationFailed,
            user_id: Some(user.id.clone()),
        }
    );
    assert_eq!(
        sign_in(&made.service, "a@b.co", "newpassword1"),
        Some(user.id)
    );
}

#[test]
fn reset_password_lets_exactly_one_of_two_concurrent_submissions_set_the_password() {
    let store = Store::new();
    let writes = Arc::new(Mutex::new(0u32));
    let counted = writes.clone();
    store.hooks().reset_credential = hook(move |_| {
        let counted = counted.clone();
        async move {
            let first = {
                let mut writes = counted.lock().unwrap();
                *writes += 1;
                *writes == 1
            };
            if first {
                pause(20).await;
            }
            None
        }
    });
    let events = Events::default();
    let outbox = Outbox::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(outbox.hook());
    let service = builder(&store)
        .tokens(tokens())
        .delivery(delivery)
        .event_hook(events.hook())
        .build()
        .unwrap();
    let user = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_password_reset("a@b.co")).unwrap();
    let token = outbox.token(0);
    let passwords = ["firstpassword1", "secondpassword2"];
    let results = run(futures_util::future::join_all(
        passwords
            .iter()
            .map(|password| service.reset_password(&token, password)),
    ));
    let winners: Vec<usize> = results
        .iter()
        .enumerate()
        .filter(|(_, result)| matches!(result, Ok(Some(_))))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(winners.len(), 1);
    let winner = winners[0];
    assert_eq!(results[winner].as_ref().unwrap(), &Some(user.id.clone()));
    assert_eq!(*writes.lock().unwrap(), 1);
    assert_eq!(
        sign_in(&service, "a@b.co", passwords[winner]),
        Some(user.id)
    );
    assert_eq!(sign_in(&service, "a@b.co", passwords[1 - winner]), None);
    assert_eq!(events.of("password_reset.completed").len(), 1);
}

#[test]
fn enforces_the_password_policy_on_sign_up_and_reset_password() {
    let store = Store::new();
    let outbox = Outbox::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(outbox.hook());
    let service = builder(&store)
        .tokens(tokens())
        .password_policy(PasswordPolicy::new().with_min_length(10))
        .delivery(delivery)
        .build()
        .unwrap();
    assert_eq!(
        code(run(service.sign_up("short", email("a@b.co")))),
        IdentityErrorCode::WeakPassword
    );
    sign_up(&service, "longenough1", email("a@b.co"));
    run(service.request_password_reset("a@b.co")).unwrap();
    assert_eq!(
        code(run(service.reset_password(&outbox.token(0), "short"))),
        IdentityErrorCode::WeakPassword
    );
    assert!(
        run(service.reset_password(&outbox.token(0), "newlongpass1"))
            .unwrap()
            .is_some()
    );
}

#[test]
fn throttles_sign_in_per_identifier() {
    let store = Store::new();
    let service = builder(&store).rate_limiter(limiter(3)).build().unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    for _ in 0..3 {
        assert_eq!(sign_in(&service, "a@b.co", "wrong"), None);
    }
    let error = run(service.sign_in("a@b.co", "wrong")).unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert!(error.retry_after().is_some());
    assert_eq!(sign_in(&service, "other@b.co", "x"), None);
}

#[test]
fn shares_one_sign_in_window_across_letter_casings_of_an_identifier() {
    let store = Store::new();
    let service = builder(&store).rate_limiter(limiter(3)).build().unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    for identifier in ["a@b.co", "A@b.co", "a@B.CO"] {
        assert_eq!(sign_in(&service, identifier, "wrong"), None);
    }
    assert_eq!(
        code(run(service.sign_in(" A@B.CO ", "wrong"))),
        IdentityErrorCode::RateLimited
    );
    run(service.reset_sign_in_throttle("A@B.co")).unwrap();
    assert_eq!(sign_in(&service, "a@b.co", "wrong"), None);
}

#[test]
fn throttles_and_resets_on_the_normalize_identifier_form() {
    let store = Store::new();
    let service = builder(&store)
        .normalize_identifier(|identifier| {
            identifier
                .chars()
                .filter(|c| c.is_ascii_digit() || *c == '+')
                .collect()
        })
        .rate_limiter(limiter(3))
        .build()
        .unwrap();
    for identifier in ["+1 555 010 0000", "+1-555-010-0000", "+15550100000"] {
        assert_eq!(sign_in(&service, identifier, "wrong"), None);
    }
    assert_eq!(
        code(run(service.sign_in("+1 (555) 010-0000", "x"))),
        IdentityErrorCode::RateLimited
    );
    run(service.reset_sign_in_throttle("+1 (555) 010 0000")).unwrap();
    assert_eq!(sign_in(&service, "+15550100000", "wrong"), None);
}

#[test]
fn keeps_a_case_preserving_normalize_identifiers_identifiers_in_separate_windows() {
    let store = Store::new();
    let service = builder(&store)
        .normalize_identifier(str::to_owned)
        .rate_limiter(limiter(3))
        .build()
        .unwrap();
    sign_up(&service, "attacker-pass", username("Bob"));
    sign_up(&service, "victim-pass-1", username("bob"));
    for _ in 0..2 {
        assert_eq!(sign_in(&service, "bob", "guess"), None);
    }
    assert!(sign_in(&service, "Bob", "attacker-pass").is_some());
    assert_eq!(sign_in(&service, "bob", "guess"), None);
    assert_eq!(
        code(run(service.sign_in("bob", "guess"))),
        IdentityErrorCode::RateLimited
    );
}

#[test]
fn looks_up_reports_and_signs_in_on_the_normalize_identifier_form() {
    let store = Store::new();
    let looked = Arc::new(Mutex::new(Vec::new()));
    let recorded = looked.clone();
    store.hooks().find_by_identifier = hook(move |identifier: String| {
        recorded.lock().unwrap().push(identifier);
        async { None }
    });
    let events = Events::default();
    let service = builder(&store)
        .normalize_identifier(|identifier| {
            if identifier.contains('@') {
                identifier.to_lowercase()
            } else {
                identifier.to_owned()
            }
        })
        .rate_limiter(limiter(2))
        .event_hook(events.hook())
        .build()
        .unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    assert_eq!(sign_in(&service, " A@B.CO ", "wrong"), None);
    assert_eq!(*looked.lock().unwrap(), vec!["a@b.co".to_owned()]);
    assert!(matches!(
        events.last("sign_in.failed"),
        IdentityEvent::SignInFailed { identifier, .. } if identifier == "a@b.co"
    ));
    assert!(sign_in(&service, "A@b.Co", "hunter2hunter2").is_some());
    assert!(matches!(
        events.last("sign_in.succeeded"),
        IdentityEvent::SignInSucceeded { identifier, .. } if identifier == "a@b.co"
    ));
}

#[test]
fn throttles_an_unknown_identifier_identically() {
    let store = Store::new();
    let service = builder(&store).rate_limiter(limiter(2)).build().unwrap();
    assert_eq!(sign_in(&service, "ghost@b.co", "x"), None);
    assert_eq!(sign_in(&service, "ghost@b.co", "x"), None);
    assert_eq!(
        code(run(service.sign_in("ghost@b.co", "x"))),
        IdentityErrorCode::RateLimited
    );
}

#[test]
fn resets_the_sign_in_throttle_on_a_successful_sign_in() {
    let store = Store::new();
    let service = builder(&store).rate_limiter(limiter(2)).build().unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    assert_eq!(sign_in(&service, "a@b.co", "wrong"), None);
    assert!(sign_in(&service, "a@b.co", "hunter2hunter2").is_some());
    assert_eq!(sign_in(&service, "a@b.co", "wrong"), None);
    assert_eq!(sign_in(&service, "a@b.co", "wrong"), None);
}

#[test]
fn throttles_request_password_reset_per_email_known_and_unknown_alike() {
    let store = Store::new();
    let outbox = Outbox::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(outbox.hook());
    let service = builder(&store)
        .tokens(tokens())
        .delivery(delivery)
        .rate_limiter(limiter(2))
        .build()
        .unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_password_reset("a@b.co")).unwrap();
    run(service.request_password_reset("a@b.co")).unwrap();
    assert_eq!(outbox.len(), 2);
    let error = run(service.request_password_reset("a@b.co")).unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert!(error.retry_after().is_some());
    assert_eq!(outbox.len(), 2);
    run(service.request_password_reset("ghost@b.co")).unwrap();
    run(service.request_password_reset("ghost@b.co")).unwrap();
    assert_eq!(
        code(run(service.request_password_reset("ghost@b.co"))),
        IdentityErrorCode::RateLimited
    );
    assert_eq!(outbox.len(), 2);
}

#[test]
fn throttles_request_email_verification_per_user() {
    let store = Store::new();
    let outbox = Outbox::default();
    let mut delivery = hooks();
    delivery.send_email_verification = Some(outbox.hook());
    let service = builder(&store)
        .tokens(tokens())
        .delivery(delivery)
        .rate_limiter(limiter(1))
        .build()
        .unwrap();
    let alice = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    let bob = sign_up(&service, "hunter2hunter2", email("b@b.co"));
    run(service.request_email_verification(&alice.id, "a@b.co")).unwrap();
    assert_eq!(
        code(run(service.request_email_verification(&alice.id, "a@b.co"))),
        IdentityErrorCode::RateLimited
    );
    assert_eq!(outbox.len(), 1);
    run(service.request_email_verification(&bob.id, "b@b.co")).unwrap();
    assert_eq!(outbox.len(), 2);
}

#[test]
fn case_folds_the_request_password_reset_throttle_key() {
    let store = Store::new();
    let outbox = Outbox::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(outbox.hook());
    let service = builder(&store)
        .tokens(tokens())
        .delivery(delivery)
        .rate_limiter(limiter(2))
        .build()
        .unwrap();
    run(service.request_password_reset("ghost@b.co")).unwrap();
    run(service.request_password_reset("Ghost@B.Co")).unwrap();
    assert_eq!(
        code(run(service.request_password_reset("GHOST@B.CO"))),
        IdentityErrorCode::RateLimited
    );
    assert_eq!(outbox.len(), 0);
}

#[test]
fn throttles_request_account_unlock_per_user() {
    let store = Store::new();
    let outbox = Outbox::default();
    let mut delivery = hooks();
    delivery.send_account_unlock = Some(outbox.hook());
    let service = builder(&store)
        .tokens(tokens())
        .delivery(delivery)
        .rate_limiter(limiter(1))
        .build()
        .unwrap();
    let alice = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_account_unlock(&alice.id, "a@b.co")).unwrap();
    assert_eq!(
        code(run(service.request_account_unlock(&alice.id, "a@b.co"))),
        IdentityErrorCode::RateLimited
    );
    assert_eq!(outbox.len(), 1);
}

#[test]
fn log_only_mode_sends_the_email_and_never_fails_on_the_email_flow_throttle() {
    let store = Store::new();
    let outbox = Outbox::default();
    let events = Events::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(outbox.hook());
    let service = builder(&store)
        .tokens(tokens())
        .delivery(delivery)
        .rate_limiter(limiter(1))
        .protection_mode(ProtectionMode::LogOnly)
        .event_hook(events.hook())
        .build()
        .unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_password_reset("a@b.co")).unwrap();
    run(service.request_password_reset("a@b.co")).unwrap();
    assert_eq!(outbox.len(), 2);
    assert!(matches!(
        events.last("password_reset.rate_limited"),
        IdentityEvent::PasswordResetRateLimited { email, enforced: false, .. } if email == "a@b.co"
    ));
}

#[test]
fn consume_sign_in_link_options_debug_redacts_the_nonce() {
    let options = ConsumeSignInLinkOptions::default().with_nonce(Some("SECRET-NONCE"));
    let printed = format!("{options:?}");
    assert!(!printed.contains("SECRET-NONCE"), "{printed}");
}
