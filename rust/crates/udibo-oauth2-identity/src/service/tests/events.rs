//! `describe("IdentityService events")`.

use super::basics::make_event_service;
use super::*;

#[test]
fn emits_sign_up_and_sign_in_succeeded() {
    let made = make_event_service(|builder| builder);
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    sign_in(&made.service, "a@b.co", "hunter2hunter2");
    assert_eq!(
        made.events.last("sign_up"),
        IdentityEvent::SignUp {
            user_id: user.id.clone()
        }
    );
    assert_eq!(
        made.events.last("sign_in.succeeded"),
        IdentityEvent::SignInSucceeded {
            user_id: user.id,
            identifier: "a@b.co".into(),
        }
    );
}

#[test]
fn emits_sign_in_failed_with_the_failure_reason() {
    let made = make_event_service(|builder| builder);
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    sign_in(&made.service, "ghost@b.co", "x");
    sign_in(&made.service, "a@b.co", "wrong");
    assert_eq!(
        made.events.of("sign_in.failed"),
        vec![
            IdentityEvent::SignInFailed {
                identifier: "ghost@b.co".into(),
                reason: SignInFailureReason::UnknownIdentifier,
                user_id: None,
            },
            IdentityEvent::SignInFailed {
                identifier: "a@b.co".into(),
                reason: SignInFailureReason::WrongPassword,
                user_id: Some(user.id),
            },
        ]
    );
}

#[test]
fn emits_sign_in_rate_limited_before_failing() {
    let made = make_event_service(|builder| builder.rate_limiter(limiter(1)));
    sign_in(&made.service, "ghost@b.co", "x");
    assert_eq!(
        code(run(made.service.sign_in("ghost@b.co", "x"))),
        IdentityErrorCode::RateLimited
    );
    assert!(matches!(
        made.events.last("sign_in.rate_limited"),
        IdentityEvent::SignInRateLimited { identifier, enforced: true, .. } if identifier == "ghost@b.co"
    ));
}

#[test]
fn emits_a_rate_limited_event_for_each_email_flow_before_failing() {
    let made = make_event_service(|builder| builder.rate_limiter(limiter(1)));
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_password_reset("a@b.co")).unwrap();
    assert!(run(made.service.request_password_reset("a@b.co")).is_err());
    assert!(matches!(
        made.events.last("password_reset.rate_limited"),
        IdentityEvent::PasswordResetRateLimited { email, enforced: true, .. } if email == "a@b.co"
    ));
    run(made.service.request_email_verification(&user.id, "a@b.co")).unwrap();
    assert!(run(made.service.request_email_verification(&user.id, "a@b.co")).is_err());
    assert!(matches!(
        made.events.last("email_verification.rate_limited"),
        IdentityEvent::EmailVerificationRateLimited { user_id, enforced: true, .. } if user_id == user.id
    ));
    run(made.service.request_account_unlock(&user.id, "a@b.co")).unwrap();
    assert!(run(made.service.request_account_unlock(&user.id, "a@b.co")).is_err());
    assert!(matches!(
        made.events.last("account_unlock.rate_limited"),
        IdentityEvent::AccountUnlockRateLimited { user_id, enforced: true, .. } if user_id == user.id
    ));
}

#[test]
fn emits_password_reset_requested_with_user_id_only_for_a_known_email() {
    let made = make_event_service(|builder| builder);
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_password_reset("a@b.co")).unwrap();
    run(made.service.request_password_reset("ghost@b.co")).unwrap();
    assert_eq!(
        made.events.of("password_reset.requested"),
        vec![
            IdentityEvent::PasswordResetRequested {
                email: "a@b.co".into(),
                user_id: Some(user.id),
            },
            IdentityEvent::PasswordResetRequested {
                email: "ghost@b.co".into(),
                user_id: None,
            },
        ]
    );
}

#[test]
fn emits_password_reset_completed_on_success_and_failed_on_a_bad_token() {
    let made = make_event_service(|builder| builder);
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_password_reset("a@b.co")).unwrap();
    assert_eq!(
        run(made.service.reset_password("garbage", "newpass123")).unwrap(),
        None
    );
    assert!(
        run(made
            .service
            .reset_password(&made.resets.token(0), "newpass123"))
        .unwrap()
        .is_some()
    );
    assert_eq!(
        made.events.last("password_reset.failed"),
        IdentityEvent::PasswordResetFailed {
            reason: PasswordResetFailureReason::InvalidToken,
            user_id: None,
        }
    );
    assert_eq!(
        made.events.last("password_reset.completed"),
        IdentityEvent::PasswordResetCompleted {
            user_id: user.id,
            sessions_revoked: 1,
        }
    );
}

#[test]
fn collapses_an_expired_reset_token_to_invalid_token() {
    let clock = ManualClock::new();
    let made = make_event_service(|builder| builder.tokens(tokens_on(&clock)));
    sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_password_reset("a@b.co")).unwrap();
    clock.advance(Duration::from_secs(60 * 60 + 1));
    assert_eq!(
        run(made
            .service
            .reset_password(&made.resets.token(0), "newpass123"))
        .unwrap(),
        None
    );
    assert_eq!(
        made.events.last("password_reset.failed"),
        IdentityEvent::PasswordResetFailed {
            reason: PasswordResetFailureReason::InvalidToken,
            user_id: None,
        }
    );
}

#[test]
fn emits_email_verification_requested_completed_and_invalid_failed() {
    let made = make_event_service(|builder| builder);
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_email_verification(&user.id, "a@b.co")).unwrap();
    run(made.service.verify_email("garbage", Some(&user.id))).unwrap();
    run(made
        .service
        .verify_email(&made.verifications.token(0), Some(&user.id)))
    .unwrap();
    assert_eq!(
        made.events.last("email_verification.requested"),
        IdentityEvent::EmailVerificationRequested {
            user_id: user.id.clone(),
            email: "a@b.co".into(),
        }
    );
    assert_eq!(
        made.events.last("email_verification.failed"),
        IdentityEvent::EmailVerificationFailed {
            reason: LinkFailureReason::Invalid
        }
    );
    assert_eq!(
        made.events.last("email_verification.completed"),
        IdentityEvent::EmailVerificationCompleted {
            user_id: user.id,
            email: Some("a@b.co".into()),
        }
    );
}

#[test]
fn emits_email_verification_failed_with_reason_expired() {
    let clock = ManualClock::new();
    let made = make_event_service(|builder| {
        let ttls = IdentityTtls {
            email_verification: Duration::from_secs(1),
            ..IdentityTtls::default()
        };
        builder.tokens(tokens_on(&clock)).ttls(ttls)
    });
    let user = sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    run(made.service.request_email_verification(&user.id, "a@b.co")).unwrap();
    clock.advance(Duration::from_secs(2));
    assert_eq!(
        run(made
            .service
            .verify_email(&made.verifications.token(0), Some(&user.id)))
        .unwrap(),
        VerifyEmailResult::Expired
    );
    assert_eq!(
        made.events.last("email_verification.failed"),
        IdentityEvent::EmailVerificationFailed {
            reason: LinkFailureReason::Expired
        }
    );
}

struct FailingHook(Mutex<u32>);

#[async_trait]
impl IdentityEventHook for FailingHook {
    async fn on_event(&self, _event: &IdentityEvent) -> Result<(), IdentityError> {
        *self.0.lock().unwrap() += 1;
        Err(failure("audit store down"))
    }
}

#[test]
fn a_failing_hook_is_swallowed_and_never_breaks_the_flow() {
    let hook = Arc::new(FailingHook(Mutex::new(0)));
    let made = make_event_service(|builder| builder.event_hook(hook.clone()));
    sign_up(&made.service, "hunter2hunter2", email("a@b.co"));
    assert!(sign_in(&made.service, "a@b.co", "hunter2hunter2").is_some());
    assert_eq!(*hook.0.lock().unwrap(), 2);
}

#[test]
fn flows_behave_identically_with_no_hook_configured() {
    let store = Store::new();
    let service = builder(&store).build().unwrap();
    let user = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    assert!(sign_in(&service, "a@b.co", "hunter2hunter2").is_some());
    assert_eq!(user.email.as_deref(), Some("a@b.co"));
}
