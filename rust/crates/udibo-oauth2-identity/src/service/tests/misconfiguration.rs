//! Misconfiguration fails loudly (design decision M2): `build()` refuses
//! settings that need a missing part, and a flow whose requirement is
//! missing answers an error to the caller, never a trapped `Ok`.

use super::*;
use crate::otp::MemoryOtpStore;

fn refusal(builder: IdentityServiceBuilder<Store>) -> IdentityError {
    match builder.build() {
        Ok(_) => panic!("build() accepted a misconfiguration"),
        Err(error) => error,
    }
}

fn assert_refused(builder: IdentityServiceBuilder<Store>, needs: &str) {
    let error = refusal(builder);
    assert_eq!(error.code(), IdentityErrorCode::Unexpected);
    assert!(error.message().contains(needs), "{error}");
}

type SetHook = fn(&mut DeliveryHooks, Arc<dyn DeliveryHook>);

#[test]
fn build_refuses_each_link_hook_without_tokens() {
    let setters: [SetHook; 4] = [
        |hooks, hook| hooks.send_email_verification = Some(hook),
        |hooks, hook| hooks.send_password_reset = Some(hook),
        |hooks, hook| hooks.send_account_unlock = Some(hook),
        |hooks, hook| hooks.send_sign_in_link = Some(hook),
    ];
    for set in setters {
        let mut delivery = hooks();
        set(&mut delivery, Outbox::default().hook());
        assert_refused(builder(&Store::new()).delivery(delivery), "need tokens()");
    }
}

#[test]
fn build_refuses_a_base_url_without_tokens() {
    assert_refused(
        builder(&Store::new()).base_url("https://example.test"),
        "need tokens()",
    );
}

#[test]
fn build_refuses_ttls_without_tokens() {
    assert_refused(
        builder(&Store::new()).ttls(IdentityTtls::default()),
        "need tokens()",
    );
}

#[test]
fn build_refuses_a_code_hook_without_sign_in_codes() {
    let mut delivery = hooks();
    delivery.send_sign_in_code = Some(CodeOutbox::default().hook());
    assert_refused(
        builder(&Store::new()).delivery(delivery),
        "needs sign_in_codes()",
    );
}

#[test]
fn build_refuses_sign_in_codes_with_a_zero_ttl() {
    let codes = SignInCodes {
        ttl: Duration::ZERO,
        ..SignInCodes::default()
    };
    assert_refused(
        builder(&Store::new()).sign_in_codes(Arc::new(MemoryOtpStore::new()), codes),
        "nonzero ttl",
    );
}

#[test]
fn build_accepts_the_same_settings_once_their_requirement_is_given() {
    let mut delivery = hooks();
    delivery.send_password_reset = Some(Outbox::default().hook());
    delivery.send_sign_in_code = Some(CodeOutbox::default().hook());
    assert!(
        builder(&Store::new())
            .tokens(TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new())))
            .sign_in_codes(Arc::new(MemoryOtpStore::new()), SignInCodes::default())
            .delivery(delivery)
            .base_url("https://example.test")
            .ttls(IdentityTtls::default())
            .build()
            .is_ok()
    );
}

#[test]
fn every_flow_without_its_requirement_answers_an_error_not_ok() {
    let store = Store::new();
    let events = Events::default();
    let service = builder(&store).event_hook(events.hook()).build().unwrap();
    let user = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    let id = user.id.as_str();
    let flows: Vec<(&str, &str, Result<(), IdentityError>)> = vec![
        (
            "request_password_reset",
            "requires tokens()",
            run(service.request_password_reset("a@b.co")),
        ),
        (
            "reset_password",
            "requires tokens()",
            run(service.reset_password("token", "newpassword1")).map(drop),
        ),
        (
            "request_email_verification",
            "requires tokens()",
            run(service.request_email_verification(id, "a@b.co")),
        ),
        (
            "verify_email",
            "requires tokens()",
            run(service.verify_email("token", Some(id))).map(drop),
        ),
        (
            "request_account_unlock",
            "requires tokens()",
            run(service.request_account_unlock(id, "a@b.co")),
        ),
        (
            "unlock_account",
            "requires tokens()",
            run(service.unlock_account("token")).map(drop),
        ),
        (
            "request_sign_in_link",
            "requires tokens()",
            run(service.request_sign_in_link("a@b.co", SignInLinkRequest::new())),
        ),
        (
            "consume_sign_in_link",
            "requires tokens()",
            run(service.consume_sign_in_link("token", ConsumeSignInLinkOptions::new())).map(drop),
        ),
        (
            "request_sign_in_code",
            "requires sign_in_codes()",
            run(service.request_sign_in_code("a@b.co")),
        ),
        (
            "verify_sign_in_code",
            "requires sign_in_codes()",
            run(service.verify_sign_in_code("a@b.co", "123456")).map(drop),
        ),
    ];
    for (method, needs, outcome) in flows {
        let Err(error) = outcome else {
            panic!("{method} answered Ok on a service without its requirement");
        };
        assert_eq!(error.code(), IdentityErrorCode::Unexpected, "{method}");
        assert!(error.message().contains(method), "{method}: {error}");
        assert!(error.message().contains(needs), "{method}: {error}");
    }
    assert!(
        events.of("credential_mint.failed").is_empty(),
        "a misconfigured service must fail loudly, never as a trapped mint failure"
    );
}
