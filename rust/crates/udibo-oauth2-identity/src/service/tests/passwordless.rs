//! `describe("IdentityService passwordless")`. TypeScript's "calls a
//! delivery hook bound to its object" case has no counterpart: a Rust hook
//! is a trait object, always called with its own `self`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;
use crate::otp::{MemoryOtpStore, OtpRecord};
use crate::sign_in_link_binding::create_sign_in_link_binding;
use crate::token_flow::TokenFlowRecord;

pub(in crate::service) struct Passwordless {
    pub(in crate::service) service: IdentityService<Store>,
    pub(in crate::service) tokens: TokenFlowService,
    pub(in crate::service) events: Events,
    pub(in crate::service) links: Outbox,
    pub(in crate::service) codes: CodeOutbox,
    pub(in crate::service) clock: Arc<ManualClock>,
}

impl Passwordless {
    pub(in crate::service) fn sign_up(&self) -> TestUser {
        sign_up(&self.service, "hunter2hunter2", email("a@b.co"))
    }

    fn link(&self, index: usize) -> DeliveryMessage {
        self.links.all()[index].clone()
    }

    pub(in crate::service) fn code(&self, index: usize) -> String {
        self.codes.all()[index].code.expose_secret().to_owned()
    }

    fn consume(
        &self,
        token: &str,
        options: ConsumeSignInLinkOptions<'_>,
    ) -> ConsumeSignInLinkResult {
        run(self.service.consume_sign_in_link(token, options)).unwrap()
    }

    pub(in crate::service) fn verify(&self, code: &str) -> VerifySignInCodeResult {
        run(self.service.verify_sign_in_code("a@b.co", code)).unwrap()
    }
}

pub(in crate::service) fn make_passwordless_service(
    configure: impl FnOnce(IdentityServiceBuilder<Store>) -> IdentityServiceBuilder<Store>,
    codes: SignInCodes,
) -> Passwordless {
    let store = Store::new();
    let clock = ManualClock::new();
    let tokens = tokens_on(&clock);
    let events = Events::default();
    let links = Outbox::default();
    let code_outbox = CodeOutbox::default();
    let mut delivery = hooks();
    delivery.send_sign_in_link = Some(links.hook());
    delivery.send_sign_in_code = Some(code_outbox.hook());
    let service = configure(
        builder(&store)
            .tokens(tokens.clone())
            .sign_in_codes(Arc::new(MemoryOtpStore::new()), codes)
            .clock(clock.clone())
            .delivery(delivery)
            .base_url("https://app.example")
            .event_hook(events.hook()),
    )
    .build()
    .unwrap();
    Passwordless {
        service,
        tokens,
        events,
        links,
        codes: code_outbox,
        clock,
    }
}

fn passwordless() -> Passwordless {
    make_passwordless_service(|b| b, SignInCodes::default())
}

fn success(user_id: &str) -> ConsumeSignInLinkResult {
    ConsumeSignInLinkResult::Success {
        user_id: user_id.to_owned(),
        email: Some("a@b.co".into()),
    }
}

fn none() -> ConsumeSignInLinkOptions<'static> {
    ConsumeSignInLinkOptions::new()
}

#[test]
fn request_sign_in_link_delivers_a_single_use_link_that_consume_redeems_once() {
    let made = passwordless();
    let user = made.sign_up();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(made.links.len(), 1);
    let link = made.link(0);
    let token = link.token.expose_secret().to_owned();
    assert_eq!(link.to, "a@b.co");
    assert_eq!(link.subject, user.id);
    assert_eq!(
        link.url.as_deref(),
        Some(format!("https://app.example/signin-link?token={token}").as_str())
    );
    assert_eq!(made.consume(&token, none()), success(&user.id));
    assert_eq!(
        made.consume(&token, none()),
        ConsumeSignInLinkResult::Invalid
    );
}

#[test]
fn consume_sign_in_link_returns_the_address_the_link_was_sent_to() {
    let made = passwordless();
    let user = made.sign_up();
    run(made
        .service
        .request_sign_in_link("  a@b.co ", SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(
        made.consume(&made.links.token(0), none()),
        success(&user.id)
    );
}

#[test]
fn consume_sign_in_link_returns_no_address_for_a_link_minted_without_one() {
    let made = passwordless();
    let user = made.sign_up();
    let created = run(made.tokens.create(CreateTokenOptions::new(
        TokenPurpose::SIGN_IN,
        &user.id,
        Duration::from_secs(60),
    )))
    .unwrap();
    assert_eq!(
        made.consume(created.token.expose_secret(), none()),
        ConsumeSignInLinkResult::Success {
            user_id: user.id,
            email: None,
        }
    );
}

fn query(url: &str, name: &str) -> Option<String> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

#[test]
fn request_sign_in_link_puts_the_browser_binding_on_the_link_and_in_the_message() {
    let made = passwordless();
    made.sign_up();
    let binding = create_sign_in_link_binding(None);
    run(made.service.request_sign_in_link(
        "a@b.co",
        SignInLinkRequest::new().with_binding(&binding.binding),
    ))
    .unwrap();
    let link = made.link(0);
    let url = link.url.clone().unwrap();
    assert_eq!(
        query(&url, SIGN_IN_LINK_BINDING_PARAM),
        Some(binding.binding.clone())
    );
    assert_eq!(
        query(&url, "token").as_deref(),
        Some(link.token.expose_secret())
    );
    assert_eq!(link.binding, Some(binding.binding.clone()));
    assert!(verify_sign_in_link_binding(
        Some(binding.nonce.expose_secret()),
        query(&url, "binding").as_deref()
    ));
}

#[test]
fn consume_sign_in_link_redeems_a_bound_link_in_the_browser_holding_its_nonce() {
    let made = passwordless();
    let user = made.sign_up();
    let binding = create_sign_in_link_binding(None);
    run(made.service.request_sign_in_link(
        "a@b.co",
        SignInLinkRequest::new().with_binding(&binding.binding),
    ))
    .unwrap();
    assert_eq!(
        made.consume(
            &made.links.token(0),
            none().with_nonce(Some(binding.nonce.expose_secret()))
        ),
        success(&user.id)
    );
}

#[test]
fn consume_sign_in_link_refuses_a_bound_link_to_any_other_nonce_and_leaves_it_unspent() {
    let made = passwordless();
    let user = made.sign_up();
    let binding = create_sign_in_link_binding(None);
    run(made.service.request_sign_in_link(
        "a@b.co",
        SignInLinkRequest::new().with_binding(&binding.binding),
    ))
    .unwrap();
    let holder = create_sign_in_link_binding(None);
    let token = made.links.token(0);
    for other in [
        Some(holder.nonce.expose_secret()),
        None,
        Some(""),
        Some(binding.binding.as_str()),
    ] {
        assert_eq!(
            made.consume(&token, none().with_nonce(other)),
            ConsumeSignInLinkResult::OtherBrowser
        );
    }
    assert_eq!(
        made.consume(&token, none()),
        ConsumeSignInLinkResult::OtherBrowser
    );
    assert_eq!(
        made.events.of("signin_link.failed"),
        vec![
            IdentityEvent::SigninLinkFailed {
                reason: SignInLinkFailureReason::OtherBrowser
            };
            5
        ]
    );
    assert_eq!(
        made.consume(
            &token,
            none().with_nonce(Some(binding.nonce.expose_secret()))
        ),
        success(&user.id)
    );
}

#[test]
fn consume_sign_in_link_checks_the_binding_the_link_was_minted_with() {
    let made = passwordless();
    made.sign_up();
    let binding = create_sign_in_link_binding(None);
    run(made.service.request_sign_in_link(
        "a@b.co",
        SignInLinkRequest::new().with_binding(&binding.binding),
    ))
    .unwrap();
    let holder = create_sign_in_link_binding(None);
    assert_eq!(
        made.consume(
            &made.links.token(0),
            none().with_nonce(Some(holder.nonce.expose_secret()))
        ),
        ConsumeSignInLinkResult::OtherBrowser
    );
}

#[test]
fn consume_sign_in_link_reports_an_expired_or_spent_bound_link_as_such_whatever_the_nonce() {
    let made = passwordless();
    made.sign_up();
    let binding = create_sign_in_link_binding(None);
    let other = create_sign_in_link_binding(None);
    let request = || SignInLinkRequest::new().with_binding(&binding.binding);
    run(made.service.request_sign_in_link("a@b.co", request())).unwrap();
    assert!(matches!(
        made.consume(
            &made.links.token(0),
            none().with_nonce(Some(binding.nonce.expose_secret()))
        ),
        ConsumeSignInLinkResult::Success { .. }
    ));
    assert_eq!(
        made.consume(
            &made.links.token(0),
            none().with_nonce(Some(other.nonce.expose_secret()))
        ),
        ConsumeSignInLinkResult::Invalid
    );
    run(made.service.request_sign_in_link("a@b.co", request())).unwrap();
    made.clock
        .advance(Duration::from_millis(15 * 60 * 1000 + 1));
    assert_eq!(
        made.consume(
            &made.links.token(1),
            none().with_nonce(Some(other.nonce.expose_secret()))
        ),
        ConsumeSignInLinkResult::Expired
    );
}

#[test]
fn consume_sign_in_link_redeems_a_link_minted_without_a_binding_unless_one_is_required() {
    let made = passwordless();
    let user = made.sign_up();
    let binding = create_sign_in_link_binding(None);
    let nonce = binding.nonce.expose_secret();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    let token = made.links.token(0);
    assert_eq!(
        made.consume(&token, none().with_nonce(Some(nonce)).requiring_binding()),
        ConsumeSignInLinkResult::OtherBrowser
    );
    assert_eq!(
        made.consume(&token, none().with_nonce(Some(nonce))),
        success(&user.id)
    );
}

#[test]
fn request_sign_in_link_without_a_binding_sends_an_unbound_link() {
    let made = passwordless();
    made.sign_up();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    let link = made.link(0);
    assert_eq!(query(link.url.as_deref().unwrap(), "binding"), None);
    assert_eq!(link.binding, None);
}

#[test]
fn request_sign_in_link_for_an_unknown_email_resolves_identically_but_sends_nothing() {
    let made = passwordless();
    let user = made.sign_up();
    run(made
        .service
        .request_sign_in_link("ghost@b.co", SignInLinkRequest::new()))
    .unwrap();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(made.links.len(), 1);
    assert_eq!(
        made.events.of("signin_link.requested"),
        vec![
            IdentityEvent::SigninLinkRequested {
                email: "ghost@b.co".into(),
                user_id: None,
            },
            IdentityEvent::SigninLinkRequested {
                email: "a@b.co".into(),
                user_id: Some(user.id),
            },
        ]
    );
}

#[test]
fn consume_sign_in_link_distinguishes_expired_from_invalid() {
    let made = passwordless();
    made.sign_up();
    assert_eq!(
        made.consume("garbage", none()),
        ConsumeSignInLinkResult::Invalid
    );
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    made.clock
        .advance(Duration::from_millis(15 * 60 * 1000 + 1));
    assert_eq!(
        made.consume(&made.links.token(0), none()),
        ConsumeSignInLinkResult::Expired
    );
    assert_eq!(
        made.events.of("signin_link.failed"),
        vec![
            IdentityEvent::SigninLinkFailed {
                reason: SignInLinkFailureReason::Invalid
            },
            IdentityEvent::SigninLinkFailed {
                reason: SignInLinkFailureReason::Expired
            },
        ]
    );
}

#[test]
fn request_sign_in_link_honors_a_custom_ttl() {
    let made = passwordless();
    let user = made.sign_up();
    run(made.service.request_sign_in_link(
        "a@b.co",
        SignInLinkRequest::new().with_ttl(Duration::from_secs(60)),
    ))
    .unwrap();
    assert_eq!(
        made.link(0).expires_at,
        made.clock.now() + Duration::from_secs(60)
    );
    made.clock.advance(Duration::from_millis(59_999));
    assert_eq!(
        made.consume(&made.links.token(0), none()),
        success(&user.id)
    );
}

#[test]
fn takes_the_sign_in_link_lifetime_from_ttls_and_a_per_call_ttl_still_wins() {
    let made = make_passwordless_service(
        |b| {
            let ttls = IdentityTtls {
                sign_in_link: Duration::from_secs(60),
                ..IdentityTtls::default()
            };
            b.ttls(ttls)
        },
        SignInCodes::default(),
    );
    made.sign_up();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(
        made.link(0).expires_at,
        made.clock.now() + Duration::from_secs(60)
    );
    run(made.service.request_sign_in_link(
        "a@b.co",
        SignInLinkRequest::new().with_ttl(Duration::from_secs(5)),
    ))
    .unwrap();
    assert_eq!(
        made.link(1).expires_at,
        made.clock.now() + Duration::from_secs(5)
    );
    made.clock.advance(Duration::from_millis(5_001));
    assert_eq!(
        made.consume(&made.links.token(1), none()),
        ConsumeSignInLinkResult::Expired
    );
}

#[test]
fn re_requesting_a_sign_in_link_invalidates_the_outstanding_one() {
    let made = passwordless();
    let user = made.sign_up();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(
        made.consume(&made.links.token(0), none()),
        ConsumeSignInLinkResult::Invalid
    );
    assert_eq!(
        made.consume(&made.links.token(1), none()),
        success(&user.id)
    );
}

#[test]
fn throttles_sign_in_link_requests_per_email_unknown_emails_identically() {
    let made = make_passwordless_service(|b| b.rate_limiter(limiter(2)), SignInCodes::default());
    made.sign_up();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    let error = run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert!(error.retry_after().is_some());
    assert_eq!(made.links.len(), 2);
    made.events.last("signin_link.rate_limited");
    run(made
        .service
        .request_sign_in_link("ghost@b.co", SignInLinkRequest::new()))
    .unwrap();
    run(made
        .service
        .request_sign_in_link("ghost@b.co", SignInLinkRequest::new()))
    .unwrap();
    assert!(
        run(made
            .service
            .request_sign_in_link("ghost@b.co", SignInLinkRequest::new()))
        .is_err()
    );
}

#[test]
fn case_folds_the_per_email_throttle_so_casing_variants_share_one_window() {
    let made = make_passwordless_service(|b| b.rate_limiter(limiter(2)), SignInCodes::default());
    made.sign_up();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    run(made
        .service
        .request_sign_in_link("A@B.co", SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(
        code(run(made
            .service
            .request_sign_in_link("a@B.CO", SignInLinkRequest::new()))),
        IdentityErrorCode::RateLimited,
        "casing variants must not each get a fresh rate bucket"
    );
}

#[test]
fn log_only_mode_emits_signin_link_rate_limited_without_blocking() {
    let made = make_passwordless_service(
        |b| {
            b.rate_limiter(limiter(1))
                .protection_mode(ProtectionMode::LogOnly)
        },
        SignInCodes::default(),
    );
    made.sign_up();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    assert_eq!(made.links.len(), 2);
    assert!(matches!(
        made.events.last("signin_link.rate_limited"),
        IdentityEvent::SigninLinkRateLimited { email, enforced: false, .. } if email == "a@b.co"
    ));
}

#[test]
fn request_sign_in_code_delivers_a_code_that_verify_redeems_once() {
    let made = passwordless();
    let user = made.sign_up();
    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    let codes = made.codes.all();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].to, "a@b.co");
    assert_eq!(codes[0].subject, user.id);
    assert_eq!(
        made.verify(&made.code(0)),
        VerifySignInCodeResult::Success {
            user_id: user.id.clone()
        }
    );
    assert_eq!(made.verify(&made.code(0)), VerifySignInCodeResult::Invalid);
    assert_eq!(
        made.events.last("signin_code.requested"),
        IdentityEvent::SigninCodeRequested {
            email: "a@b.co".into(),
            user_id: Some(user.id.clone()),
        }
    );
    assert_eq!(
        made.events.last("signin_code.verified"),
        IdentityEvent::SigninCodeVerified { user_id: user.id }
    );
    assert_eq!(
        made.events.last("signin_code.failed"),
        IdentityEvent::SigninCodeFailed {
            email: "a@b.co".into(),
            reason: SignInCodeFailureReason::Invalid,
        }
    );
}

fn code_service(
    store: &Arc<Store>,
    otp: Arc<dyn OtpStore>,
    send: Arc<dyn CodeDeliveryHook>,
    events: &Events,
) -> IdentityService<Store> {
    let mut delivery = hooks();
    delivery.send_sign_in_code = Some(send);
    builder(store)
        .sign_in_codes(otp, SignInCodes::default())
        .delivery(delivery)
        .event_hook(events.hook())
        .build()
        .unwrap()
}

fn failing_code_hook(captured: &Arc<Mutex<String>>) -> Arc<dyn CodeDeliveryHook> {
    let captured = captured.clone();
    Arc::new(move |message: &CodeDeliveryMessage| {
        *captured.lock().unwrap() = message.code.expose_secret().to_owned();
        Err(failure("mailer down"))
    })
}

#[test]
fn invalidates_the_minted_code_and_stays_uniform_when_code_delivery_fails() {
    let store = Store::new();
    let events = Events::default();
    let captured = Arc::new(Mutex::new(String::new()));
    let service = code_service(
        &store,
        Arc::new(MemoryOtpStore::new()),
        failing_code_hook(&captured),
        &events,
    );
    let user = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_sign_in_code("a@b.co")).unwrap();
    let code = captured.lock().unwrap().clone();
    assert!(!code.is_empty());
    assert_eq!(
        run(service.verify_sign_in_code("a@b.co", &code)).unwrap(),
        VerifySignInCodeResult::Invalid
    );
    assert_eq!(
        events.last("delivery.failed"),
        IdentityEvent::DeliveryFailed {
            hook: DeliveryHookName::SendSignInCode,
            invalidated: true,
            error: "mailer down".into(),
        }
    );
    assert_eq!(
        events.last("signin_code.requested"),
        IdentityEvent::SigninCodeRequested {
            email: "a@b.co".into(),
            user_id: Some(user.id),
        }
    );
}

#[test]
fn resolves_the_same_for_a_known_and_an_unknown_email_when_the_mailer_fails() {
    let store = Store::new();
    let events = Events::default();
    let captured = Arc::new(Mutex::new(String::new()));
    let service = code_service(
        &store,
        Arc::new(MemoryOtpStore::new()),
        failing_code_hook(&captured),
        &events,
    );
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_sign_in_code("a@b.co")).unwrap();
    run(service.request_sign_in_code("ghost@b.co")).unwrap();
}

#[derive(Default)]
struct StallingFirstSend {
    sends: AtomicUsize,
    entered: AtomicBool,
    released: AtomicBool,
    delivered: Mutex<Vec<String>>,
}

#[async_trait]
impl CodeDeliveryHook for StallingFirstSend {
    async fn deliver(&self, message: &CodeDeliveryMessage) -> Result<(), IdentityError> {
        if self.sends.fetch_add(1, Ordering::SeqCst) == 0 {
            self.entered.store(true, Ordering::SeqCst);
            while !self.released.load(Ordering::SeqCst) {
                pause(1).await;
            }
            return Err(failure("mailer timed out"));
        }
        self.delivered
            .lock()
            .unwrap()
            .push(message.code.expose_secret().to_owned());
        Ok(())
    }
}

#[test]
fn a_slow_failing_send_does_not_invalidate_a_resends_delivered_code() {
    let store = Store::new();
    let events = Events::default();
    let sender = Arc::new(StallingFirstSend::default());
    let service = code_service(
        &store,
        Arc::new(MemoryOtpStore::new()),
        sender.clone(),
        &events,
    );
    let user = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    let stalled = service.request_sign_in_code("a@b.co");
    let resend = async {
        while !sender.entered.load(Ordering::SeqCst) {
            pause(1).await;
        }
        service.request_sign_in_code("a@b.co").await.unwrap();
        sender.released.store(true, Ordering::SeqCst);
    };
    let (stalled, ()) = run(futures_util::future::join(stalled, resend));
    stalled.unwrap();
    let delivered = sender.delivered.lock().unwrap().clone();
    assert_eq!(delivered.len(), 1);
    assert_eq!(
        run(service.verify_sign_in_code("a@b.co", &delivered[0])).unwrap(),
        VerifySignInCodeResult::Success { user_id: user.id }
    );
}

/// An OTP store that can fail `create` or `invalidate_by_id`.
#[derive(Default)]
pub(in crate::service) struct FlakyOtpStore {
    pub(in crate::service) inner: MemoryOtpStore,
    pub(in crate::service) down: AtomicBool,
    pub(in crate::service) fail_invalidate_by_id: AtomicBool,
}

#[async_trait]
impl OtpStore for FlakyOtpStore {
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(failure("otp store down"));
        }
        self.inner.create(record).await
    }

    async fn find_active(
        &self,
        email: &str,
        purpose: &str,
    ) -> Result<Option<OtpRecord>, IdentityError> {
        self.inner.find_active(email, purpose).await
    }

    async fn record_attempt(&self, id: &str) -> Result<u32, IdentityError> {
        self.inner.record_attempt(id).await
    }

    async fn consume(&self, id: &str) -> Result<bool, IdentityError> {
        self.inner.consume(id).await
    }

    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError> {
        if self.fail_invalidate_by_id.load(Ordering::SeqCst) {
            return Err(failure("store down"));
        }
        self.inner.invalidate_by_id(id).await
    }

    async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError> {
        self.inner.invalidate(email, purpose).await
    }
}

#[test]
fn reports_invalidated_false_and_leaves_the_code_live_when_cleanup_fails_too() {
    let store = Store::new();
    let events = Events::default();
    let captured = Arc::new(Mutex::new(String::new()));
    let otp = Arc::new(FlakyOtpStore::default());
    otp.fail_invalidate_by_id.store(true, Ordering::SeqCst);
    let service = code_service(&store, otp, failing_code_hook(&captured), &events);
    let user = sign_up(&service, "hunter2hunter2", email("a@b.co"));
    run(service.request_sign_in_code("a@b.co")).unwrap();
    assert_eq!(
        events.last("delivery.failed"),
        IdentityEvent::DeliveryFailed {
            hook: DeliveryHookName::SendSignInCode,
            invalidated: false,
            error: "mailer down".into(),
        }
    );
    let code = captured.lock().unwrap().clone();
    assert_eq!(
        run(service.verify_sign_in_code("a@b.co", &code)).unwrap(),
        VerifySignInCodeResult::Success { user_id: user.id },
        "invalidated: false means exactly this: an undelivered code stays live"
    );
}

#[test]
fn request_sign_in_code_for_an_unknown_email_resolves_identically_but_sends_nothing() {
    let made = passwordless();
    made.sign_up();
    run(made.service.request_sign_in_code("ghost@b.co")).unwrap();
    assert!(made.codes.all().is_empty());
    assert_eq!(
        made.events.last("signin_code.requested"),
        IdentityEvent::SigninCodeRequested {
            email: "ghost@b.co".into(),
            user_id: None,
        }
    );
}

#[test]
fn verify_sign_in_code_for_an_unknown_email_reports_plain_invalid() {
    let made = passwordless();
    made.sign_up();
    assert_eq!(
        run(made.service.verify_sign_in_code("ghost@b.co", "123456")).unwrap(),
        VerifySignInCodeResult::Invalid
    );
    assert_eq!(
        made.events.last("signin_code.failed"),
        IdentityEvent::SigninCodeFailed {
            email: "ghost@b.co".into(),
            reason: SignInCodeFailureReason::UnknownEmail,
        }
    );
}

#[test]
fn locks_the_code_after_the_wrong_attempt_budget_and_reports_expiry() {
    let codes = SignInCodes {
        max_attempts: NonZeroU32::new(2).unwrap(),
        ttl: Duration::from_secs(60),
        ..SignInCodes::default()
    };
    let made = make_passwordless_service(|b| b, codes);
    made.sign_up();
    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    assert_eq!(made.verify("000000"), VerifySignInCodeResult::Invalid);
    assert_eq!(made.verify("000000"), VerifySignInCodeResult::Invalid);
    assert_eq!(
        made.events.last("signin_code.failed"),
        IdentityEvent::SigninCodeFailed {
            email: "a@b.co".into(),
            reason: SignInCodeFailureReason::Locked,
        }
    );
    assert_eq!(made.verify(&made.code(0)), VerifySignInCodeResult::Invalid);
    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    made.clock.advance(Duration::from_millis(60_001));
    assert_eq!(made.verify(&made.code(1)), VerifySignInCodeResult::Invalid);
    assert_eq!(
        made.events.last("signin_code.failed"),
        IdentityEvent::SigninCodeFailed {
            email: "a@b.co".into(),
            reason: SignInCodeFailureReason::Expired,
        }
    );
}

#[test]
fn re_requesting_a_sign_in_code_invalidates_the_outstanding_one() {
    let made = passwordless();
    let user = made.sign_up();
    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    assert_eq!(made.verify(&made.code(0)), VerifySignInCodeResult::Invalid);
    assert_eq!(
        made.verify(&made.code(1)),
        VerifySignInCodeResult::Success { user_id: user.id }
    );
}

#[test]
fn request_and_verify_share_the_code_throttle_window_and_success_resets_it() {
    let made = make_passwordless_service(|b| b.rate_limiter(limiter(3)), SignInCodes::default());
    made.sign_up();
    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    made.verify("000000");
    made.verify("000000");
    assert_eq!(
        code(run(made.service.verify_sign_in_code("a@b.co", "000000"))),
        IdentityErrorCode::RateLimited
    );
    made.events.last("signin_code.rate_limited");

    let other = make_passwordless_service(|b| b.rate_limiter(limiter(3)), SignInCodes::default());
    let other_user = other.sign_up();
    run(other.service.request_sign_in_code("a@b.co")).unwrap();
    other.verify("000000");
    assert_eq!(
        other.verify(&other.code(0)),
        VerifySignInCodeResult::Success {
            user_id: other_user.id
        }
    );
    run(other.service.request_sign_in_code("a@b.co")).unwrap();
    run(other.service.request_sign_in_code("a@b.co")).unwrap();
    assert_eq!(other.codes.all().len(), 3);
}

#[test]
fn log_only_mode_emits_signin_code_rate_limited_without_blocking() {
    let made = make_passwordless_service(
        |b| {
            b.rate_limiter(limiter(1))
                .protection_mode(ProtectionMode::LogOnly)
        },
        SignInCodes::default(),
    );
    made.sign_up();
    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    assert_eq!(made.codes.all().len(), 2);
    assert!(matches!(
        made.events.last("signin_code.rate_limited"),
        IdentityEvent::SigninCodeRateLimited { email, enforced: false, .. } if email == "a@b.co"
    ));
}

#[test]
fn rate_limits_a_code_request_identically_for_a_known_and_an_unknown_email() {
    let known = make_passwordless_service(|b| b.rate_limiter(limiter(1)), SignInCodes::default());
    known.sign_up();
    let unknown = make_passwordless_service(|b| b.rate_limiter(limiter(1)), SignInCodes::default());
    for made in [&known, &unknown] {
        run(made.service.request_sign_in_code("a@b.co")).unwrap();
        assert_eq!(
            code(run(made.service.request_sign_in_code("a@b.co"))),
            IdentityErrorCode::RateLimited
        );
    }
    assert_eq!(known.codes.all().len(), 1);
    assert!(unknown.codes.all().is_empty());
}

/// A token store that can be taken down for writes.
#[derive(Default)]
pub(in crate::service) struct FlakyTokenStore {
    pub(in crate::service) inner: MemoryTokenFlowStore,
    pub(in crate::service) down: AtomicBool,
}

#[async_trait]
impl TokenFlowStore for FlakyTokenStore {
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(failure("token store down"));
        }
        self.inner.save(record).await
    }

    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError> {
        self.inner.get(token_hash).await
    }

    async fn mark_consumed(&self, token_hash: &str, at: SystemTime) -> Result<bool, IdentityError> {
        self.inner.mark_consumed(token_hash, at).await
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        self.inner.delete_by_subject(purpose, subject).await
    }

    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(failure("token store down"));
        }
        self.inner.replace_pending(record).await
    }
}

#[test]
fn each_request_flow_resolves_for_a_known_email_when_its_store_fails_as_for_an_unknown_one() {
    let flows: [(&str, CredentialMintFlow); 3] = [
        ("request_password_reset", CredentialMintFlow::PasswordReset),
        ("request_sign_in_link", CredentialMintFlow::SigninLink),
        ("request_sign_in_code", CredentialMintFlow::SigninCode),
    ];
    for (method, flow) in flows {
        let store = Store::new();
        let events = Events::default();
        let token_store = Arc::new(FlakyTokenStore::default());
        let otp_store = Arc::new(FlakyOtpStore::default());
        let mut delivery = hooks();
        delivery.send_password_reset = Some(Outbox::default().hook());
        delivery.send_sign_in_link = Some(Outbox::default().hook());
        delivery.send_sign_in_code = Some(CodeOutbox::default().hook());
        let service = builder(&store)
            .tokens(TokenFlowService::new(token_store.clone()))
            .sign_in_codes(otp_store.clone(), SignInCodes::default())
            .delivery(delivery)
            .event_hook(events.hook())
            .build()
            .unwrap();
        sign_up(&service, "hunter2hunter2", email("a@b.co"));
        token_store.down.store(true, Ordering::SeqCst);
        otp_store.down.store(true, Ordering::SeqCst);
        let request = |email: &str| match method {
            "request_password_reset" => run(service.request_password_reset(email)),
            "request_sign_in_link" => {
                run(service.request_sign_in_link(email, SignInLinkRequest::new()))
            }
            _ => run(service.request_sign_in_code(email)),
        };
        request("ghost@b.co").unwrap();
        request("a@b.co").unwrap();
        let failed = events.of("credential_mint.failed");
        assert_eq!(failed.len(), 1, "{method}");
        assert!(
            matches!(&failed[0], IdentityEvent::CredentialMintFailed { flow: f, .. } if *f == flow),
            "{method}"
        );
    }
}

#[test]
fn requires_tokens_and_sign_in_codes_for_the_flows_that_need_them() {
    let store = Store::new();
    let events = Events::default();
    let service = builder(&store).event_hook(events.hook()).build().unwrap();
    let error = run(service.request_sign_in_link("a@b.co", SignInLinkRequest::new())).unwrap_err();
    assert!(error.message().contains("requires tokens()"), "{error}");
    let error = run(service.request_sign_in_code("a@b.co")).unwrap_err();
    assert!(
        error.message().contains("requires sign_in_codes()"),
        "{error}"
    );
    let error = run(service.verify_sign_in_code("a@b.co", "1")).unwrap_err();
    assert!(
        error.message().contains("requires sign_in_codes()"),
        "{error}"
    );
    let error = run(service.request_password_reset("a@b.co")).unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::Unexpected);
    assert!(
        events.of("credential_mint.failed").is_empty(),
        "a misconfigured service must fail loudly, never as a trapped mint failure"
    );
}

#[test]
fn refuses_the_11th_sign_in_code_check_in_the_window_when_no_limiter_is_given() {
    let made = passwordless();
    made.sign_up();
    let operation = |index: usize| -> Result<(), IdentityError> {
        if index == 0 || index == 5 {
            run(made.service.request_sign_in_code("a@b.co"))
        } else {
            run(made.service.verify_sign_in_code("a@b.co", "000000")).map(|_| ())
        }
    };
    for index in 0..10 {
        operation(index).unwrap();
    }
    assert_eq!(
        operation(10).unwrap_err().code(),
        IdentityErrorCode::RateLimited
    );
}
