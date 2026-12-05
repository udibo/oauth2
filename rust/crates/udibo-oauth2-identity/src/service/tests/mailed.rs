//! `describe("IdentityService resetPassword voids other credentials")` and
//! `describe("IdentityService mailed links bind to the address they were
//! sent to")`. The TypeScript store-offline case also counts one
//! `console.error` line; the Rust service logs it as a `tracing` event,
//! which the test does not capture.

use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};

use super::*;
use crate::lockout::{AccountLockout, DefaultAccountLockout, MemoryLockoutStore};
use crate::otp::MemoryOtpStore;
use crate::token_flow::{
    CreateTokenOptions, ResolvedToken, TokenFlowRecord, TokenPurpose, TokenStatus,
};

/// A token store whose `delete_by_subject` fails for sign-in links.
#[derive(Default)]
struct SignInVoidFails(MemoryTokenFlowStore);

#[async_trait]
impl TokenFlowStore for SignInVoidFails {
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.0.save(record).await
    }

    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError> {
        self.0.get(token_hash).await
    }

    async fn mark_consumed(&self, token_hash: &str, at: SystemTime) -> Result<bool, IdentityError> {
        self.0.mark_consumed(token_hash, at).await
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        if purpose == TokenPurpose::SIGN_IN {
            return Err(failure("store offline"));
        }
        self.0.delete_by_subject(purpose, subject).await
    }

    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.0.replace_pending(record).await
    }
}

struct ResetService {
    service: IdentityService<Store>,
    resets: Outbox,
    links: Outbox,
    codes: CodeOutbox,
}

impl ResetService {
    fn new(token_store: Arc<dyn TokenFlowStore>) -> Self {
        let store = Store::new();
        let (resets, links, codes) = Default::default();
        let mut delivery = hooks();
        delivery.send_password_reset = Some(Outbox::hook(&resets));
        delivery.send_sign_in_link = Some(Outbox::hook(&links));
        delivery.send_sign_in_code = Some(CodeOutbox::hook(&codes));
        let service = builder(&store)
            .tokens(TokenFlowService::new(token_store))
            .sign_in_codes(Arc::new(MemoryOtpStore::new()), SignInCodes::default())
            .delivery(delivery)
            .build()
            .unwrap();
        Self {
            service,
            resets,
            links,
            codes,
        }
    }

    fn sign_up(&self) -> TestUser {
        sign_up(&self.service, "hunter2hunter2", email("a@b.co"))
    }

    fn reset(&self, password: &str) -> Option<String> {
        run(self.service.request_password_reset("a@b.co")).unwrap();
        let token = self.resets.token(self.resets.len() - 1);
        run(self.service.reset_password(&token, password)).unwrap()
    }
}

#[test]
fn reset_refuses_a_sign_in_link_issued_before_the_reset() {
    let made = ResetService::new(Arc::new(MemoryTokenFlowStore::new()));
    made.sign_up();
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();

    assert!(made.reset("newpassword1").is_some());

    assert_eq!(
        run(made
            .service
            .consume_sign_in_link(&made.links.token(0), ConsumeSignInLinkOptions::default()))
        .unwrap(),
        ConsumeSignInLinkResult::Invalid
    );
}

#[test]
fn reset_refuses_a_sign_in_code_issued_before_the_reset() {
    let made = ResetService::new(Arc::new(MemoryTokenFlowStore::new()));
    made.sign_up();
    run(made.service.request_sign_in_code("a@b.co")).unwrap();

    assert!(made.reset("newpassword1").is_some());

    let code = made.codes.all()[0].code.expose_secret().to_owned();
    assert_eq!(
        run(made.service.verify_sign_in_code("a@b.co", &code)).unwrap(),
        VerifySignInCodeResult::Invalid
    );
}

#[test]
fn reset_still_resets_when_the_token_store_fails_while_deleting_by_subject() {
    let made = ResetService::new(Arc::new(SignInVoidFails::default()));
    let user = made.sign_up();

    assert_eq!(made.reset("newpassword1"), Some(user.id));
    assert!(sign_in(&made.service, "a@b.co", "newpassword1").is_some());
}

struct Mailed {
    service: IdentityService<Store>,
    store: Arc<Store>,
    tokens: TokenFlowService,
    lockout: Arc<DefaultAccountLockout>,
    events: Events,
    reset: Outbox,
    sign_in: Outbox,
    unlock: Outbox,
}

impl Mailed {
    fn new(configure: impl FnOnce(&Arc<Store>)) -> Self {
        let store = Store::new();
        configure(&store);
        let tokens = tokens();
        let events = Events::default();
        let (reset, sign_in, unlock): (Outbox, Outbox, Outbox) = Default::default();
        let lockout = Arc::new(
            DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new()))
                .with_max_attempts(NonZeroU32::new(3).unwrap())
                .with_lock_duration(Duration::from_secs(60)),
        );
        let mut delivery = hooks();
        delivery.send_password_reset = Some(reset.hook());
        delivery.send_sign_in_link = Some(sign_in.hook());
        delivery.send_account_unlock = Some(unlock.hook());
        let service = builder(&store)
            .tokens(tokens.clone())
            .lockout(lockout.clone())
            .delivery(delivery)
            .event_hook(events.hook())
            .build()
            .unwrap();
        Self {
            service,
            store,
            tokens,
            lockout,
            events,
            reset,
            sign_in,
            unlock,
        }
    }

    fn sign_up(&self, address: &str) -> TestUser {
        sign_up(&self.service, "hunter2hunter2", email(address))
    }

    fn consume(&self, token: &str) -> ConsumeSignInLinkResult {
        run(self
            .service
            .consume_sign_in_link(token, ConsumeSignInLinkOptions::default()))
        .unwrap()
    }

    fn reset_password(&self, token: &str, password: &str) -> Option<String> {
        run(self.service.reset_password(token, password)).unwrap()
    }

    fn unlock_account(&self, token: &str) -> UnlockAccountResult {
        run(self.service.unlock_account(token)).unwrap()
    }
}

fn success(user_id: &str) -> ConsumeSignInLinkResult {
    ConsumeSignInLinkResult::Success {
        user_id: user_id.to_owned(),
        email: Some("a@b.co".to_owned()),
    }
}

fn email_data(address: &str) -> Option<Map<String, Value>> {
    let mut data = Map::new();
    data.insert("email".to_owned(), Value::String(address.to_owned()));
    Some(data)
}

#[test]
fn stamps_the_delivered_address_on_every_mailed_reset_sign_in_and_unlock_token() {
    let made = Mailed::new(|_| {});
    let user = made.sign_up("a@b.co");

    run(made.service.request_password_reset(" a@b.co ")).unwrap();
    run(made
        .service
        .request_sign_in_link(" a@b.co ", SignInLinkRequest::new()))
    .unwrap();
    run(made.service.request_account_unlock(&user.id, "a@b.co")).unwrap();

    for (purpose, outbox) in [
        (TokenPurpose::PASSWORD_RESET, &made.reset),
        (TokenPurpose::SIGN_IN, &made.sign_in),
        (TokenPurpose::ACCOUNT_UNLOCK, &made.unlock),
    ] {
        assert_eq!(
            run(made.tokens.inspect(purpose, &outbox.token(0))).unwrap(),
            TokenStatus::Valid(ResolvedToken {
                subject: user.id.clone(),
                data: email_data("a@b.co"),
            })
        );
    }
}

#[test]
fn refuses_a_reset_link_after_the_email_moved_leaving_the_password_unchanged() {
    let made = Mailed::new(|_| {});
    let user = made.sign_up("a@b.co");
    run(made.service.request_password_reset("a@b.co")).unwrap();
    made.store.change_email(&user.id, "new@b.co");

    assert_eq!(
        made.reset_password(&made.reset.token(0), "attackerpassword1"),
        None
    );

    assert!(matches!(
        made.events.last("password_reset.failed"),
        IdentityEvent::PasswordResetFailed {
            reason: PasswordResetFailureReason::InvalidToken,
            ..
        }
    ));
    assert!(made.events.of("password_reset.completed").is_empty());
    assert_eq!(
        sign_in(&made.service, "new@b.co", "attackerpassword1"),
        None
    );
    assert!(sign_in(&made.service, "new@b.co", "hunter2hunter2").is_some());
}

#[test]
fn refuses_a_sign_in_link_after_the_email_moved() {
    let made = Mailed::new(|_| {});
    let user = made.sign_up("a@b.co");
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    made.store.change_email(&user.id, "new@b.co");

    assert_eq!(
        made.consume(&made.sign_in.token(0)),
        ConsumeSignInLinkResult::Invalid
    );
    assert_eq!(
        made.events.last("signin_link.failed"),
        IdentityEvent::SigninLinkFailed {
            reason: SignInLinkFailureReason::Invalid
        }
    );
    assert!(made.events.of("signin_link.consumed").is_empty());
}

#[test]
fn refuses_an_unlock_link_after_the_email_moved_leaving_the_lock_in_place() {
    let made = Mailed::new(|_| {});
    let user = made.sign_up("a@b.co");
    for _ in 0..3 {
        sign_in(&made.service, "a@b.co", "wrong");
    }
    run(made.service.request_account_unlock(&user.id, "a@b.co")).unwrap();
    made.store.change_email(&user.id, "new@b.co");

    assert_eq!(
        made.unlock_account(&made.unlock.token(0)),
        UnlockAccountResult::Invalid
    );
    assert_eq!(
        made.events.last("account_unlock.failed"),
        IdentityEvent::AccountUnlockFailed {
            reason: LinkFailureReason::Invalid
        }
    );
    assert!(made.events.of("account_unlock.completed").is_empty());
    assert!(run(made.lockout.status(&user.id)).unwrap().locked);
}

#[test]
fn refuses_a_link_whose_address_now_belongs_to_a_different_account() {
    let made = Mailed::new(|_| {});
    let first = made.sign_up("a@b.co");
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    run(made.service.request_password_reset("a@b.co")).unwrap();
    run(made.service.request_account_unlock(&first.id, "a@b.co")).unwrap();
    made.store.change_email(&first.id, "new@b.co");
    made.sign_up("a@b.co");

    assert_eq!(
        made.consume(&made.sign_in.token(0)),
        ConsumeSignInLinkResult::Invalid
    );
    assert_eq!(
        made.reset_password(&made.reset.token(0), "attackerpassword1"),
        None
    );
    assert_eq!(
        made.unlock_account(&made.unlock.token(0)),
        UnlockAccountResult::Invalid
    );
}

#[test]
fn leaves_a_refused_link_unspent_so_it_redeems_once_the_account_holds_its_address() {
    let made = Mailed::new(|_| {});
    let user = made.sign_up("a@b.co");
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    made.store.change_email(&user.id, "new@b.co");
    assert_eq!(
        made.consume(&made.sign_in.token(0)),
        ConsumeSignInLinkResult::Invalid
    );

    made.store.change_email(&user.id, "a@b.co");

    assert_eq!(made.consume(&made.sign_in.token(0)), success(&user.id));
}

#[test]
fn matches_the_stamped_address_through_the_stores_own_email_lookup() {
    let made = Mailed::new(|store| {
        let weak: Weak<Store> = Arc::downgrade(store);
        store.hooks().find_by_email = hook(move |address: String| {
            let weak = weak.clone();
            async move {
                let store = weak.upgrade()?;
                let state = store.state();
                let found = state
                    .email_to_id
                    .get(&address.to_lowercase())
                    .and_then(|id| state.by_id.get(id))
                    .cloned();
                Some(Ok(found))
            }
        });
    });
    let user = made.sign_up("a@b.co");
    run(made
        .service
        .request_sign_in_link("A@B.CO", SignInLinkRequest::new()))
    .unwrap();
    run(made.service.request_password_reset("A@B.Co")).unwrap();
    run(made.service.request_account_unlock(&user.id, "A@b.co")).unwrap();

    assert_eq!(made.consume(&made.sign_in.token(0)), success(&user.id));
    assert_eq!(
        made.reset_password(&made.reset.token(0), "newpassword1"),
        Some(user.id.clone())
    );
    assert_eq!(
        made.unlock_account(&made.unlock.token(0)),
        UnlockAccountResult::Success { user_id: user.id }
    );
}

#[test]
fn leaves_the_link_unspent_when_the_store_fails_during_the_address_check() {
    let lookup_fails = Arc::new(AtomicBool::new(false));
    let fails = lookup_fails.clone();
    let made = Mailed::new(move |store| {
        store.hooks().find_by_email = hook(move |_: String| {
            let failing = fails.load(Ordering::SeqCst);
            async move { failing.then(|| Err(failure("store offline"))) }
        });
    });
    let user = made.sign_up("a@b.co");
    run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap();
    lookup_fails.store(true, Ordering::SeqCst);

    let error = run(made
        .service
        .consume_sign_in_link(&made.sign_in.token(0), ConsumeSignInLinkOptions::default()))
    .unwrap_err();
    assert_eq!(error.message(), "store offline");

    lookup_fails.store(false, Ordering::SeqCst);
    assert_eq!(made.consume(&made.sign_in.token(0)), success(&user.id));
}

#[test]
fn still_redeems_a_token_minted_without_an_address() {
    let made = Mailed::new(|_| {});
    let user = made.sign_up("a@b.co");
    let mint = |purpose: &str| {
        run(made.tokens.create(CreateTokenOptions {
            purpose: purpose.to_owned(),
            subject: user.id.clone(),
            data: None,
            ttl: Duration::from_secs(60),
            invalidate_existing: false,
        }))
        .unwrap()
        .token
        .expose_secret()
        .to_owned()
    };
    let sign_in_token = mint(TokenPurpose::SIGN_IN);
    let reset_token = mint(TokenPurpose::PASSWORD_RESET);
    let unlock_token = mint(TokenPurpose::ACCOUNT_UNLOCK);
    made.store.change_email(&user.id, "new@b.co");

    assert_eq!(
        made.consume(&sign_in_token),
        ConsumeSignInLinkResult::Success {
            user_id: user.id.clone(),
            email: None,
        }
    );
    assert_eq!(
        made.reset_password(&reset_token, "newpassword1"),
        Some(user.id.clone())
    );
    assert_eq!(
        made.unlock_account(&unlock_token),
        UnlockAccountResult::Success { user_id: user.id }
    );
}
