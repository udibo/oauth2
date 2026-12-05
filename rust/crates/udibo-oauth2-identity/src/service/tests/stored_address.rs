//! `describe("IdentityService mail to the stored address")`.

use std::time::SystemTime;

use udibo_oauth2::secret::SecretString;

use super::*;
use crate::otp::{EmailOtpService, MemoryOtpStore, OtpDelivery};
use crate::token_flow::TokenPurpose;

/// Makes the store's email lookup fold with `fold` before matching.
fn fold_lookups(store: &Arc<Store>, fold: fn(&str) -> String) {
    let weak = Arc::downgrade(store);
    store.hooks().find_by_email = hook(move |address: String| {
        let weak = weak.clone();
        async move {
            let store = weak.upgrade()?;
            let state = store.state();
            let found = state
                .email_to_id
                .get(&fold(&address))
                .and_then(|id| state.by_id.get(id))
                .cloned();
            Some(Ok(found))
        }
    });
}

/// Folds full-width ASCII to ASCII, as NFKC does, then lower-cases.
fn width_and_case_fold(address: &str) -> String {
    address
        .chars()
        .map(|c| match c {
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            _ => c,
        })
        .collect::<String>()
        .to_lowercase()
}

type Delivered = (&'static str, String, String);

#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<Delivered>>>);

impl Sent {
    fn link_hook(&self, name: &'static str) -> Arc<dyn DeliveryHook> {
        let sent = self.0.clone();
        Arc::new(move |message: &DeliveryMessage| {
            sent.lock().unwrap().push((
                name,
                message.to.clone(),
                message.token.expose_secret().to_owned(),
            ));
            Ok(())
        })
    }

    fn code_hook(&self) -> Arc<dyn CodeDeliveryHook> {
        let sent = self.0.clone();
        Arc::new(move |message: &CodeDeliveryMessage| {
            sent.lock().unwrap().push((
                "code",
                message.to.clone(),
                message.code.expose_secret().to_owned(),
            ));
            Ok(())
        })
    }

    fn all(&self) -> Vec<Delivered> {
        self.0.lock().unwrap().clone()
    }

    fn recipients(&self) -> Vec<String> {
        self.all().into_iter().map(|(_, to, _)| to).collect()
    }
}

fn mailing_service(
    store: &Arc<Store>,
    sent: &Sent,
    configure: impl FnOnce(IdentityServiceBuilder<Store>) -> IdentityServiceBuilder<Store>,
) -> IdentityService<Store> {
    let mut delivery = hooks();
    delivery.send_password_reset = Some(sent.link_hook("reset"));
    delivery.send_sign_in_link = Some(sent.link_hook("link"));
    delivery.send_sign_in_code = Some(sent.code_hook());
    let service = configure(
        builder(store)
            .tokens(tokens())
            .sign_in_codes(Arc::new(MemoryOtpStore::new()), SignInCodes::default())
            .delivery(delivery)
            .base_url("https://app.example"),
    )
    .build()
    .unwrap();
    sign_up(&service, "hunter2hunter2", email("mike@example.com"));
    service
}

#[test]
fn mails_and_stamps_the_address_the_store_holds_not_the_one_typed() {
    let store = Store::new();
    fold_lookups(&store, str::to_lowercase);
    let sent = Sent::default();
    let service = mailing_service(&store, &sent, |b| b);

    run(service.request_password_reset("MIKE@example.com")).unwrap();
    run(service.request_sign_in_link("Mike@Example.com", SignInLinkRequest::new())).unwrap();
    run(service.request_sign_in_code("miKe@example.com")).unwrap();

    let all = sent.all();
    assert_eq!(
        all.iter()
            .map(|(hook, to, _)| (*hook, to.as_str()))
            .collect::<Vec<_>>(),
        [
            ("reset", "mike@example.com"),
            ("link", "mike@example.com"),
            ("code", "mike@example.com"),
        ]
    );
    assert!(matches!(
        run(service.consume_sign_in_link(&all[1].2, ConsumeSignInLinkOptions::default())).unwrap(),
        ConsumeSignInLinkResult::Success { email: Some(address), .. } if address == "mike@example.com"
    ));
    assert!(matches!(
        run(service.verify_sign_in_code("MIKE@EXAMPLE.COM", &all[2].2)).unwrap(),
        VerifySignInCodeResult::Success { .. }
    ));
}

#[test]
fn mails_nothing_when_the_store_holds_no_address_for_the_account() {
    let store = Store::new();
    store.hooks().email_of = hook(|_: TestUser| async { Some(Ok(None)) });
    let sent = Sent::default();
    let service = mailing_service(&store, &sent, |b| b);

    run(service.request_password_reset("mike@example.com")).unwrap();

    assert!(sent.all().is_empty());
}

#[test]
fn mints_and_checks_a_sign_in_code_under_the_stored_address_when_the_store_folds_beyond_case() {
    let store = Store::new();
    fold_lookups(&store, width_and_case_fold);
    let sent = Sent::default();
    let service = mailing_service(&store, &sent, |b| b);

    run(service.request_sign_in_code("\u{ff4d}ike@example.com")).unwrap();

    assert_eq!(sent.recipients(), ["mike@example.com"]);
    let code = sent.all()[0].2.clone();
    assert!(matches!(
        run(service.verify_sign_in_code("mi\u{ff4b}e@example.com", &code)).unwrap(),
        VerifySignInCodeResult::Success { .. }
    ));
}

#[test]
fn sends_nothing_and_answers_like_an_unknown_address_when_email_of_fails() {
    let store = Store::new();
    let events = Events::default();
    let sent = Sent::default();
    let service = mailing_service(&store, &sent, |b| b.event_hook(events.hook()));
    store.hooks().email_of = hook(|_: TestUser| async { Some(Err(failure("db down"))) });

    for address in ["mike@example.com", "ghost@example.com"] {
        run(service.request_password_reset(address)).unwrap();
        run(service.request_sign_in_link(address, SignInLinkRequest::new())).unwrap();
        run(service.request_sign_in_code(address)).unwrap();
        assert_eq!(
            run(service.verify_sign_in_code(address, "000000")).unwrap(),
            VerifySignInCodeResult::Invalid
        );
    }
    assert!(sent.all().is_empty());
    let flows: Vec<CredentialMintFlow> = events
        .of("credential_mint.failed")
        .into_iter()
        .filter_map(|event| match event {
            IdentityEvent::CredentialMintFailed { flow, .. } => Some(flow),
            _ => None,
        })
        .collect();
    assert_eq!(
        flows,
        [
            CredentialMintFlow::PasswordReset,
            CredentialMintFlow::SigninLink,
            CredentialMintFlow::SigninCode,
        ]
    );
}

#[derive(Default)]
struct Minted(Mutex<Vec<String>>);

#[async_trait]
impl OtpDelivery for Minted {
    async fn deliver(
        &self,
        code: &SecretString,
        _expires_at: SystemTime,
        _code_id: &str,
    ) -> Result<(), IdentityError> {
        self.0.lock().unwrap().push(code.expose_secret().to_owned());
        Ok(())
    }
}

#[test]
fn mails_no_link_or_code_to_an_account_without_an_address_and_accepts_no_code_for_it() {
    let store = Store::new();
    store.hooks().email_of = hook(|_: TestUser| async { Some(Ok(None)) });
    let otp_store = Arc::new(MemoryOtpStore::new());
    let sent = Sent::default();
    let service = mailing_service(&store, &sent, |b| {
        b.sign_in_codes(otp_store.clone(), SignInCodes::default())
    });
    let minted = Minted::default();
    run(EmailOtpService::new(otp_store).request(
        "mike@example.com",
        TokenPurpose::SIGN_IN,
        &minted,
    ))
    .unwrap();

    run(service.request_sign_in_link("mike@example.com", SignInLinkRequest::new())).unwrap();
    run(service.request_sign_in_code("mike@example.com")).unwrap();

    assert!(sent.all().is_empty());
    let code = minted.0.lock().unwrap()[0].clone();
    assert_eq!(
        run(service.verify_sign_in_code("mike@example.com", &code)).unwrap(),
        VerifySignInCodeResult::Invalid
    );
}
