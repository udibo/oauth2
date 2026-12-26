# Passwordless sign-in: sign-in links and email codes

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

Let users sign in with their email address alone: you mail them a link to
click, or a short code to type. Both are methods on the same
`IdentityService` as password sign-in, so the store and delivery setup from
[Add login over your database](add-login.md) carry over.

## Which one, and when

| | Sign-in link | Email code |
| --- | --- | --- |
| The user | Clicks a link in the email | Types six digits from the email |
| Works when the email opens on another device | No, when you bind it to the browser (recommended) | Yes |
| Guessable online | No: 32 random bytes | Yes, so every code has five tries and then dies |
| Default lifetime | 15 minutes (`IdentityTtls::sign_in_link`) | 10 minutes (`SignInCodes::ttl`) |

Codes suit apps where people read mail on their phone and sign in on a
laptop. Links are one click when it is the same device. Offering both is
common.

## Wire it up

Links need the token flow and a `send_sign_in_link` hook. Codes need an
`OtpStore` passed to `sign_in_codes` and a `send_sign_in_code` hook.

```rust
# fn build<Users>(users: std::sync::Arc<Users>) -> Result<(), Box<dyn std::error::Error>>
# where Users: udibo_oauth2_identity::service::IdentityUserStore + 'static {
use std::sync::Arc;

use udibo_oauth2_axum::identity::tokio_sleep;
use udibo_oauth2_identity::delivery::{CodeDeliveryMessage, DeliveryHooks, DeliveryMessage};
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::otp::MemoryOtpStore;
use udibo_oauth2_identity::service::{IdentityService, SignInCodes};
use udibo_oauth2_identity::token_flow::{MemoryTokenFlowStore, TokenFlowService};

let mut delivery = DeliveryHooks::default();
delivery.send_sign_in_link = Some(Arc::new(|message: &DeliveryMessage| -> Result<(), IdentityError> {
    // Mail `message.url` to `message.to`.
    # let _ = message;
    Ok(())
}));
delivery.send_sign_in_code = Some(Arc::new(|message: &CodeDeliveryMessage| -> Result<(), IdentityError> {
    // Mail `message.code` to `message.to`.
    # let _ = message;
    Ok(())
}));

let identity = IdentityService::builder(users, tokio_sleep())
    .tokens(TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new())))
    .sign_in_codes(Arc::new(MemoryOtpStore::new()), SignInCodes::default())
    .delivery(delivery)
    .base_url("https://auth.example.com")
    .build()?;
# let _ = identity;
# Ok(())
# }
```

## Implement `OtpStore`

`MemoryOtpStore` is for development and tests. In production, codes live in
your database or Redis. The store keeps only a SHA-256 of each code, bound to
the email and purpose, plus its remaining attempts. The method that must be
atomic counts an attempt before the code is compared, so no more than the
budget of guesses ever reach the comparison, even from parallel requests.
Prove it with `run_otp_store_contract_tests!` from `udibo-oauth2-testing`.

## The request half: identical for everyone

`request_sign_in_link` and `request_sign_in_code` answer `Ok(())` whether or
not the address has an account, and report a failed send only through
events. Answer the user the same way in every case ("If that address has an
account, we sent it a link"), so the form cannot be used to find out who
has an account.

Each new request voids the previous link or code for that address.

## The verify half

A sign-in link opens your page at `/signin-link?token=...` (the
`SIGN_IN_LINK_PATH`); a code is typed into your form. Either way the result
names the user, and starting the session is your job:

```rust
# use std::borrow::Cow;
# use std::collections::HashMap;
# use std::sync::{Arc, Mutex};
# use udibo_oauth2::models::User;
# use udibo_oauth2::services::async_trait;
# use udibo_oauth2_identity::error::IdentityError;
# use udibo_oauth2_identity::password::PasswordCredential;
# use udibo_oauth2_identity::service::{IdentityUserStore, ReplaceCredentialBinding};
# #[derive(Clone, Debug)] pub struct AppUser { pub id: String }
# impl User for AppUser { fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.id) } }
# #[derive(Default)] pub struct Users(Mutex<HashMap<String, Option<PasswordCredential>>>);
# #[async_trait]
# impl IdentityUserStore for Users {
#     type User = AppUser;
#     type Profile = String;
#     async fn create(&self, email: String, credential: PasswordCredential) -> Result<AppUser, IdentityError> {
#         self.0.lock().unwrap().insert(email.clone(), Some(credential));
#         Ok(AppUser { id: email })
#     }
#     async fn find_by_identifier(&self, identifier: &str) -> Result<Option<AppUser>, IdentityError> { self.find_by_email(identifier).await }
#     async fn find_by_email(&self, email: &str) -> Result<Option<AppUser>, IdentityError> { Ok(self.0.lock().unwrap().contains_key(email).then(|| AppUser { id: email.to_owned() })) }
#     async fn email_of(&self, user: &AppUser) -> Result<Option<String>, IdentityError> { Ok(Some(user.id.clone())) }
#     async fn get_credential(&self, id: &str) -> Result<Option<PasswordCredential>, IdentityError> { Ok(self.0.lock().unwrap().get(id).cloned().flatten()) }
#     async fn set_credential(&self, id: &str, credential: PasswordCredential) -> Result<(), IdentityError> { self.0.lock().unwrap().insert(id.to_owned(), Some(credential)); Ok(()) }
#     async fn reset_credential(&self, id: &str, credential: PasswordCredential) -> Result<u64, IdentityError> { self.set_credential(id, credential).await?; Ok(0) }
#     async fn replace_credential(&self, id: &str, expected: Option<&PasswordCredential>, credential: PasswordCredential, _: ReplaceCredentialBinding) -> Result<bool, IdentityError> {
#         let mut rows = self.0.lock().unwrap();
#         match rows.get_mut(id) { Some(row) if row.as_ref() == expected => { *row = Some(credential); Ok(true) } _ => Ok(false) }
#     }
#     async fn mark_email_verified(&self, _: &str, _: Option<&str>) -> Result<(), IdentityError> { Ok(()) }
# }
use udibo_oauth2_identity::delivery::{CodeDeliveryMessage, DeliveryHooks, DeliveryMessage};
use udibo_oauth2_identity::otp::MemoryOtpStore;
use udibo_oauth2_identity::service::{
    ConsumeSignInLinkOptions, ConsumeSignInLinkResult, IdentityService, SignInCodes,
    SignInLinkRequest, VerifySignInCodeResult,
};
use udibo_oauth2_identity::sign_in_link_binding::create_sign_in_link_binding;
use udibo_oauth2_identity::token_flow::{MemoryTokenFlowStore, TokenFlowService};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let links: Arc<Mutex<Vec<String>>> = Arc::default();
# let codes: Arc<Mutex<Vec<String>>> = Arc::default();
# let mut delivery = DeliveryHooks::default();
# let sent = links.clone();
# delivery.send_sign_in_link = Some(Arc::new(move |message: &DeliveryMessage| -> Result<(), IdentityError> {
#     sent.lock().unwrap().push(message.token.expose_secret().to_owned());
#     Ok(())
# }));
# let sent = codes.clone();
# delivery.send_sign_in_code = Some(Arc::new(move |message: &CodeDeliveryMessage| -> Result<(), IdentityError> {
#     sent.lock().unwrap().push(message.code.expose_secret().to_owned());
#     Ok(())
# }));
# let identity = IdentityService::builder(Arc::new(Users::default()), udibo_oauth2_axum::identity::tokio_sleep())
#     .tokens(TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new())))
#     .sign_in_codes(Arc::new(MemoryOtpStore::new()), SignInCodes::default())
#     .delivery(delivery)
#     .base_url("https://auth.example.com")
#     .build()?;
# identity.sign_up("a long passphrase", "ada@example.com".to_owned()).await?;
// A sign-in link, bound to the browser that asked for it.
let binding = create_sign_in_link_binding(None);
// Keep `binding.nonce` in this browser: an HttpOnly, __Host- cookie.
identity
    .request_sign_in_link("ada@example.com", SignInLinkRequest::new().with_binding(&binding.binding))
    .await?;
# let token = links.lock().unwrap().pop().ok_or("no link")?;
// The link's page passes its token and the nonce from the cookie.
let nonce = binding.nonce.expose_secret();
let consumed = identity
    .consume_sign_in_link(&token, ConsumeSignInLinkOptions::new().with_nonce(Some(nonce)).requiring_binding())
    .await?;
assert!(matches!(consumed, ConsumeSignInLinkResult::Success { .. }));

// An email code.
identity.request_sign_in_code("ada@example.com").await?;
# let code = codes.lock().unwrap().pop().ok_or("no code")?;
let verified = identity.verify_sign_in_code("ada@example.com", &code).await?;
assert!(matches!(verified, VerifySignInCodeResult::Success { .. }));
# Ok(())
# }
```

Every refusal of a code is `Invalid`: wrong, expired, spent and unknown look
the same. A link answers `Expired`, `Invalid` or `OtherBrowser`; show the
user a "request a new link" page for each.

A successful link or code is a first factor like a password. When the user
has MFA, send them through the same challenge before the session starts (see
[Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path)).

## Bind links to the browser that asked

An unbound link signs in whoever opens it. Mail can be forwarded, previewed
by a scanner or read on a shared machine, so bind each link to the browser
that asked for it, as above. `create_sign_in_link_binding` returns a random
nonce for that browser to keep and its hash for the link to carry; the link
redeems only where the nonce hashes to the binding. A link opened in another
browser answers `OtherBrowser` and stays unspent, so the user can still open
it on the right device.

Pass the browser's existing nonce cookie to `create_sign_in_link_binding`
when it has one, so links it asked for earlier keep working. Use
`requiring_binding` on the consume side to refuse links minted without one.

## Throttling keys

Requests and verifications are throttled per address when you set
`rate_limiters.sign_in_link` and `rate_limiters.sign_in_code` (or one
`rate_limiter` for every flow). The code budget stops guessing a single code;
the rate limit stops requesting fresh codes to guess again. Add a per-IP limit
at your route as well, since one attacker can try many addresses.

## A password reset voids both

`reset_password` voids every outstanding sign-in link and code for the user,
so a link mailed before the reset cannot be used after it.

## Codes for other purposes

`EmailOtpService` is the code machinery on its own, for a purpose other than
sign-in: confirming a new email address, or step-up before a sensitive
action. It keys codes by email and a purpose string, so a code minted for one
purpose never verifies another.

## Before going live

- Use stores shared by every instance for the token flow, the codes and the
  rate limits.
- Bind sign-in links to the requesting browser, and require the binding.
- Answer every request the same, whether or not the account exists.
- Put passwordless sign-ins through your MFA gate.
- Keep the `__Host-` nonce cookie `Secure`, `HttpOnly` and `SameSite=Lax`.
