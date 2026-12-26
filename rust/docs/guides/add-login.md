# Add login over your database

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

When you host your own authorization server, its `/authorize` endpoint needs
somewhere for users to sign in. `udibo-oauth2-identity` supplies that flow:
sign-up, password sign-in, password reset, email verification and account
unlock, over a user table you already have. You keep your users, your pages
and your sessions.

This guide builds the password flows. MFA, passkeys, email codes and sign-in
links, external providers and imported password hashes add to the same
service; each has its own guide, listed at the end.

```toml
[dependencies]
udibo-oauth2 = { version = "0.10", features = ["authorization", "reqwest"] }
udibo-oauth2-axum = { version = "0.10", features = ["authorization", "identity"] }
udibo-oauth2-identity = "0.10"
axum = "0.8"
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }

[dev-dependencies]
udibo-oauth2-testing = { version = "0.10", features = ["identity"] }
```

## How the pieces fit

| Piece                         | Who writes it | What it does                                                          |
| ----------------------------- | ------------- | --------------------------------------------------------------------- |
| `IdentityUserStore`           | You           | Reads and writes users and password credentials in your database      |
| `IdentityService`             | The crate     | Runs each flow: hashing, timing, throttling, single-use links, events |
| `TokenFlowService`            | The crate     | Mints the single-use reset and verification links, stored hashed      |
| `DeliveryHooks`               | You           | Sends the links: SMTP, SES, or whatever you use                       |
| `IdentityRoutes`              | The crate     | Optional axum routes for the password flows                           |
| Your session                  | You           | Starts after a successful sign-in; the crate never sets cookies       |
| `AuthenticateUser`            | You           | Tells `/authorize` who is signed in, from your session                |

The service never decides how you keep a session. A successful sign-in
returns your user, and your code signs them in however your app already does.

## Implement `IdentityUserStore` over your database

The store is the one piece with real obligations. Each method's rustdoc says
exactly what it must guarantee; the three that matter most are:

- `replace_credential` is a compare-and-set. Sign-in uses it to rehash a
  password under a newer work factor without overwriting a reset that
  happened at the same moment, so compare and write in one statement
  (`UPDATE ... WHERE id = $1 AND hash = $2 AND salt = $3 AND params = $4`).
- `reset_credential` replaces the credential, drops any imported hash and
  revokes the user's sessions in one transaction, and answers how many
  sessions it revoked.
- `mark_email_verified` updates only while the address still matches
  (`WHERE id = $1 AND email = $2`), so a link mailed to an old address cannot
  verify a new one.

Normalize emails and usernames the same way when you write and when you look
up. Validate the sign-up form's own fields in your handler before calling the
service; the store answers only `identifier_taken` or a failure. With the
routes below, which deserialize the form straight into your profile type,
validate in that type's `Deserialize` (a newtype that rejects a malformed
address, for example). This store keeps rows in memory to stay self-contained; the comments say
what the database version does.

```rust
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Mutex;

use serde::Deserialize;
use udibo_oauth2::models::User;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::error::{IdentityError, IdentityErrorCode};
use udibo_oauth2_identity::password::PasswordCredential;
use udibo_oauth2_identity::service::{IdentityUserStore, ReplaceCredentialBinding};

#[derive(Clone, Debug)]
pub struct AppUser {
    pub id: String,
    pub email: String,
}

impl User for AppUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.email))
    }
}

/// Your sign-up form's fields.
#[derive(Debug, Deserialize)]
pub struct SignUpForm {
    pub email: String,
}

struct Row {
    user: AppUser,
    credential: Option<PasswordCredential>,
    email_verified: bool,
}

#[derive(Default)]
pub struct Users {
    rows: Mutex<HashMap<String, Row>>,
}

fn normalize(email: &str) -> String {
    email.trim().to_lowercase()
}

fn store_error(error: impl std::fmt::Display) -> IdentityError {
    IdentityError::unexpected(error.to_string())
}

impl Users {
    fn rows(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, Row>>, IdentityError> {
        self.rows.lock().map_err(store_error)
    }
}

#[async_trait]
impl IdentityUserStore for Users {
    type User = AppUser;
    type Profile = SignUpForm;

    async fn create(
        &self,
        form: SignUpForm,
        credential: PasswordCredential,
    ) -> Result<AppUser, IdentityError> {
        let email = normalize(&form.email);
        let mut rows = self.rows()?;
        // A unique index on the email column, in the database.
        if rows.values().any(|row| row.user.email == email) {
            return Err(IdentityError::new(IdentityErrorCode::IdentifierTaken));
        }
        let user = AppUser { id: udibo_oauth2::crypto::random_token(16), email };
        rows.insert(
            user.id.clone(),
            Row { user: user.clone(), credential: Some(credential), email_verified: false },
        );
        Ok(user)
    }

    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<AppUser>, IdentityError> {
        self.find_by_email(identifier).await
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<AppUser>, IdentityError> {
        let email = normalize(email);
        Ok(self.rows()?.values().find(|row| row.user.email == email).map(|row| row.user.clone()))
    }

    async fn email_of(&self, user: &AppUser) -> Result<Option<String>, IdentityError> {
        Ok(self.rows()?.get(&user.id).map(|row| row.user.email.clone()))
    }

    async fn get_credential(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordCredential>, IdentityError> {
        // Read the primary, never a replica: sign-in re-reads after a lost
        // compare-and-set.
        Ok(self.rows()?.get(user_id).and_then(|row| row.credential.clone()))
    }

    async fn set_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError> {
        if let Some(row) = self.rows()?.get_mut(user_id) {
            row.credential = Some(credential);
        }
        Ok(())
    }

    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError> {
        // One transaction: the credential, any imported hash, and
        // `DELETE FROM sessions WHERE user_id = $1`, answering the row count.
        if let Some(row) = self.rows()?.get_mut(user_id) {
            row.credential = Some(credential);
        }
        Ok(0)
    }

    async fn replace_credential(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        _binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError> {
        // One UPDATE whose WHERE clause compares every credential field.
        let mut rows = self.rows()?;
        let Some(row) = rows.get_mut(user_id) else { return Ok(false) };
        if row.credential.as_ref() != expected {
            return Ok(false);
        }
        row.credential = Some(credential);
        Ok(true)
    }

    async fn mark_email_verified(
        &self,
        user_id: &str,
        email: Option<&str>,
    ) -> Result<(), IdentityError> {
        let mut rows = self.rows()?;
        if let Some(row) = rows.get_mut(user_id)
            && email.is_none_or(|email| normalize(email) == row.user.email)
        {
            row.email_verified = true;
        }
        Ok(())
    }
}
```

`find_by_identifier` is what the sign-in form's identifier goes to; accept a
username or phone number there too if your users sign in with one. The
`identifier` module classifies an input as an email, username or phone number
for you.

Prove your store with the `identity-user-store` contract suite before you
rely on it. It runs the races above against your database:

```rust,ignore
use udibo_oauth2_testing::contract::run_identity_user_store_contract_tests;

run_identity_user_store_contract_tests!(PostgresUsersFixture, tokio::test);
```

See [Test your integration](testing.md) for writing the fixture.

## Build the service

`IdentityService::builder` takes your store and a `Sleep`. Every failed
sign-in is held to a floor (250 ms by default) so a wrong password and an
unknown account take the same time; `tokio_sleep` waits on the Tokio runtime.

```rust
# use std::borrow::Cow;
# use udibo_oauth2::models::User;
# #[derive(Clone, Debug)] pub struct AppUser { pub id: String }
# impl User for AppUser { fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.id) } }
# fn build<Users>(users: std::sync::Arc<Users>) -> Result<(), Box<dyn std::error::Error>>
# where Users: udibo_oauth2_identity::service::IdentityUserStore<User = AppUser> + 'static {
use std::sync::Arc;

use udibo_oauth2_axum::identity::tokio_sleep;
use udibo_oauth2_identity::delivery::{DeliveryHooks, DeliveryMessage};
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::password_policy::PasswordPolicy;
use udibo_oauth2_identity::service::IdentityService;
use udibo_oauth2_identity::token_flow::{MemoryTokenFlowStore, TokenFlowService};

let send = |message: &DeliveryMessage| -> Result<(), IdentityError> {
    // Hand the message to your mailer. `url` already carries the token.
    println!("mail {} a link that expires at {:?}", message.to, message.expires_at);
    Ok(())
};
let send = Arc::new(send);
let mut delivery = DeliveryHooks::default();
delivery.send_password_reset = Some(send.clone());
delivery.send_email_verification = Some(send.clone());
delivery.send_account_unlock = Some(send);

let identity = IdentityService::builder(users, tokio_sleep())
    // Swap the memory store for one over your database in production.
    .tokens(TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new())))
    .delivery(delivery)
    .base_url("https://auth.example.com")
    .password_policy(PasswordPolicy::new().with_min_length(12))
    .build()?;
# let _ = identity;
# Ok(())
# }
```

`base_url` is where links point: a reset link is
`https://auth.example.com/reset-password?token=...`, and the other flows use
`/verify-email` and `/unlock-account` (the `delivery` module names these
paths). Your pages at those paths read the token and call the service.

`TokenFlowService` stores only a SHA-256 of each link's token, so a leaked
table cannot be replayed. Implement `TokenFlowStore` over your database for
production; its contract suite is `run_token_flow_store_contract_tests!`.

## Sign up, sign in and reset

The service methods are the API; the routes in the next section only call
them.

```rust
# use std::borrow::Cow;
# use std::collections::HashMap;
# use std::sync::{Arc, Mutex};
# use serde::Deserialize;
# use udibo_oauth2::models::User;
# use udibo_oauth2::services::async_trait;
# use udibo_oauth2_identity::error::IdentityError;
# use udibo_oauth2_identity::password::PasswordCredential;
# use udibo_oauth2_identity::service::{IdentityUserStore, ReplaceCredentialBinding};
# #[derive(Clone, Debug)] pub struct AppUser { pub id: String, pub email: String }
# impl User for AppUser { fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.id) } }
# #[derive(Debug, Deserialize)] pub struct SignUpForm { pub email: String }
# #[derive(Default)] pub struct Users(Mutex<HashMap<String, (AppUser, PasswordCredential)>>);
# #[async_trait]
# impl IdentityUserStore for Users {
#     type User = AppUser;
#     type Profile = SignUpForm;
#     async fn create(&self, form: SignUpForm, credential: PasswordCredential) -> Result<AppUser, IdentityError> {
#         let user = AppUser { id: form.email.clone(), email: form.email };
#         self.0.lock().unwrap().insert(user.id.clone(), (user.clone(), credential));
#         Ok(user)
#     }
#     async fn find_by_identifier(&self, identifier: &str) -> Result<Option<AppUser>, IdentityError> { self.find_by_email(identifier).await }
#     async fn find_by_email(&self, email: &str) -> Result<Option<AppUser>, IdentityError> { Ok(self.0.lock().unwrap().get(email).map(|row| row.0.clone())) }
#     async fn email_of(&self, user: &AppUser) -> Result<Option<String>, IdentityError> { Ok(Some(user.email.clone())) }
#     async fn get_credential(&self, id: &str) -> Result<Option<PasswordCredential>, IdentityError> { Ok(self.0.lock().unwrap().get(id).map(|row| row.1.clone())) }
#     async fn set_credential(&self, id: &str, credential: PasswordCredential) -> Result<(), IdentityError> { if let Some(row) = self.0.lock().unwrap().get_mut(id) { row.1 = credential; } Ok(()) }
#     async fn reset_credential(&self, id: &str, credential: PasswordCredential) -> Result<u64, IdentityError> { self.set_credential(id, credential).await?; Ok(0) }
#     async fn replace_credential(&self, id: &str, expected: Option<&PasswordCredential>, credential: PasswordCredential, _: ReplaceCredentialBinding) -> Result<bool, IdentityError> {
#         let mut rows = self.0.lock().unwrap();
#         match rows.get_mut(id) { Some(row) if Some(&row.1) == expected => { row.1 = credential; Ok(true) } _ => Ok(false) }
#     }
#     async fn mark_email_verified(&self, _: &str, _: Option<&str>) -> Result<(), IdentityError> { Ok(()) }
# }
use udibo_oauth2_identity::delivery::{DeliveryHooks, DeliveryMessage};
use udibo_oauth2_identity::service::{IdentityService, VerifyEmailResult};
use udibo_oauth2_identity::token_flow::{MemoryTokenFlowStore, TokenFlowService};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let outbox: Arc<Mutex<Vec<String>>> = Arc::default();
# let sent = outbox.clone();
# let mut delivery = DeliveryHooks::default();
# let hook = Arc::new(move |message: &DeliveryMessage| -> Result<(), IdentityError> {
#     sent.lock().unwrap().push(message.token.expose_secret().to_owned());
#     Ok(())
# });
# delivery.send_password_reset = Some(hook.clone());
# delivery.send_email_verification = Some(hook);
# let identity = IdentityService::builder(Arc::new(Users::default()), udibo_oauth2_axum::identity::tokio_sleep())
#     .tokens(TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new())))
#     .delivery(delivery)
#     .base_url("https://auth.example.com")
#     .build()?;
let form = SignUpForm { email: "ada@example.com".into() };
let user = identity.sign_up("a long passphrase", form).await?;

// Some(user) on success; None for an unknown account, a wrong password or a
// locked account, without saying which.
let signed_in = identity.sign_in("ada@example.com", "a long passphrase").await?;
assert_eq!(signed_in.map(|user| user.id), Some(user.id.clone()));

// Mails a link to the address on file, or quietly does nothing for an
// unknown address: the answer is the same either way.
identity.request_email_verification(&user.id, &user.email).await?;
# let token = outbox.lock().unwrap().pop().ok_or("no mail")?;
// The verify page passes the link's token and the signed-in user's id.
let verified = identity.verify_email(&token, Some(&user.id)).await?;
assert!(matches!(verified, VerifyEmailResult::Success { .. }));

identity.request_password_reset("ada@example.com").await?;
# let token = outbox.lock().unwrap().pop().ok_or("no mail")?;
// The reset page passes the token and the new password. It answers the
// user's id, or None for an unknown, expired or spent link.
let reset = identity.reset_password(&token, "another long passphrase").await?;
assert_eq!(reset, Some(user.id));
# Ok(())
# }
```

A few rules the service enforces so your pages don't have to:

- Sign-up checks the password policy before the store sees the profile, and
  fails with `weak_password`.
- A wrong password, an unknown email and a locked account all answer `None`,
  held to the same floor.
- A password reset spends the link before it changes the password, voids
  outstanding sign-in links and codes, revokes the user's sessions and clears
  any lockout.
- A request for a reset or unlock link answers `Ok(())` whether or not the
  address has an account, and a failed send is reported only through events,
  so neither reveals who has an account.

Errors are `IdentityError` with a stable `code()` (`weak_password`,
`identifier_taken`, `rate_limited`, ...) and the HTTP status each is
conventionally answered with (`status()`), so a front end can switch on the
code.

## Mount the routes

`IdentityRoutes` mounts the five password routes as `POST` endpoints:
`/signup`, `/signin`, `/password/reset-request`, `/password/reset` and
`/email/verify`. Bodies are JSON or forms; answers are `{"ok":true}` or
`{"error": code}`. Starting the session stays in your hook, and the routes
refuse form posts a browser reports as cross-site.

```rust
use std::sync::Arc;

use axum::response::{IntoResponse, Redirect};
use udibo_oauth2_axum::identity::IdentityRoutes;
use udibo_oauth2_identity::service::{IdentityService, IdentityUserStore};

fn auth_routes<S>(identity: Arc<IdentityService<S>>) -> Result<axum::Router, Box<dyn std::error::Error>>
where
    S: IdentityUserStore + 'static,
    S::Profile: serde::de::DeserializeOwned,
{
    let routes = IdentityRoutes::new(identity)
        .on_authenticated(|_request, _user, _action| async move {
            // Start your session for the user here, then send them on, back
            // to the authorize URL when the sign-in started there.
            Ok(Redirect::to("/").into_response())
        })
        .session_user_id(|_request| async move {
            // The signed-in user's id from your session, for /email/verify.
            Ok(None)
        })
        .router()?;
    Ok(axum::Router::new().nest("/auth", routes))
}
```

Rotate the session id when a user signs in, and end their other sessions when
they change their password: implement `RevocableSessionService` over your
session store and pass it with `.sessions(...)` on the builder. The `session`
module also has the step-up check for asking for a recent sign-in before a
sensitive action.

## Connect it to `/authorize`

The authorization server asks your `AuthenticateUser` hook who is signed in.
Read your session there; when nobody is, redirect to your sign-in page with
the authorize URL as `return_to`, and after sign-in send the browser back to
it (check it with `udibo_oauth2::url::safe_return_to` first).
[Host an authorization server](host-an-authorization-server.md#sign-users-in-for-authorize)
has the hook. Set `reauthenticated` and `authentication_context` on
`Authenticated` when the user signed in for this request, so the server can
honor `prompt=login` and `max_age`.

## Slow down guessing

Four layers protect sign-in, and each plugs into the builder. None is on by
default: a service built without `rate_limiter` (or `rate_limiters` with
`sign_in`) and `lockout` puts no limit on password guesses. Configure both
before sign-in is reachable from the internet.

```rust
# fn build<Users>(users: std::sync::Arc<Users>) -> Result<(), Box<dyn std::error::Error>>
# where Users: udibo_oauth2_identity::service::IdentityUserStore + 'static {
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use udibo_oauth2::transport::ReqwestHttpClient;
use udibo_oauth2_axum::identity::tokio_sleep;
use udibo_oauth2_identity::hibp::BreachedPasswordValidator;
use udibo_oauth2_identity::lockout::{DefaultAccountLockout, MemoryLockoutStore};
use udibo_oauth2_identity::password_policy::PasswordPolicy;
use udibo_oauth2_identity::rate_limit::{DefaultRateLimiter, MemoryRateLimitStore, ProtectionMode};
use udibo_oauth2_identity::service::IdentityService;

let identity = IdentityService::builder(users, tokio_sleep())
    // Refuse passwords seen in breaches. Only five characters of the
    // password's SHA-1 leave the process.
    .password_policy(
        PasswordPolicy::new()
            .with_min_length(12)
            .with_validator(BreachedPasswordValidator::new(Arc::new(ReqwestHttpClient::new()?))),
    )
    // At most ten sign-in attempts per identifier per fifteen minutes.
    .rate_limiter(Arc::new(
        DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new()))
            .with_limit(10)
            .with_window(Duration::from_secs(15 * 60)),
    ))
    // Lock an account for fifteen minutes after five wrong passwords.
    .lockout(Arc::new(
        DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new()))
            .with_max_attempts(NonZeroU32::new(5).ok_or("zero")?)
            .with_lock_duration(Duration::from_secs(15 * 60)),
    ))
    // Watch the events before refusing anyone.
    .protection_mode(ProtectionMode::LogOnly)
    .build()?;
# let _ = identity;
# Ok(())
# }
```

- **Rate limits** count attempts per identifier and answer `rate_limited`
  with a retry delay. `rate_limiters` sets a separate limiter per flow (sign
  in, reset, verification, unlock, links, codes).
- **Lockout** counts wrong passwords per account. A locked account answers
  like a wrong password. With `send_account_unlock` set, the user gets an
  unlock link (`request_account_unlock`, `unlock_account`); a password reset
  also clears the lockout.
- **`ProtectionMode::LogOnly`** lets attempts through and emits the events,
  so you can see what the thresholds would catch before you enforce them.
- **CAPTCHA** belongs at the route, before the service runs: implement
  `CaptchaProvider` for Turnstile, hCaptcha or reCAPTCHA and call
  `verify_captcha` in your handler. It never replaces the layers above.

Use stores shared by every instance (Redis or your database) for the rate
limit and lockout counters in production; the memory stores count per
process.

## Watch it: events

Pass an `IdentityEventHook` with `.event_hook(...)` to receive an
`IdentityEvent` after each significant step: sign-up, sign-in failures with
their reason, lockouts, resets, sent and failed deliveries. Send them to your
audit log or metrics. Events never carry passwords or tokens.

## Before going live

- Replace every memory store (token flow, rate limit, lockout) with one
  shared by all instances, and run each one's contract suite.
- Keep the failed-sign-in floor; never pass `instant_sleep` outside tests.
- Serve every page over HTTPS, and set your session cookie `Secure`,
  `HttpOnly` and `SameSite=Lax` or stricter.
- Turn `ProtectionMode` back to `Enforce` once the thresholds look right.
- Read the [deployment checklist](../../../docs/hardening-checklist.md).

## Next

- [Add MFA](add-mfa.md): TOTP and recovery codes.
- [Add passkeys](add-passkeys.md): WebAuthn as a first or second factor.
- [Passwordless sign-in](passwordless.md): email codes and sign-in links.
- [External sign-in](social-sign-in.md): Google, Apple, Microsoft, GitHub or any OpenID
  provider.
- [Migrate passwords](migrate-passwords.md): sign users in with hashes from
  your previous system.
- The [`app-with-own-auth` example](../../examples/app-with-own-auth/) runs
  this whole flow with pages, a BFF and an API.
