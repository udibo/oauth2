# External sign-in: Google, Apple, GitHub and any OpenID provider

Let users sign in to your app with an account they already have elsewhere.
`ExternalAuthFlow` runs the redirect to the provider and back, checks the
answer, and hands you a verified `ExternalProfile`. It stores nothing: you
keep one small value between the two requests, and you decide what the
profile means for your accounts.

This builds on [Add login over your database](add-login.md); external
sign-in is one more way for your sign-in page to find out who the user is.

## How the pieces fit

| Piece                   | Who writes it | What it does                                                        |
| ----------------------- | ------------- | ------------------------------------------------------------------- |
| An `ExternalProvider`   | The crate     | A connector: `OidcProvider`, Google, Apple, GitHub, Discord, or plain OAuth 2.0 |
| `ExternalAuthFlow`      | The crate     | Builds the redirect, checks the callback, redeems the code          |
| `ExternalAuthTransient` | You keep it   | The attempt's `state`, PKCE verifier and nonce, between the two requests |
| An identities table     | You           | Maps `(provider, subject)` to your users                            |
| Your session            | You           | Starts once you have resolved the profile to an account             |

Every connector sends its requests through an `HttpClient` you pass, such as
`ReqwestHttpClient`, with a 10-second deadline and a 64 KiB response cap.

## Configure a provider

Register your app and its callback URL with the provider. For example,
a Google callback might use `https://example.com/auth/google/callback`.
Check which credentials the provider requires for the code exchange.

```rust
# fn providers() -> Result<(), Box<dyn std::error::Error>> {
use std::sync::Arc;

use udibo_oauth2::transport::ReqwestHttpClient;
use udibo_oauth2_identity::external::{
    ExternalAuthFlow, GithubProvider, OidcProvider, OidcProviderOptions, google_provider,
};

let http = Arc::new(ReqwestHttpClient::new()?);

let google = ExternalAuthFlow::new(Arc::new(google_provider(
    std::env::var("GOOGLE_CLIENT_ID")?,
    std::env::var("GOOGLE_CLIENT_SECRET")?,
    http.clone(),
    OidcProviderOptions::new(),
)?));

let github = ExternalAuthFlow::new(Arc::new(GithubProvider::new(
    std::env::var("GITHUB_CLIENT_ID")?,
    std::env::var("GITHUB_CLIENT_SECRET")?,
    http.clone(),
)));

// Any OpenID Connect provider, by its issuer: your company's identity
// provider, Microsoft Entra ID, Okta, Keycloak.
let company = ExternalAuthFlow::new(Arc::new(OidcProvider::new(
    "https://login.example-corp.com",
    std::env::var("CORP_CLIENT_ID")?,
    http,
    OidcProviderOptions::new()
        .with_id("corp")
        .with_display_name("Example Corp")
        .with_client_secret(std::env::var("CORP_CLIENT_SECRET")?),
)?));
# let _ = (google, github, company);
# Ok(())
# }
```

`OidcProvider` reads the issuer's discovery document, verifies the ID token's
signature, issuer, audience, expiry and nonce, and uses PKCE. Give each
provider a distinct `with_id`; the id is how you key identities.

### Sign in with Apple

Your server signs a JWT with your Sign in with Apple private key.
The connector sends that JWT to Apple as `client_secret` when it
exchanges the authorization code. Keep the `.p8` key on your server.

Set the Team ID, Key ID, Services ID (client ID) and private key in
`AppleClientSecretOptions`. Pass the options to `AppleProvider::new`.

With the default `name` and `email` scopes, the callback is a form
POST. If Apple returns a name in the `user` field on first authorization,
validate and save it then. Later sign-ins can omit this field.

### Discord, and other plain OAuth 2.0 providers

`discord_provider` is ready to use. For another provider that has no OpenID
Connect, build an `OAuth2Provider` from its endpoints (`OAuth2Endpoints`) and
an `OAuth2ProfileMapper` that turns its user-info answer into an
`ExternalProfile`.

## The two routes

Each provider needs a start route and a callback route. The start route keeps
the transient in a sealed cookie and redirects; the callback route reads the
cookie back, clears it, and finishes.

```rust
use std::time::Duration;

use udibo_oauth2::crypto::{SealKey, seal_json, unseal_json};
use udibo_oauth2_identity::external::{
    ExternalAuthFlow, ExternalAuthStart, ExternalAuthTransient, ExternalProfile,
};

const CALLBACK: &str = "https://example.com/auth/google/callback";

/// GET /auth/google: the provider URL to redirect to, and the value of the
/// cookie to set beside it.
async fn start(
    flow: &ExternalAuthFlow,
    key: &SealKey,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let started = flow.start(CALLBACK, ExternalAuthStart::default()).await?;
    let cookie = seal_json(key, &started.transient)?;
    Ok((started.url, cookie))
}

/// GET /auth/google/callback: `callback` is the request's path and query.
/// Clear the cookie before calling this, whatever happens next.
async fn callback(
    flow: &ExternalAuthFlow,
    key: &SealKey,
    cookie: &str,
    callback: &str,
) -> Result<ExternalProfile, Box<dyn std::error::Error>> {
    let transient: ExternalAuthTransient =
        unseal_json(key, cookie).ok_or("no sign-in in progress")?;
    Ok(flow.finish(callback, &transient).await?)
}

/// The cookie's lifetime: no longer than the flow lets an attempt take.
const COOKIE_MAX_AGE: Duration = Duration::from_secs(10 * 60);
# let _ = (start, callback, COOKIE_MAX_AGE);
```

`finish` checks that the transient belongs to this provider and is younger
than ten minutes (`with_max_transient_age`), compares the callback's `state`
in constant time, rejects an `iss` that is not the provider's (RFC 9207), and
redeems the code with the PKCE verifier.

## Keep the transient safe

The transient is not a credential, but it is the defense against someone
completing a sign-in in your user's browser, so treat its cookie like one:

- **Sealed.** `seal_json` encrypts and authenticates it under a key derived
  with `derive_seal_key` from a secret you keep in your secret manager.
- **`HttpOnly`, `Secure`, and scoped** to the callback path. Use
  `SameSite=Lax`: the provider redirects back with a top-level GET, which
  `Strict` would drop.
- **Short-lived,** with a `Max-Age` no longer than the flow's ten minutes.
- **One use.** Clear it at the top of the callback, before any branch can
  return.

## Resolve the profile to an account

`ExternalProfile` carries `provider`, `subject`, `email`, `email_verified`,
display fields, and the provider's `raw` claims. Two rules decide what to do
with it.

**Key identities by `(provider, subject)`, never by email.** `subject` is the
provider's stable id for the user. Email addresses change, get reassigned, and
from a provider you don't control are just a string it chose to send. Keep a
separate identities table with a unique constraint on `(provider, subject)`,
so one user can hold several sign-in methods.

**Treat `email_verified: false` as untrusted.** It is `true` only when the
provider positively said the address is verified.

That gives three cases:

1. The `(provider, subject)` pair is already in your identities table: sign
   in that user.
2. No identity, and no user with that email: create the user and the identity
   (if you allow sign-up this way).
3. No identity, but a user with that email exists: link automatically only
   when the provider verified the email **and** your user's email is
   verified. Otherwise refuse, and ask the user to sign in with their existing
   method and connect the provider from their account settings.

Linking on an unverified address, on either side, hands the account to anyone
who can make a provider claim the victim's email. Also notify the account
owner whenever a sign-in method is attached, and start user-initiated linking
from a same-origin `POST`, not a `GET`.

A resolved user has passed the first factor. Put them through your MFA gate
before the session starts (see
[Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path)).

## Trust only configured providers

Configure providers in code or deployment settings. Never let a request
choose an issuer, a profile endpoint or the linking rule.

## When it goes wrong

Every failure is an `ExternalAuthError`. Its `code()` says whose problem it
is:

- `Configuration`: a deployment bug (bad issuer, failed discovery, a callback
  routed to the wrong provider's flow). Alert an operator; retrying won't
  help.
- `ProviderError`, `InvalidCallback`, `StateMismatch`, `TransientExpired`,
  `NonceMismatch`: this attempt failed. Log the message on the server and
  show the user one plain "something went wrong, try again".

Don't show the provider's error text to the user: a user pressing Cancel
(`access_denied`) and a wrong redirect registration both arrive as
`ProviderError`, and only one of them is the user's business.

## Before going live

- Register exact callback URLs with each provider.
- Seal the transient cookie, scope it to the callback, and clear it on use.
- Key identities by `(provider, subject)` under a unique constraint.
- Link accounts only on verified emails on both sides.
- Send external sign-ins through your MFA gate.
