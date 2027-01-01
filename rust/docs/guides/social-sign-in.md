# External sign-in: Google, Apple, Microsoft, GitHub and any OpenID provider

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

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
| An `ExternalProvider`   | The crate     | A connector: `OidcProvider`, Google, Apple, Microsoft, GitHub, Discord, or plain OAuth 2.0 |
| `ExternalAuthFlow`      | The crate     | Builds the redirect, checks the callback, redeems the code          |
| `ExternalAuthTransient` | You keep it   | The attempt's `state`, PKCE verifier and nonce, between the two requests |
| An identities table     | You           | Maps `(provider, subject)` to your users                            |
| Your session            | You           | Starts once you have resolved the profile to an account             |

Every connector sends its requests through an `HttpClient` you pass, such as
`ReqwestHttpClient`, with a 10-second deadline and a 64 KiB response cap.

## Configure a provider

Try Google, GitHub or a custom OpenID Connect provider without
registering an app. Run `cargo new connector-check`, enter the project
and add these dependencies under `[dependencies]` in `Cargo.toml`.

```toml
udibo-oauth2 = { version = "0.15", features = ["reqwest"] }
udibo-oauth2-identity = "0.15"
```

Save this as `src/main.rs` and run `cargo run`. To check just one
connector, keep only its ID in the list. Each iteration generates a
disposable secret and checks the connector's settings offline.

```rust
use std::sync::Arc;

use udibo_oauth2::{crypto::random_token, transport::ReqwestHttpClient};
use udibo_oauth2_identity::external::{
    ExternalAuthFlow, ExternalProvider, GithubProvider, OidcProvider, OidcProviderOptions,
    google_provider,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let http = Arc::new(ReqwestHttpClient::new()?);
    for id in ["google", "github", "corp"] {
        let secret = random_token(32);
        let provider: Arc<dyn ExternalProvider> = match id {
            "google" => Arc::new(google_provider(
                "demo-web",
                secret,
                http.clone(),
                OidcProviderOptions::new(),
            )?),
            "github" => Arc::new(GithubProvider::new("demo-web", secret, http.clone())),
            "corp" => Arc::new(OidcProvider::new(
                "https://login.example",
                "demo-web",
                http.clone(),
                OidcProviderOptions::new()
                    .with_id("corp")
                    .with_display_name("Example Corp")
                    .with_client_secret(secret),
            )?),
            _ => return Err("Unknown provider".into()),
        };
        let flow = ExternalAuthFlow::new(provider);
        assert_eq!(flow.provider().id(), id);
        assert!(flow.provider().uses_pkce());
        assert_eq!(flow.provider().uses_nonce(), id != "github");
        println!("{id}");
    }
    Ok(())
}
```

Expect `google`, `github` and `corp` on separate lines if you kept all
three. All three use PKCE. Google and the custom issuer also use an
OpenID Connect nonce.

For real sign-in, register the app and its exact callback URL with
each provider. Load each registration's client ID and secret from your
server configuration in place of the demo values. The [two routes](#the-two-routes)
below use `https://example.com/auth/google/callback` as an example.

Google uses `https://accounts.google.com` as its issuer. For another
OpenID Connect provider, set the trusted issuer and choose a distinct
ID with `with_id`. At sign-in, `OidcProvider` reads the issuer's
discovery document and verifies the ID token's signature, issuer,
audience, expiry and nonce.

### Sign in with Microsoft

Choose who can sign in to your application in Microsoft’s global cloud.
National clouds are unsupported.

- `common` accepts work, school and personal accounts.
- `organizations` accepts work and school accounts only.
- A directory GUID such as `72f988bf-86f1-41af-91ab-2d7cd011db47` restricts
  sign-in to that Microsoft Entra directory.

In Microsoft Entra, open **App registrations** and choose supported account
types that match `audience`. Register the exact callback URL (for example,
`https://example.com/auth/microsoft/callback`) as a **Web** redirect URI. Use
the application (client) ID and the client secret’s **value**. The secret ID
will not work. Store the value on the server and replace it before it expires.

Use the Cargo project above with the `reqwest` feature. Replace `src/main.rs`
with this example and run `cargo run`. It prints `microsoft`. The example uses
disposable credentials and makes no network requests.

```rust
use std::sync::Arc;

use udibo_oauth2::{crypto::random_token, transport::ReqwestHttpClient};
use udibo_oauth2_identity::external::{
    ExternalAuthFlow, MicrosoftProvider, MicrosoftProviderOptions,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = MicrosoftProvider::new(
        "common",
        "demo-web",
        random_token(32),
        Arc::new(ReqwestHttpClient::new()?),
        MicrosoftProviderOptions::new(),
    )?;
    let flow = ExternalAuthFlow::new(Arc::new(provider));
    assert!(flow.provider().uses_pkce() && flow.provider().uses_nonce());
    println!("{}", flow.provider().id());
    Ok(())
}
```

Keep both `openid` and `profile` if you customize scopes. Without `profile`,
Microsoft omits the object ID (`oid`) and sign-in fails. Use the Microsoft
connector for shared audiences because generic OpenID Connect rejects their
issuer template.

The subject is the lowercase directory and object ID pair `<tid>:<oid>`. It
remains stable when you replace an app registration, while Microsoft’s `sub`
changes.

**Microsoft email is always unverified.** `email_verified` stays false even
when `xms_edov` is true. Microsoft warns that tenant administrators, and sometimes users,
[can control the `email` claim](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation#validate-the-subject).
A verified domain does not prove control of that mailbox.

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

`discord_provider` uses fixed endpoints.
For another provider that has no OpenID
Connect, build an `OAuth2Provider` from its endpoints (`OAuth2Endpoints`) and
an `OAuth2ProfileMapper` that turns its user-info answer into an
`ExternalProfile`.

## Check the provider settings

Register the exact callback URL you pass to the connector, including the path
and trailing slash. Leave out any fragment. The connector refuses a callback URL
with a `#`, even at the very end. Write a hash inside a query value as `%23`.
Use separate development credentials. Keep secrets on the
server. Give each provider its own callback and bind single-use state to the
browser. Discord, Google, GitHub, Microsoft and generic OpenID Connect use S256 PKCE.

**[Google](https://developers.google.com/identity/openid-connect/openid-connect).**
In Google Cloud create a Web application OAuth client and add the authorized
redirect URI. Supply the client ID and secret. The preset discovers endpoints
from `https://accounts.google.com` and requests `openid email profile`. Key on
`sub`. For Workspace restrictions check the validated `hd` claim against your
allowlist. The email suffix and a login hint cannot establish membership.
[Google warns](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
that even a verified third-party address outside Gmail and Workspace may have
changed hands. Require fresh proof before linking such an address.

**[GitHub](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app).**
Open Settings → Developer settings → OAuth Apps → New OAuth App. Register
up to 10 callback URLs. Use the ID and secret with the
[authorization code flow](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps).
Keep `read:user` and `user:email`. The subject is the user ID, independent of
login changes. The preset prefers the primary [email](https://docs.github.com/en/rest/users/emails),
then a verified address, then the first available one. Only the chosen entry’s
verification counts. A public profile fallback is unverified. Email can be absent.

GitHub user tokens can expire after eight hours, and new GitHub apps can’t turn
that off from January 5, 2027. The preset reads the profile once during the
callback, then discards the access and refresh tokens, so sign-in never needs to
refresh them. Your app’s session has its own lifetime and doesn’t end when
GitHub’s token does.

GitHub.com rejects callback URLs with a fragment from February 1, 2027. If yours
has one, register the URL without it, then change the URL your app sends.

**[Apple](https://developer.apple.com/help/account/configure-app-capabilities/configure-sign-in-with-apple-for-the-web/).**
Associate a Services ID (web client ID) with a primary App ID enabled for
Sign in with Apple. Register the domain and HTTPS return URL. Apple excludes
localhost, IP addresses and fragments. Keep the Team ID, Key ID and
[one-time download](https://developer.apple.com/help/account/keys/create-a-private-key/)
of the `.p8` key on the server. The connector needs a P-256 key in PKCS#8
PEM form. Use a separate signing configuration per Services ID. The [ES256 client secret](https://developer.apple.com/documentation/accountorganizationaldatasharing/creating-a-client-secret)
goes in the token request body and lasts at most six months.
With `name` or `email`, accept a size-limited form POST. Read code and state
from the body, preserve duplicates and use a `Secure; HttpOnly; SameSite=None`
transaction cookie. Keep state and nonce checks enabled. Apple uses no PKCE
in this preset. Check a supplied callback `iss` against `https://appleid.apple.com`.
Validate and save the [first authorization’s name](https://developer.apple.com/documentation/signinwithapple/configuring-your-webpage-for-sign-in-with-apple)
from `user` after the callback succeeds. Later ID tokens cannot recover it.
[Apple relay addresses](https://developer.apple.com/news/?id=1ptvdtcm) can end in
`@private.icloud.com` or `@privaterelay.appleid.com`. Use the profile’s verification flag. Users can stop
forwarding. [Register sending domains](https://developer.apple.com/help/account/configure-app-capabilities/configure-private-email-relay-service/)
and authenticate mail with SPF or DKIM.

**[Discord](https://docs.discord.com/developers/topics/oauth2).**
Register the OAuth2 redirect in the Developer Portal and supply the client ID
and secret. The preset uses fixed endpoints and [GET /users/@me](https://docs.discord.com/developers/resources/user)
with `identify` for the stable user ID and `email` for an optional address
and its `verified` flag. Display names can change.

Use `discord_provider` from version 0.10.1 or later. Pass the complete callback
to the flow, including `iss`. The preset requires [Discord’s exact issuer](https://docs.discord.com/developers/topics/oauth2#issuer-identification)
`https://discord.com` before it exchanges the code. It binds the code to the
attempt with S256 PKCE. Keep codes out of logs and referrers.

**[Generic OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html).**
Configure a trusted HTTPS issuer, distinct provider ID, client ID and the
secret for a confidential client. Request `openid` and add `profile email`
as needed. Pin the exact [discovery issuer](https://openid.net/specs/openid-connect-discovery-1_0.html)
and share the discovery cache when rebuilding connectors. Never take endpoints
from request data. Reject insecure endpoints and redirects. Check callback
[`iss`](https://www.rfc-editor.org/rfc/rfc9207.html) before exchange and require it
when advertised. Require a signed ID token (RS256 or ES256) and verify it
against the issuer’s keys. Keep issuer, audience, authorized party, nonce and
time checks enabled. The default clock tolerance is 120 seconds. Keep the
`at_hash` check when the claim is present. Require the same `sub` in UserInfo and the
ID token. Never transfer verification to an address from another source.

**How the client secret is sent.** `OAuth2Provider` puts the client ID and
secret in the token request body. For a provider that reads them only from an
HTTP Basic header, set
`.with_token_endpoint_auth_method(TokenEndpointAuthMethod::ClientSecretBasic)`.
`OidcProvider` starts from Basic and takes the same choice through
`OidcProviderOptions::with_token_endpoint_auth_method`, for a provider that
accepts only the body. The configuration is refused when the method has no
secret to send.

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

### Try two callbacks

Pass profiles only from trusted connectors. Allow automatic linking only when
you trust the issuer to verify ownership of this particular mailbox.
Assign each issuer a permanent, unique provider ID. Disable automatic linking
for other sources, even when they report a verified email. Ignore raw flags.

A positive ID selects an account.
On `None`, stop and ask the owner to sign in the existing way. Never start a
session or attach a method on that path. Finish required MFA before sign-in.

The example starts with verified account 1 and unverified account 2.
A Microsoft address matching account 1 cannot select it. Two first sign-ins
without an email share new account 3. When the same identity later supplies
account 1’s address, its existing link still wins.

One shared lock protects both the lookup and the write in this single-process example.
In production, commit account creation and identity insertion in one
transaction with unique keys for the provider and subject pair and for
nonempty email addresses. On a conflict roll back and retry the whole lookup.
Use your account store’s email comparison rules. Never use an unverified
address for recovery.

Replace the example’s `src/main.rs` and run `cargo run`.

```rust
use std::{collections::HashMap, sync::Mutex, thread};
use udibo_oauth2_identity::external::ExternalProfile;

#[derive(Default)]
struct Store {
    accounts: HashMap<String, (u64, bool)>,
    links: HashMap<(String, String), u64>,
    next_id: u64,
}

impl Store {
    fn resolve(&mut self, p: &ExternalProfile) -> Option<u64> {
        let key = (p.provider.clone(), p.subject.clone());
        if let Some(id) = self.links.get(&key) {
            return Some(*id);
        }
        let email = p.email.as_ref().filter(|s| !s.is_empty());
        let id = if let Some(&(id, verified)) = email.and_then(|e| self.accounts.get(e)) {
            if !p.email_verified || !verified {
                return None;
            }
            id
        } else {
            self.next_id += 1;
            if let Some(e) = email {
                self.accounts.insert(e.clone(), (self.next_id, p.email_verified));
            }
            self.next_id
        };
        self.links.insert(key, id);
        Some(id)
    }
}

fn main() {
    let store = Mutex::new(Store {
        accounts: HashMap::from([
            ("owner@example.org".into(), (1, true)),
            ("pending@example.org".into(), (2, false)),
        ]),
        next_id: 2,
        ..Store::default()
    });
    let resolve = |p: &ExternalProfile| store.lock().unwrap().resolve(p);
    let mut ms = ExternalProfile::default();
    ms.provider = "microsoft".into();
    ms.subject = "tenant:object".into();
    ms.email = Some("owner@example.org".into());
    ms.raw.insert("xms_edov".into(), true.into());
    ms.raw.insert("email_verified".into(), true.into());
    assert_eq!(resolve(&ms), None);
    let mut trusted = ms.clone();
    trusted.provider = "google".into();
    trusted.email_verified = true;
    trusted.email = Some("pending@example.org".into());
    assert_eq!(resolve(&trusted), None);
    trusted.email = ms.email.clone();
    assert_eq!(resolve(&trusted), Some(1));
    assert_eq!(resolve(&ms), None);
    let mut first = ms.clone();
    first.email = None;
    thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| assert_eq!(resolve(&first), Some(3)));
        }
    });
    assert_eq!(resolve(&ms), Some(3));
    ms.subject = "other".into();
    assert_eq!(resolve(&ms), None);
}
```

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
