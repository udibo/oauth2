# Host an authorization server

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

Run your own OAuth 2.0 and OpenID Connect authorization server inside your
axum app, when you want to own sign-in, consent and user data and issue tokens
to your own pages, your API and other clients.

If you only need users to sign in, a hosted provider such as Udibo saves you
running and patching this server; see [Sign users in](add-sign-in.md). The
two paths share the BFF and resource server, so you can move between them.

```toml
[dependencies]
udibo-oauth2 = { version = "0.11", features = ["authorization"] }
udibo-oauth2-axum = { version = "0.11", features = ["authorization"] }
```

Before mounting the Axum routes, [check the issuer metadata](../../README.md#test-a-rust-oauth2-server-in-20-lines)
and confirm the URLs for tokens and public keys.

## The pieces

| Piece                               | What it does                                                                              |
| ----------------------------------- | ----------------------------------------------------------------------------------------- |
| `OAuth2Types`                       | Names your client and user types                                                          |
| Stores (`ClientService`, `TokenStore`, `AuthorizationCodeService`, ...) | Persist clients, tokens and codes; you implement them over your database |
| `TokenPolicy`, `TokenGenerator`     | Decide scope and lifetimes, and mint token values; `DefaultTokenPolicy` and `OpaqueTokenGenerator` fit most apps |
| A context (`ServerContext` and friends) | Hands the server those stores for each request                                         |
| Grants                              | Which grant types the token endpoint accepts                                              |
| `AuthenticateUser` hook             | Signs the user in for `/authorize`, with your sign-in pages                               |
| `AuthorizationRoutes`               | Mounts every endpoint on an axum router                                                   |

Each grant names the capabilities it needs in its bounds. The authorization
code grant needs an `AuthorizationCodeContext` and a token store that can
redeem codes; the refresh token grant needs a `RefreshTokenStore`. A context
that lacks one fails to compile instead of failing a request.

## A context over your stores

Keep each store behind a trait object, so development can use the in-memory
stores from `udibo-oauth2-testing` and production your own. One small trait
gathers the token store capabilities your grants need.

```rust
use std::borrow::Cow;
use std::sync::Arc;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::authorization::{AuthorizationCodeContext, ServerContext};
use udibo_oauth2::models::{Client, User};
use udibo_oauth2::services::{
    AuthorizationCodeService, AuthorizationCodeTokenStore, ClientService, RefreshTokenStore,
    ResourceContext, TokenGenerator, TokenPolicy,
};

#[derive(Clone, Debug)]
pub struct AppClient {
    pub id: String,
}

impl Client for AppClient {
    fn id(&self) -> &str {
        &self.id
    }
}

#[derive(Clone, Debug)]
pub struct AppUser {
    pub id: String,
}

impl User for AppUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }
}

#[derive(Clone, Debug)]
pub struct App;

impl OAuth2Types for App {
    type Client = AppClient;
    type User = AppUser;
}

/// The token store capabilities this server's grants need.
pub trait AppTokenStore: AuthorizationCodeTokenStore<App> + RefreshTokenStore<App> {}
impl<S: AuthorizationCodeTokenStore<App> + RefreshTokenStore<App>> AppTokenStore for S {}

pub struct AppContext {
    pub issuer: String,
    pub clients: Arc<dyn ClientService<App>>,
    pub tokens: Arc<dyn AppTokenStore>,
    pub codes: Arc<dyn AuthorizationCodeService<App>>,
    pub policy: Arc<dyn TokenPolicy<App>>,
    pub generator: Arc<dyn TokenGenerator<App>>,
}

impl ResourceContext<App> for AppContext {
    type TokenReader = dyn AppTokenStore;

    fn token_reader(&self) -> &Self::TokenReader {
        &*self.tokens
    }
}

impl ServerContext<App> for AppContext {
    type TokenStore = dyn AppTokenStore;

    fn issuer(&self) -> Option<&str> {
        Some(&self.issuer)
    }

    fn client_service(&self) -> &dyn ClientService<App> {
        &*self.clients
    }

    fn token_store(&self) -> &Self::TokenStore {
        &*self.tokens
    }

    fn token_policy(&self) -> &dyn TokenPolicy<App> {
        &*self.policy
    }

    fn token_generator(&self) -> &dyn TokenGenerator<App> {
        &*self.generator
    }
}

impl AuthorizationCodeContext<App> for AppContext {
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<App> {
        &*self.codes
    }
}
```

Because the context implements `ResourceContext`, the same type also backs a
`ResourceServer` that checks the tokens this server issues without
introspection.

Implement each store over your database, and check it with the matching
contract suite from `udibo-oauth2-testing` (see
[Test your integration](testing.md)); the suites cover the races and edge
cases a store must get right, such as a code redeemed twice at once.

## Sign users in for `/authorize`

The server does not render pages. When a browser reaches `/authorize`, it
calls your `AuthenticateUser` hook with the request. Answer
`Authentication::Authenticated` for a signed-in user, or
`Authentication::Respond` with your sign-in page or a redirect to it, carrying
the authorize URL to come back to. Your sign-in page must check that
`return_to` is a local path before it redirects there:
`udibo_oauth2::url::safe_return_to` does that.

```rust
# use std::borrow::Cow;
# use udibo_oauth2::OAuth2Types;
# use udibo_oauth2::models::{Client, User};
# #[derive(Clone, Debug)] pub struct AppClient { pub id: String }
# impl Client for AppClient { fn id(&self) -> &str { &self.id } }
# #[derive(Clone, Debug)] pub struct AppUser { pub id: String }
# impl User for AppUser { fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.id) } }
# #[derive(Clone, Debug)] pub struct App;
# impl OAuth2Types for App { type Client = AppClient; type User = AppUser; }
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizeAuthentication,
};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::services::async_trait;
use udibo_oauth2::{Request, Response};

/// Looks up the user your sign-in page signed in, from your session cookie.
async fn signed_in_user(request: &Request) -> Option<AppUser> {
    # let _ = request;
    None
}

struct SignIn;

#[async_trait]
impl<C: Send + Sync> AuthenticateUser<App, C> for SignIn {
    async fn authenticate(
        &self,
        request: &Request,
        _context: &C,
        _authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Authentication<App>, ServiceError> {
        if let Some(user) = signed_in_user(request).await {
            return Ok(Authentication::Authenticated(Authenticated::new(user)));
        }
        let back = request.uri().path_and_query().map_or("/", |target| target.as_str());
        let back: String = url::form_urlencoded::byte_serialize(back.as_bytes()).collect();
        let location = format!("/login?return_to={back}");
        let mut response = Response::new(Default::default());
        *response.status_mut() = http::StatusCode::FOUND;
        response.headers_mut().insert(http::header::LOCATION, location.parse()?);
        Ok(Authentication::Respond(response))
    }
}
```

`AuthorizeAuthentication` carries what the request asks of the sign-in, such
as `prompt=login` and `max_age`. Set `reauthenticated` and
`authentication_context` on `Authenticated` when the user signed in for this
request; the server checks them before it issues a code. Set `actor` (an
RFC 8693 `ActorClaim`) when someone acts as the user, such as a support
person: the access token names it in `act` and no refresh token is issued.
Your code store must keep `AuthorizationCode::actor`, and the contract
fixture's `supports_actor` checks it. The ID token and UserInfo name the actor
in `act` (the server sets it, replacing any `act` from `user_claims`), and
`offline_access` is dropped from the granted scope. At the authorization
endpoint the library saves only the code; the consent hook sees the actor in
`AuthorizeAuthentication::actor`, and a consent given then is the actor's, so
never remember it as the user's. Refuse device approvals and credential
changes in your own routes while someone acts as a user, and report the
acting person's sign-in in `authentication_context`. The
`udibo-oauth2-identity` crate supplies the sign-in itself: see
[Add login over your database](add-login.md), then [MFA](add-mfa.md),
[passkeys](add-passkeys.md), [passwordless sign-in](passwordless.md),
[external sign-in](social-sign-in.md) and
[password migration](migrate-passwords.md).

A consent step is a second hook, `HandleConsent`. Leave it out for your own
first-party clients; add it before third-party clients can ask for access.

## Build and mount the server

Turn on the grants you use and mount the routes. `AuthorizationRoutes`
serves `/authorize`, `/token`, `/revoke`, `/introspect`, the metadata
documents and, with signing keys, `/userinfo` and `/jwks`.

```rust
# use std::borrow::Cow;
# use std::sync::Arc;
# use udibo_oauth2::OAuth2Types;
# use udibo_oauth2::authorization::{AuthenticateUser, AuthorizationCodeContext, ServerContext};
# use udibo_oauth2::models::{Client, User};
# use udibo_oauth2::services::{AuthorizationCodeTokenStore, RefreshTokenStore, Resolver};
use udibo_oauth2::authorization::AuthorizationServer;
use udibo_oauth2::authorization::grants::{AuthorizationCodeGrant, RefreshTokenGrant};
use udibo_oauth2::services::StaticResolver;
use udibo_oauth2_axum::authorization::AuthorizationRoutes;

fn oauth2<T, C>(
    context: C,
    sign_in: impl AuthenticateUser<T, Arc<C>> + 'static,
) -> Result<axum::Router, udibo_oauth2::error::OAuth2Error>
where
    T: OAuth2Types,
    C: AuthorizationCodeContext<T> + Send + Sync + 'static,
    C::TokenStore: AuthorizationCodeTokenStore<T> + RefreshTokenStore<T>,
{
    let server = AuthorizationServer::builder(StaticResolver::new(context))
        .authorization_code(AuthorizationCodeGrant::new().with_refresh_token(true))
        .refresh_token(RefreshTokenGrant::new())
        .build()?;
    let routes = AuthorizationRoutes::new(Arc::new(server)).with_authorize(sign_in, None);
    Ok(routes.router())
}
```

The router serves each endpoint at the issuer's origin: `/authorize`,
`/token`, `/.well-known/openid-configuration` and so on, which is where the
metadata documents say they are. To mount them elsewhere, such as under
`/oauth2`, return the matching URLs from the context's `endpoints`, and keep
the metadata documents at the issuer's root. [Test a custom Axum token
route](axum.md) against the URL that discovery returns.

The client credentials, device authorization (RFC 8628),
password and token exchange (RFC 8693) grants turn on the same way.

## Turn on OpenID Connect

Give the server signing keys and it issues ID tokens, serves UserInfo and
publishes its JWKS. Generate a key with the CLI, keep it in your secret
manager, and load it at startup:

```sh
udibo-oauth2 oidc keygen > signing-key.json
```

```rust
# fn keys() -> Result<(), Box<dyn std::error::Error>> {
use std::sync::Arc;

use udibo_oauth2::authorization::signing_keys::{SigningKey, StaticSigningKeyProvider};

let jwk = serde_json::from_str(&std::env::var("OIDC_SIGNING_KEY")?)?;
let keys = Arc::new(StaticSigningKeyProvider::new([SigningKey::from_jwk(&jwk)?])?);
// AuthorizationServer::builder(..).signing_keys(keys).require_oidc()
# let _ = keys;
# Ok(())
# }
```

`udibo-oauth2 oidc rotate` replaces the key and keeps the old one published
until the tokens it signed expire; `RotatingSigningKeyProvider` serves both.
`user_claims` adds profile claims to ID tokens and UserInfo; keep it free of
side effects, because the token endpoint calls it before the token is saved.
To issue JWT access tokens (RFC 9068) instead of opaque ones, use
`JwtTokenGenerator` as the context's token generator.

A grant of your own (`AuthorizationServerBuilder::grant`) should call
`request.prepare_response(&token).await?` after it builds the token and
before the store call that saves it. The server builds the ID token there,
so a failure saves nothing; a grant that skips the call gets its ID token
built after the save, when a failure leaves the token saved but unanswered.

## Before you deploy

- Replace every in-memory store with one over a shared database, and run its
  contract suite in your tests.
- Serve over HTTPS, and register exact redirect URIs for each client.
- Keep PKCE required and confidential clients' secrets on servers.
- Rotate signing keys on a schedule with `oidc rotate`.

## See it run

The [`app-with-own-auth` example](../../examples/app-with-own-auth/) is a full
server: sign-in, sign-up, password reset, email verification, consent, the
device flow, a per-user scope cap in its token policy, a BFF for its own page
and a resource server over the same token store. Its `server.rs` holds the
context and stores.

## Bind a code to a DPoP key

With DPoP enabled, send one `dpop_jkt` alongside PKCE at `/authorize`.
Use the unpadded base64url SHA-256 JWK thumbprint of the public key.
Malformed or repeated values give `invalid_request`. Sign the token request's
DPoP proof with the same key. A missing proof or a different key gives
`invalid_grant`. Sending the parameter to the token endpoint has no effect.

Persist `AuthorizationCode::dpop_jkt` through save and lookup. The grant
verifies both before returning the code. Implement
`AuthorizationCodeFixture::supports_dpop_jkt` to return `true` in the store
contract suite.
