# Protect an API

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

A resource server accepts access tokens and answers only the requests they
allow. This guide builds an axum API that checks tokens from your issuer,
requires a scope per route, and reads who called. The same server works
without axum through `ResourceServer::authenticate`.

You need the issuer's URL and the audience your API's tokens carry. With
Udibo, the issuer is your tenant's issuer and the audience is the API's
identifier; with your own authorization server, they are what you configured
there.

```toml
[dependencies]
udibo-oauth2 = { version = "0.11", features = ["resource", "reqwest"] }
udibo-oauth2-axum = { version = "0.11", features = ["resource"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
serde_json = "1"
http = "1"
url = "2"
```

## Name your client and user types

Every server is generic over one `OAuth2Types` type naming your client and
user. A resource server only needs what it reads from the token.

```rust
use std::borrow::Cow;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::models::{Client, User};

#[derive(Clone, Debug)]
pub struct ApiClient {
    pub id: String,
}

impl Client for ApiClient {
    fn id(&self) -> &str {
        &self.id
    }
}

#[derive(Clone, Debug)]
pub struct ApiUser {
    pub id: String,
}

impl User for ApiUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }
}

#[derive(Clone, Debug)]
pub struct Api;

impl OAuth2Types for Api {
    type Client = ApiClient;
    type User = ApiUser;
}
```

## Check JWT access tokens

`JwksTokenReader` verifies JWT access tokens (RFC 9068) against the issuer's
published keys, and a `JwtAccessTokenMapper` turns the verified claims into
your types. The reader fetches the issuer's metadata and keys over
`ReqwestHttpClient`, which refuses private network addresses unless you allow
them.

The resource server reads tokens through a context, resolved per request. An
API with one issuer uses `StaticResolver`, which hands every request the same
context.

```rust,no_run
# use std::borrow::Cow;
# use udibo_oauth2::OAuth2Types;
# use udibo_oauth2::models::{Client, User};
# #[derive(Clone, Debug)] pub struct ApiClient { pub id: String }
# impl Client for ApiClient { fn id(&self) -> &str { &self.id } }
# #[derive(Clone, Debug)] pub struct ApiUser { pub id: String }
# impl User for ApiUser { fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.id) } }
# #[derive(Clone, Debug)] pub struct Api;
# impl OAuth2Types for Api { type Client = ApiClient; type User = ApiUser; }
use std::sync::Arc;

use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::resource::{
    JwksTokenReader, JwtAccessTokenClaims, JwtAccessTokenMapper, ResourceServer,
};
use udibo_oauth2::services::{ResourceContext, StaticResolver, TokenReader, async_trait};
use udibo_oauth2::transport::ReqwestHttpClient;
use udibo_oauth2_axum::resource::{Protect, Protected};

struct Claims;

#[async_trait]
impl JwtAccessTokenMapper<Api> for Claims {
    async fn client(&self, claims: &JwtAccessTokenClaims) -> Result<ApiClient, ServiceError> {
        Ok(ApiClient { id: claims.client_id.clone() })
    }

    async fn user(&self, claims: &JwtAccessTokenClaims) -> Result<Option<ApiUser>, ServiceError> {
        // A client-credentials token names the client as its subject.
        Ok((claims.sub != claims.client_id).then(|| ApiUser { id: claims.sub.clone() }))
    }
}

struct Tokens(Arc<dyn TokenReader<Api>>);

impl ResourceContext<Api> for Tokens {
    type TokenReader = dyn TokenReader<Api>;

    fn token_reader(&self) -> &Self::TokenReader {
        &*self.0
    }
}

async fn me(Protected(token): Protected<Api>) -> Json<Value> {
    Json(json!({
        "client": token.client().id,
        "user": token.user().map(|user| user.id.clone()),
        "scope": token.scope().map(ToString::to_string),
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reader = JwksTokenReader::new(
        "https://auth.example.com",
        ["https://api.example.com"],
        Claims,
        ReqwestHttpClient::new()?,
    )?;
    let server = Arc::new(
        ResourceServer::new(StaticResolver::new(Tokens(Arc::new(reader))))
            .with_realm("Example API")?,
    );
    let app = Router::new()
        .route("/api/me", get(me))
        .layer(Protect::new(server).with_scope("profile".parse()?));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

`Protect` answers a request with no token, or an unknown or expired one,
with `401` and a `WWW-Authenticate` challenge (RFC 6750), and a token
without the layer's scope with `403 insufficient_scope`. A handler reads the
accepted token with the `Protected<Api>` extractor.

## Test a JWT issuer and audience offline

A valid signature alone cannot tell you whether this API should accept
a token. Check the [issuer](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.8)
and [audience](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.9).
This test signs one access token for the reports API. Each reader checks
that same token against the same public keys. Only the expected issuer
or audience changes.

Run `cargo new api-trust` and put these dependencies in
`api-trust/Cargo.toml`, replacing the existing `[dependencies]` section.

```toml
[dependencies]
udibo-oauth2 = { version = "0.11", features = ["resource"] }
udibo-oauth2-testing = { version = "0.11", features = ["tenant"] }
tokio = { version = "1", features = ["macros", "rt"] }
```

Replace `api-trust/src/main.rs` with this program. `FakeTenant` issues
the token and serves its keys in memory. The explicit key set URL keeps
discovery out of the test.

```rust
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::resource::{JwksTokenReader, JwtAccessTokenClaims, JwtAccessTokenMapper};
use udibo_oauth2::services::{TokenReader, async_trait};
use udibo_oauth2_testing::tenant::{
    FakeTenant, FakeTenantClient, FakeTenantOptions, FakeTenantTokenRequest, FakeTenantTypes,
    FakeTenantUser,
};

struct MapClaims;

#[async_trait]
impl JwtAccessTokenMapper<FakeTenantTypes> for MapClaims {
    async fn client(
        &self,
        claims: &JwtAccessTokenClaims,
    ) -> Result<FakeTenantClient, ServiceError> {
        Ok(FakeTenantClient::new(&claims.client_id))
    }

    async fn user(
        &self,
        _claims: &JwtAccessTokenClaims,
    ) -> Result<Option<FakeTenantUser>, ServiceError> {
        Ok(None)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = "https://login.example";
    let reports = "https://reports.example";
    let tenant = FakeTenant::new(FakeTenantOptions::new(issuer))?;
    tenant.add_client(FakeTenantClient::new("web").with_jwt_access_tokens(Some(reports.into())))?;
    tenant.add_user(FakeTenantUser::new("42", "ada"))?;
    let token = tenant
        .issue_access_token(FakeTenantTokenRequest::new("web", "42"))
        .await?;

    for (expected_issuer, audience, accept) in [
        ("https://other.example", reports, false),
        (issuer, "https://billing.example", false),
        (issuer, reports, true),
    ] {
        let reader = JwksTokenReader::<FakeTenantTypes, _, _>::new(
            expected_issuer,
            [audience],
            MapClaims,
            tenant.clone(),
        )?
        .with_jwks_uri("https://login.example/api/oauth2/jwks".parse()?);
        let accepted = reader.get_token(&token).await?.is_some();
        assert_eq!(accepted, accept);
        println!("{accepted}");
    }
    Ok(())
}
```

Run `cargo run` in `api-trust`. The three lines should read `false`,
`false`, then `true`. The first reader expects a different issuer.
The second expects a token for billing. The third matches both claims.
Each mismatch returns `Ok(None)`. A failure to fetch the initial key set
returns an error instead.

In your app, configure trusted issuers and their keys together. The
[resource server traits](../extension-points.md) let you map verified
claims to application records. This test maps only the client. It skips
user lookup and makes no decision about access to a particular report.

## Check opaque tokens by introspection

When the issuer hands out opaque access tokens, or you want revocation to
take effect at once, ask the issuer about each token (RFC 7662) with
`IntrospectionTokenReader`. Your API authenticates to the introspection
endpoint as a client of its own, and an `IntrospectionMapper` turns the answer
into your types. Swap it in for the JWKS reader above; the rest stays the same.

```rust
# use std::borrow::Cow;
# use udibo_oauth2::OAuth2Types;
# use udibo_oauth2::models::{Client, User};
# #[derive(Clone, Debug)] pub struct ApiClient { pub id: String }
# impl Client for ApiClient { fn id(&self) -> &str { &self.id } }
# #[derive(Clone, Debug)] pub struct ApiUser { pub id: String }
# impl User for ApiUser { fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.id) } }
# #[derive(Clone, Debug)] pub struct Api;
# impl OAuth2Types for Api { type Client = ApiClient; type User = ApiUser; }
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::IntrospectionResponse;
use udibo_oauth2::resource::{IntrospectionMapper, IntrospectionTokenReader};
use udibo_oauth2::services::async_trait;
use udibo_oauth2::transport::ReqwestHttpClient;
use url::Url;

struct Introspected;

#[async_trait]
impl IntrospectionMapper<Api> for Introspected {
    async fn client(&self, response: &IntrospectionResponse) -> Result<ApiClient, ServiceError> {
        Ok(ApiClient { id: response.client_id.clone().unwrap_or_default() })
    }

    async fn user(
        &self,
        response: &IntrospectionResponse,
    ) -> Result<Option<ApiUser>, ServiceError> {
        Ok(response.sub.clone().map(|id| ApiUser { id }))
    }
}

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let reader: IntrospectionTokenReader<Api, _, _> = IntrospectionTokenReader::new(
    Url::parse("https://auth.example.com/oauth2/introspect")?,
    "my-api",
    std::env::var("INTROSPECTION_SECRET").unwrap_or_default(),
    Introspected,
    ReqwestHttpClient::new()?,
);
# let _ = reader;
# Ok(())
# }
```

The reader asks on every request, so a revoked token stops working at once. If
the issuer's load matters, `with_cache_ttl(Duration::from_secs(30))?` reuses an active answer for up to the
time you set, at most five minutes and never past the token's `exp`. For that
long, a token that was revoked, or whose user lost a permission, still works.

`CombinedTokenReader` tries a JWT reader first and
falls back to introspection for tokens that are not JWTs.

## Require more on some routes

Put `Protect` around the whole API for authentication and the scope every
route needs, and add `Require` to routes that need more: another scope, or
roles, permissions or an organization from the token's authorization claims.
`Require` reuses what `Protect` accepted instead of reading the token again.

```rust
# use std::sync::Arc;
# use axum::Router;
# use axum::routing::{get, post};
# use udibo_oauth2::OAuth2Types;
# use udibo_oauth2::resource::ResourceServer;
# use udibo_oauth2::services::{ResourceContext, Resolver};
use udibo_oauth2_axum::resource::{Protect, Require};

fn api<T, R>(server: Arc<ResourceServer<T, R>>) -> Result<Router, udibo_oauth2::error::OAuth2Error>
where
    T: OAuth2Types,
    R: Resolver<T> + Send + Sync + 'static,
    R::Context: ResourceContext<T> + Send + Sync,
{
    Ok(Router::new()
        .route("/items", get(|| async { "items" }))
        .route(
            "/items/new",
            post(|| async { "created" }).layer(Require::scope(server.clone(), "write".parse()?)),
        )
        .layer(Protect::new(server)))
}
```

A token's scope says what the user let the client do; it does not say the
user owns a given record. Check ownership in your handler.

## Without axum

`ResourceServer` works on `http::Request<Bytes>` and returns
`http::Response<Bytes>`, so any framework can use it. `authenticate` reads the
token from the `Authorization` header or a form body and checks an optional
scope; `error_response` turns a refusal into its `401` or `403` answer with
the challenge.

```rust
# use std::sync::Arc;
# use udibo_oauth2::OAuth2Types;
# use udibo_oauth2::resource::ResourceServer;
# use udibo_oauth2::services::{ResourceContext, Resolver};
use udibo_oauth2::models::Client as _;
use udibo_oauth2::scope::Scope;
use udibo_oauth2::{Request, Response};

async fn handle<T, R>(server: &ResourceServer<T, R>, request: Request) -> Response
where
    T: OAuth2Types,
    R: Resolver<T>,
    R::Context: ResourceContext<T>,
{
    let required: Scope = "profile".parse().unwrap_or_default();
    match server.authenticate(&request, Some(&required)).await {
        Ok(token) => http::Response::new(format!("hello {}", token.client().id()).into()),
        Err(error) => server.error_response(&error),
    }
}
```

## Check MCP access tokens in Rust with Axum

Mount `Protect` on the remote MCP route and leave its resource metadata
public. Configure `JwksTokenReader` with a trusted issuer and the full
endpoint URL as the expected audience. A JWT for `https://notes.example.com`
alone must fail at `https://notes.example.com/mcp`.

Your application publishes the [resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1)
and adds its URL to the Bearer challenge. For `/mcp`, put the document
at `/.well-known/oauth-protected-resource/mcp`. The `resource` field
identifies the endpoint, including its path.

[Run the Axum router in memory](testing.md#test-an-mcp-route-with-oauth-in-rust)
to see which requests reach a protected handler. Use the verified caller
to check permission for each tool and organization before you perform
any work.

## Test it

Build the server over a `TokenReader` of your own in tests, so no issuer is
needed, and call the router in-process. The
[`api-service` example](../../examples/api-service/) does this for every
route, and adds one test through real introspection against a local endpoint.

## When the API is a separate service

A browser app should not hold access tokens. Its backend-for-frontend keeps
them and either checks them in-process with the routes above or forwards calls
to a separate API with the session's token attached. See
[Sign users in](add-sign-in.md) and the
[`app-with-external-auth` example](../../examples/app-with-external-auth/),
which does both.

## Also see

- [`api-service` example](../../examples/api-service/): this guide's
  introspection setup as a runnable service.
- DPoP-bound tokens: `ResourceServer::with_dpop`. Without it a bound token
  sent as `Bearer` is refused; `with_accept_bound_tokens_as_bearer(true)`
  turns that off for an API that cannot check proofs yet.
- Answering errors as Problem Details (RFC 9457):
  `ResourceServer::with_error_format`.
