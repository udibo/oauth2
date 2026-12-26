# Test your integration

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

`udibo-oauth2-testing` holds what your tests need: in-memory stores, a real
authorization server reachable in-process, a clock you move by hand, BFF
session fixtures, and the contract suites your own stores must pass. Add it as
a dev-dependency:

```toml
[dev-dependencies]
udibo-oauth2-testing = { version = "0.10", features = ["bff", "tenant"] }
udibo-oauth2 = { version = "0.10", features = ["authorization", "bff", "resource"] }
udibo-oauth2-axum = { version = "0.10", features = ["resource"] }
axum = "0.8"
http = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
tower = { version = "0.5", features = ["util"] }
```

| Feature    | Adds                                                              |
| ---------- | ----------------------------------------------------------------- |
| (none)     | In-memory stores, `MemoryAuthorizationServer`, `ManualClock`, the server-side contract suites |
| `client`   | Contract suites for the client's token and sign-in storage        |
| `bff`      | `create_test_session` and the BFF session store suite             |
| `identity` | Contract suites for the `udibo-oauth2-identity` stores            |
| `tenant`   | `FakeTenant`, a stand-in for a Udibo Identity tenant              |

## Test protected routes without an issuer

Build your resource server over a `TokenReader` that answers from a map, and
call the router in-process. Your routes, scope gates and error answers run as
in production; only the token lookup is replaced.

```rust
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::routing::get;
use http::StatusCode;
use tower::ServiceExt as _;
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::{Client, Token, User};
use udibo_oauth2::resource::ResourceServer;
use udibo_oauth2::services::{ResourceContext, StaticResolver, TokenReader, async_trait};
use udibo_oauth2_axum::resource::Protect;

#[derive(Clone, Debug)]
struct ApiClient(String);
impl Client for ApiClient {
    fn id(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Debug)]
struct ApiUser(String);
impl User for ApiUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }
}
#[derive(Clone, Debug)]
struct Api;
impl OAuth2Types for Api {
    type Client = ApiClient;
    type User = ApiUser;
}

struct Stub(HashMap<&'static str, Token<Api>>);

#[async_trait]
impl TokenReader<Api> for Stub {
    async fn get_token(&self, value: &str) -> Result<Option<Token<Api>>, ServiceError> {
        Ok(self.0.get(value).cloned())
    }
}

struct Tokens(Stub);
impl ResourceContext<Api> for Tokens {
    type TokenReader = Stub;
    fn token_reader(&self) -> &Stub {
        &self.0
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut token = Token::new("read-token", ApiClient("spa".into()));
    token.scope = Some("read".parse()?);
    let server = Arc::new(ResourceServer::new(StaticResolver::new(Tokens(Stub(
        HashMap::from([("read-token", token)]),
    )))));
    let app = Router::new()
        .route("/admin", get(|| async { "admin" }))
        .layer(Protect::new(server).with_scope("admin".parse()?));

    let request = http::Request::get("/admin")
        .header("host", "localhost")
        .header("authorization", "Bearer read-token")
        .body(Body::empty())?;
    let response = app.oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    Ok(())
}
```

The map tests the route's scope check. To test the token reader too,
[check a JWT against the wrong issuer and audience](protect-an-api.md#test-a-jwt-issuer-and-audience-offline)
using the same signing keys for each case.

## Test an MCP route with OAuth in Rust

This [Axum resource server](protect-an-api.md#check-mcp-access-tokens-in-rust-with-axum)
checks HTTP access before a remote MCP server handles a message.
`Router::oneshot` runs the routes in process. The issuer signs test
tokens and serves its public keys in memory. No listener, MCP SDK or
provider account is needed.

The example requires a custom `notes:read` scope. The handler also checks
who can read the note. Only user `42` can. A public GET for metadata
must succeed without either check.

Run `cargo new mcp-check`. Replace the dependencies section in
`mcp-check/Cargo.toml` with this one.

```toml
[dependencies]
udibo-oauth2 = { version = "0.10", features = ["resource"] }
udibo-oauth2-axum = { version = "0.10", features = ["resource"] }
udibo-oauth2-testing = { version = "0.10", features = ["tenant"] }
axum = { version = "0.8", default-features = false, features = ["json", "original-uri"] }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt"] }
tower = { version = "0.5", features = ["util"] }
```

Save this as `mcp-check/src/main.rs`.

```rust
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::header::{CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::resource::{
    JwksTokenReader, JwtAccessTokenClaims, JwtAccessTokenMapper, ResourceServer,
};
use udibo_oauth2::services::{ResourceContext, StaticResolver, TokenReader, async_trait};
use udibo_oauth2_axum::resource::{Protect, Protected};
use udibo_oauth2_testing::tenant::{
    FakeTenant, FakeTenantClient, FakeTenantOptions, FakeTenantTokenRequest, FakeTenantTypes,
    FakeTenantUser,
};

const ISSUER: &str = "https://identity.example.com";
const RESOURCE: &str = "https://notes.example.com/mcp";
const METADATA: &str = "https://notes.example.com/.well-known/oauth-protected-resource/mcp";
const READ: &str = "notes:read";

struct Claims;

#[async_trait]
impl JwtAccessTokenMapper<FakeTenantTypes> for Claims {
    async fn client(&self, c: &JwtAccessTokenClaims) -> Result<FakeTenantClient, ServiceError> {
        Ok(FakeTenantClient::new(&c.client_id))
    }

    async fn user(&self, c: &JwtAccessTokenClaims) -> Result<Option<FakeTenantUser>, ServiceError> {
        Ok((c.sub != c.client_id).then(|| FakeTenantUser::new(&c.sub, &c.sub)))
    }
}

struct Tokens(Arc<dyn TokenReader<FakeTenantTypes>>);

impl ResourceContext<FakeTenantTypes> for Tokens {
    type TokenReader = dyn TokenReader<FakeTenantTypes>;

    fn token_reader(&self) -> &Self::TokenReader {
        &*self.0
    }
}

async fn metadata() -> Json<Value> {
    Json(json!({
        "resource": RESOURCE, "authorization_servers": [ISSUER],
        "scopes_supported": [READ], "bearer_methods_supported": ["header"]
    }))
}

async fn boundary(request: Request, next: Next) -> Response {
    if request.headers().get_all(CONTENT_TYPE).iter().count() != 1
        || request.headers().get(CONTENT_TYPE).is_none_or(|v| v != "application/json") {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let mut response = next.run(request).await;
    if let Some(value) = response.headers().get(WWW_AUTHENTICATE) {
        let Ok(bearer) = value.to_str() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let mut challenge = format!(r#"{bearer}, resource_metadata="{METADATA}""#);
        if response.status() == StatusCode::UNAUTHORIZED {
            challenge.push_str(&format!(r#", scope="{READ}""#));
        }
        let Ok(header) = HeaderValue::try_from(challenge) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        response.headers_mut().insert(WWW_AUTHENTICATE, header);
    }
    response
}

async fn read_note(Protected(token): Protected<FakeTenantTypes>) -> StatusCode {
    match token.user() {
        Some(user) if user.id == "42" => StatusCode::NO_CONTENT,
        _ => StatusCode::FORBIDDEN,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tenant = FakeTenant::new(FakeTenantOptions::new(ISSUER))?;
    tenant.add_user(FakeTenantUser::new("42", "ada"))?;
    tenant.add_user(FakeTenantUser::new("43", "ben"))?;
    let reader = JwksTokenReader::new(ISSUER, [RESOURCE], Claims, tenant.clone())?
        .with_jwks_uri("https://identity.example.com/api/oauth2/jwks".parse()?);
    let api = Arc::new(ResourceServer::new(StaticResolver::new(Tokens(Arc::new(reader)))));
    let app = Router::new()
        .route("/mcp", post(read_note))
        .layer(Protect::new(api).with_scope(READ.parse()?))
        .layer(from_fn(boundary))
        .route("/.well-known/oauth-protected-resource/mcp", get(metadata));

    let get = axum::http::Request::get(METADATA).header("host", "notes.example.com").body(Body::empty())?;
    let reply = app.clone().oneshot(get).await?;
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.headers().get(CONTENT_TYPE).ok_or("missing content type")?, "application/json");
    let doc: Value = serde_json::from_slice(&to_bytes(reply.into_body(), 4096).await?)?;
    assert_eq!(doc["resource"], RESOURCE);
    assert_eq!(doc["authorization_servers"], json!([ISSUER]));
    assert_eq!(doc["scopes_supported"], json!([READ]));
    assert_eq!(doc["bearer_methods_supported"], json!(["header"]));

    let form = axum::http::Request::post(RESOURCE)
        .header("host", "notes.example.com")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::empty())?;
    assert_eq!(app.clone().oneshot(form).await?.status(), 415);

    for (client, audience, scope, user, expected) in [
        ("", RESOURCE, READ, "42", 401),
        ("root", "https://notes.example.com", READ, "42", 401),
        ("writer", RESOURCE, "notes:write", "42", 403),
        ("other", RESOURCE, READ, "43", 403),
        ("reader", RESOURCE, READ, "42", 204),
    ] {
        let mut post = axum::http::Request::post(RESOURCE)
            .header("host", "notes.example.com")
            .header(CONTENT_TYPE, "application/json");
        if !client.is_empty() {
            tenant.add_client(
                FakeTenantClient::new(client).with_jwt_access_tokens(Some(audience.into())),
            )?;
            let grant = FakeTenantTokenRequest::new(client, user).with_scope(scope);
            let token = tenant.issue_access_token(grant).await?;
            post = post.header("authorization", format!("Bearer {token}"));
        }
        let response = app.clone().oneshot(post.body(Body::from("{}"))?).await?;
        assert_eq!(response.status(), expected);
        if expected == 401 || client == "writer" {
            let h = response.headers().get(WWW_AUTHENTICATE).ok_or("missing challenge")?.to_str()?;
            assert!(h.starts_with("Bearer "));
            assert!(h.contains(&format!(r#"resource_metadata="{METADATA}""#)));
            assert!(h.contains(r#"scope="notes:read""#));
            match client {
                "root" => assert!(h.contains(r#"error="invalid_token""#)),
                "writer" => assert!(h.contains(r#"error="insufficient_scope""#)),
                _ => assert!(!h.contains("error=")),
            }
        } else {
            assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
        }
        println!("{expected}");
    }
    Ok(())
}
```

Run `cargo run` from `mcp-check`. Two checks run before the first
line of output. The metadata document names the resource, the trusted
issuer and the required scope. The route refuses a form with `415`. The
test accepts only one Content-Type header with the exact value
`application/json`.

| POST to the endpoint | Printed status | What happened |
| --- | --- | --- |
| No token | 401 | The challenge supplies the metadata URL and required scope. |
| Audience omits `/mcp` | 401 | The reader rejects the token and the challenge reports `invalid_token`. |
| Only `notes:write` | 403 | The challenge reports `insufficient_scope` and asks for `notes:read`. |
| User `43` with `notes:read` | 403 | The handler refuses access to the note. |
| User `42` with `notes:read` | 204 | The handler allows access. |

The outer layer assumes the single Bearer challenge produced by this
test. If your server sends other challenges, preserve them and check
which parameters are present before adding a scope or metadata URL.

In a real application, resolve verified identities to your own records
and check each operation against the requested data. The `204` ends the
authorization test. Your MCP implementation still needs to validate
messages and handle the protocol and tool calls. For a separate
client exercise, [check the challenge and metadata](https://www.udibo.com/docs/identity/mcp-oauth-discovery#check-the-challenge-and-metadata-without-credentials).

## Run client code against a real server

`MemoryAuthorizationServer` is the crate's real authorization server over the
in-memory stores, built in one call. It is also an `HttpClient`, so hand it to
the code under test in place of your HTTP client and requests reach it
in-process, with no socket and no mocked transport.

```rust
# use std::borrow::Cow;
# use udibo_oauth2::OAuth2Types;
# use udibo_oauth2::models::{Client, GrantType, User};
# #[derive(Clone, Debug)] struct Service;
# impl Client for Service {
#     fn id(&self) -> &str { "service" }
#     fn grants(&self) -> &[GrantType] { &[GrantType::ClientCredentials] }
# }
# #[derive(Clone, Debug)] struct Person;
# impl User for Person { fn id(&self) -> Cow<'_, str> { Cow::Borrowed("person") } }
# #[derive(Clone, Debug)] struct App;
# impl OAuth2Types for App { type Client = Service; type User = Person; }
use std::sync::Arc;

use udibo_oauth2::client::{AuthorizationServerEndpoints, DirectClient, DirectClientOptions};
use udibo_oauth2_testing::server::MemoryAuthorizationServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let oauth = Arc::new(
        MemoryAuthorizationServer::<App>::builder()
            .issuer("http://localhost")
            .client(Service, Some("secret"), None)
            .build()?,
    );
    let client = DirectClient::new(
        DirectClientOptions::new("service", oauth.clone())
            .with_client_secret("secret")
            .with_endpoints(AuthorizationServerEndpoints::new().with_token("http://localhost/token")),
    )?;
    let tokens = client.get_client_credentials_token(None).await?;
    assert!(!tokens.access_token.expose_secret().is_empty());
    Ok(())
}
```

`MemoryAuthorizationServer::authorize` completes the browser leg of the
authorization code flow for a seeded user, so a test can drive sign-in end to
end.

## Control time

`ManualClock` stands still until you move it. Pass it wherever a server,
client, BFF or store takes a clock, and expiry becomes a line in the test
instead of a sleep.

```rust
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use udibo_oauth2::clock::Clock;
use udibo_oauth2_testing::clock::ManualClock;

let clock = Arc::new(ManualClock::new(SystemTime::UNIX_EPOCH));
clock.advance(Duration::from_secs(3600));
assert_eq!(clock.now(), SystemTime::UNIX_EPOCH + Duration::from_secs(3600));
```

## Seed a BFF session

`create_test_session` stores a session in your BFF's session store and returns
its cookie as `name=value`, so a test reaches a protected route without the
sign-in round trip. Requests with the cookie also need the CSRF header.

```rust
# async fn example(bff: &udibo_oauth2::bff::Bff) -> Result<(), Box<dyn std::error::Error>> {
use udibo_oauth2::client::{TokenBundle, UserInfoClaims};
use udibo_oauth2_testing::bff::{TestSession, create_test_session};

let mut user = UserInfoClaims::new();
user.insert("sub".to_owned(), "user-1".into());
let cookie = create_test_session(
    bff,
    TestSession::new()
        .with_tokens(TokenBundle::new("user-token"))
        .with_user(user),
)
.await?;
let request = http::Request::get("/api/me")
    .header("host", "localhost")
    .header("cookie", cookie)
    .header(bff.csrf_header_name().unwrap_or("x-csrf"), "1");
# let _ = request;
# Ok(())
# }
```

The [`app-with-external-auth` example](../../examples/app-with-external-auth/)
tests every route this way, with a stub proxy client for its forwarded route.

## Check your own stores

When you implement a store over your database, prove it with the contract
suite for its trait: the same cases every implementation, in every language
this project ships, must pass. Implement the suite's fixture trait on a type
that builds a fresh store, then expand the suite's macro in a test file; each
case becomes a test named after its id.

```rust,ignore
use udibo_oauth2_testing::contract::{
    run_client_service_contract_tests, run_token_store_contract_tests,
};

// Plain #[test]s, each driving its case with block_on.
run_client_service_contract_tests!(PostgresFixture);
// Or async tests under the attribute you name, for a store that needs a
// runtime, such as a Tokio database pool.
run_token_store_contract_tests!(PostgresFixture, tokio::test);
```

| Store you implement                         | Suite                                                    |
| ------------------------------------------- | -------------------------------------------------------- |
| `ClientService`, `UserService`              | `run_client_service_contract_tests!`, `run_user_service_contract_tests!` |
| `TokenStore` and its slices                 | `run_token_store_contract_tests!`, `run_code_exchange_contract_tests!`, `run_device_code_exchange_contract_tests!`, `run_token_rotation_contract_tests!` |
| `AuthorizationCodeService`                  | `run_authorization_code_service_contract_tests!`         |
| `DeviceAuthorizationService`                | `run_device_authorization_service_contract_tests!`       |
| `TokenPolicy`, `TokenGenerator`             | `run_token_policy_contract_tests!`, `run_token_generator_contract_tests!` |
| `TokenReader`                               | `run_token_reader_contract_tests!`                       |
| DPoP replay store                           | `run_dpop_replay_store_contract_tests!`                  |
| BFF `SessionStore` (`bff`)                  | `run_session_store_contract_tests!`                      |
| Client `AuthRequestStorage`, `DiscoveryCache`, DPoP token storage (`client`) | `run_auth_request_storage_contract_tests!`, `run_discovery_cache_contract_tests!`, `run_dpop_token_storage_contract_tests!` |
| Identity stores (`identity`)                | `run_identity_user_store_contract_tests!`, `run_mfa_store_contract_tests!`, `run_passkey_store_contract_tests!`, `run_otp_store_contract_tests!`, and the rest in `contract` |

For stores several workers share through their own database connections,
implement `ClaimFixture::open_handle` to return a `StoreHandle` onto the same
database through new connections; dropping it closes them. The code exchange,
device code exchange and token rotation suites then check that what one
connection saved survives it closing, and that eight connections claiming one
code, device code or refresh token at once hand it to exactly one.

The crate's own `tests/memory_contracts.rs` runs every suite against the
in-memory stores, and is a complete fixture to copy from.

## Test an app that signs in with Udibo

`FakeTenant` stands in for a Udibo Identity tenant: discovery, authorize,
token, revocation, introspection, UserInfo and JWKS, plus the permission check
and organization endpoints, with the shapes and refusals a real tenant uses.
Like the memory server it is an `HttpClient`, so requests to its issuer are
answered in-process; `FakeTenant::handle` serves it on a real port for a
browser test.

```rust
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use udibo_oauth2_testing::tenant::{
    FakeTenant, FakeTenantClient, FakeTenantOptions, FakeTenantSignIn, FakeTenantTokenRequest,
    FakeTenantUser,
};

let tenant = FakeTenant::new(FakeTenantOptions::new("https://tenant.example.com"))?;
tenant.add_client(
    FakeTenantClient::new("web")
        .with_secret("web-secret")
        .with_redirect_uris(["http://localhost:3000/auth/callback"]),
)?;
tenant.add_user(FakeTenantUser::new("user-1", "ada"))?;

// The next sign-in through the authorize endpoint is user-1.
tenant.sign_in_as(Some("user-1"), FakeTenantSignIn::new());

// Or mint a token for testing an API directly.
let token = tenant
    .issue_access_token(FakeTenantTokenRequest::new("web", "user-1").with_scope("openid"))
    .await?;
# let _ = token;
# Ok(())
# }
```

`run_tenant_contract_tests!` runs the cases `FakeTenant` itself passes against
a fixture you point at a real tenant, so you can check that your tests'
assumptions hold there too.
