# Sign users in with a backend-for-frontend

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

A backend-for-frontend (BFF) signs browser users in at an OpenID provider and
keeps their tokens on the server. The browser holds only an HttpOnly session
cookie; your backend turns it into the session's access token for each API
call. This guide mounts the BFF on an axum app, protects routes with it, and
forwards calls to a separate API.

The provider can be Udibo, your own authorization server
([Host an authorization server](host-an-authorization-server.md)), or any
provider that speaks OAuth 2.0 and OpenID Connect.

For an Actix Web app, see the [Actix Web callback test](#test-an-openid-connect-oidc-login-callback-in-actix-web).

## What you need

Already using an OpenID Connect provider? [Record the issuer, callback
URLs and outstanding sessions](adopt-with-your-current-provider.md#before-you-change-code)
before you replace the client. Test the new sign-in flow against that
same issuer.

Register your backend at the provider as a confidential client:

| Value                | Use                                                                                 |
| -------------------- | ----------------------------------------------------------------------------------- |
| Issuer URL           | The provider's issuer; the BFF reads its endpoints from the issuer's metadata       |
| Client ID and secret | The backend's registration; the secret never reaches the browser                    |
| Callback URL         | An exact registered URL on your app's origin, such as `https://app.example.com/auth/callback` |
| Scopes               | What sign-in asks for, such as `openid profile` plus your API's scopes              |

```toml
[dependencies]
udibo-oauth2 = { version = "0.11", features = ["bff", "resource", "reqwest"] }
udibo-oauth2-axum = { version = "0.11", features = ["bff", "resource", "reqwest"] }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Try axum on loopback

Use one process and in-memory sessions for this test. Start in an empty
directory. For the [local provider](../../../python/docs/guides/run-a-local-identity-provider.md),
use Python 3.11 or later in a fresh virtual environment and run
`python -m pip install udibo-oauth2`. Save this as `idp.json`.

```json
{
  "port": 9000,
  "issuer": "http://127.0.0.1:9000",
  "consent": "auto",
  "scopesSupported": [
    "openid",
    "profile",
    "email",
    "orders:read"
  ],
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": [
        "http://127.0.0.1:3100/auth/callback"
      ],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    }
  ],
  "users": [
    {
      "id": "user-alice",
      "username": "alice@example.com",
      "password": "password",
      "claims": {
        "name": "Alice Example",
        "email": "alice@example.com"
      }
    }
  ]
}
```

Run `udibo-oauth2 idp dev --config idp.json`. Keep both terminals open while
you test. In a second terminal, use the same directory.

Run `cargo new browser` and `cd browser`. Replace the empty
`[dependencies]` section in `Cargo.toml` with the one above. Save this
as `src/main.rs`. The issuer uses a literal loopback address, so only the
HTTP transport needs permission to reach the private network. Set
`secure` to false only for this local HTTP cookie. **Orders** calls the
provider's protected UserInfo API to show who is making the request.
Expose only that route through the proxy.

```rust,no_run
use std::sync::Arc;
use axum::{Router, response::Html, routing::get};
use udibo_oauth2::bff::{
    Bff, BffCookieOptions, MemoryAuthRequestStorageFactory, MemorySessionStore, ProxyOptions,
};
use udibo_oauth2::client::{DirectClient, DirectClientOptions};
use udibo_oauth2::transport::ReqwestHttpClient;
use udibo_oauth2_axum::bff::{BffRoutes, ReqwestProxyClient, tokio_spawn};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = "http://127.0.0.1:9000";
    let http = ReqwestHttpClient::builder().allow_private_network(true).build()?;
    let client = DirectClient::new(
        DirectClientOptions::new("web-app", Arc::new(http))
            .with_issuer(issuer)
            .with_client_secret("dev-secret")
            .with_redirect_uri("http://127.0.0.1:3100/auth/callback"),
    )?;
    let mut cookie = BffCookieOptions::default();
    cookie.cookie.secure = Some(false);
    let bff = Bff::builder(
        Arc::new(client),
        Arc::new(MemorySessionStore::new()),
        Arc::new(MemoryAuthRequestStorageFactory::new()),
    )
    .spawn(tokio_spawn())
    .scope("openid profile orders:read")
    .cookie(cookie)
    .build()?;
    let routes = BffRoutes::new(bff);
    let api = routes.proxy(
        issuer,
        ProxyOptions::new().strip_prefix("/api"),
        Arc::new(ReqwestProxyClient::new()?),
    )?;
    let app = routes.mount(Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/api/userinfo", api));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3100").await?;
    axum::serve(listener, app).await?;
    Ok(())
}

const PAGE: &str = r##"
<a href="/auth/login">Sign in</a>
<button id="orders">Orders</button> <button id="logout">Sign out</button>
<output></output>
<script>
  const headers = {"X-CSRF": "1"};
  document.querySelector("#orders").onclick = async () => {
    const r = await fetch("/api/userinfo", {headers});
    document.querySelector("output").textContent = r.status + " " + await r.text();
  };
  document.querySelector("#logout").onclick = async () => {
    const r = await fetch("/auth/logout", {method: "POST", headers});
    if (r.ok) location.replace("/");
  };
</script>
"##;
```

Run `cargo run`.

Open <http://127.0.0.1:3100/> and choose **Sign in**. Use
`alice@example.com` and `password`. **Orders** should show 200 and
`user-alice`. Choose **Sign out**, then **Orders** again and expect 401.
This ends the app session. The provider can still remember the user.
Use the demo credentials and HTTP settings only on loopback.

## How sign-in flows

1. The browser posts to `/auth/login`. The BFF stores the pending sign-in
   (state and PKCE verifier) and redirects to the provider.
2. The user signs in there, and the provider redirects back to
   `/auth/callback` with a code.
3. The BFF exchanges the code, with PKCE and its client secret, checks the ID
   token, stores the tokens in a session, and sets the session cookie.
4. Later requests carry the cookie. `protect` resolves it to the access
   token, refreshing it near expiry, and checks it like any bearer token.

## Test server-side PKCE in Rust

Enable the `client` feature of `udibo-oauth2` for the authorization code
flow with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2).
`DirectClient::login` stores the verifier in the pending request and sends
the challenge to the browser. `handle_authorization_callback` reads the
callback query and exchanges the code using that verifier.

Test the client against a local `FakeTenant` before configuring Axum.
This example uses a public client. A confidential backend also
authenticates the client. Run `cargo new check-pkce` and add these
entries under `[dependencies]` in `check-pkce/Cargo.toml`.

```toml
bytes = "1"
http = "1"
tokio = { version = "1", features = ["macros", "rt"] }
udibo-oauth2 = { version = "0.11", features = ["client"] }
udibo-oauth2-testing = { version = "0.11", features = ["tenant"] }
url = "2"
```

Replace `src/main.rs` in the project with the following code. Run
`cargo run` from `check-pkce`. The issuer handles requests in process
without a listener or an external account.

```rust
use std::sync::Arc;
use udibo_oauth2::client::{
    DirectClient, DirectClientOptions, LoginOptions, MemoryAuthRequestStorage,
    MemoryRefreshTokenStorage, VerifyIssuerOptions,
};
use udibo_oauth2_testing::tenant::{
    FakeTenant, FakeTenantClient, FakeTenantOptions, FakeTenantSignIn, FakeTenantUser,
};
use url::Url;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let callback = "https://app.example/callback";
    let tenant = Arc::new(FakeTenant::new(FakeTenantOptions::new(
        "https://issuer.example",
    ))?);
    tenant.add_client(FakeTenantClient::new("web").with_redirect_uris([callback]))?;
    tenant.add_user(FakeTenantUser::new("42", "ada"))?;
    tenant.sign_in_as(Some("42"), FakeTenantSignIn::new());

    let client = DirectClient::new(
        DirectClientOptions::new("web", tenant.clone())
            .with_issuer(tenant.issuer())
            .with_redirect_uri(callback)
            .with_auth_request_storage(Arc::new(MemoryAuthRequestStorage::new()))
            .with_refresh_token_storage(Arc::new(MemoryRefreshTokenStorage::new())),
    )?;
    let login = client
        .login(LoginOptions::new().with_scope("openid"))
        .await?;
    let url = Url::parse(&login.url)?;
    let field = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    assert_eq!(field("code_challenge_method").as_deref(), Some("S256"));
    assert_eq!(
        field("code_challenge").ok_or("missing challenge")?.len(),
        43
    );
    assert!(field("code_verifier").is_none());

    let request = http::Request::get(&login.url).body(bytes::Bytes::new())?;
    let redirect = tenant.handle(request).await;
    let location = redirect
        .headers()
        .get("location")
        .ok_or("missing callback")?;
    let returned = Url::parse(location.to_str()?)?;
    let query = returned.query().ok_or("missing callback query")?;
    let exchange = client
        .handle_authorization_callback(query, &VerifyIssuerOptions::new())
        .await?;
    assert!(exchange.tokens.id_token.is_some());
    println!("S256 exchange complete");
    Ok(())
}
```

Expect `S256 exchange complete`. The test checks the challenge method,
the challenge length and the absence of the verifier in the browser URL.
It then checks that sign-in returned an ID token. In an application,
accept the query only at the registered callback and bind the pending
request to the browser that started sign-in. Keep each user's tokens
in a separate store.

## Mount the BFF

If Udibo handles sign-in, [register the backend as a confidential
client](use-udibo.md#what-you-need). Set `AUTH_CALLBACK_URL` to the full
URL of the Axum app's `/auth/callback` route. The public client test
above uses `/callback`.

`Bff::builder` takes the client, a session store and a store for pending
sign-ins. `BffRoutes::mount` adds `/auth/login`, `/auth/callback`,
`/auth/logout` and `/auth/session`.

```rust,no_run
use std::sync::Arc;

use axum::Router;
use udibo_oauth2::bff::{Bff, EncryptedCookieAuthRequestStorage, MemorySessionStore};
use udibo_oauth2::client::{DirectClient, DirectClientOptions};
use udibo_oauth2::transport::ReqwestHttpClient;
use udibo_oauth2_axum::bff::{BffRoutes, tokio_spawn};

fn required(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("missing {name}"))
}

fn bff() -> Result<BffRoutes, Box<dyn std::error::Error>> {
    let client = DirectClient::new(
        DirectClientOptions::new(required("AUTH_CLIENT_ID")?, Arc::new(ReqwestHttpClient::new()?))
            .with_issuer(required("AUTH_ISSUER")?)
            .with_client_secret(required("AUTH_CLIENT_SECRET")?)
            .with_redirect_uri(required("AUTH_CALLBACK_URL")?),
    )?;
    let pending = EncryptedCookieAuthRequestStorage::builder(required("AUTH_REQUEST_SECRET")?)
        .build()?;
    let bff = Bff::builder(Arc::new(client), Arc::new(MemorySessionStore::new()), Arc::new(pending))
        .spawn(tokio_spawn())
        .scope("openid profile read")
        .default_return_to("/")
        .build()?;
    Ok(BffRoutes::new(bff))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let routes = bff()?;
    let app = routes.mount(Router::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

`AUTH_REQUEST_SECRET` is a high-entropy secret your app generates, shared by
every instance and used by nothing else. It seals the pending sign-in into a
cookie, so a callback served by any instance completes it.

Choose the session store for your deployment:

- `MemorySessionStore` keeps sessions in this process. A restart signs
  everyone out, and other instances do not know the session. Use it for one
  process, tests and local development.
- `EncryptedCookieSessionStore` keeps the session sealed in the cookie, with a
  secret every instance shares. Sign-out cannot invalidate a copied cookie
  before it expires.
- A `SessionStore` of your own over a database or cache every instance shares.
  Check it with `run_session_store_contract_tests!` from
  `udibo-oauth2-testing` (see [Test your integration](testing.md)).

Session and login-state cookies are `Secure` by default. Turn that off only
for local development over plain HTTP, with `BffCookieOptions`.

The session's user comes from the ID token's claims. To add data from your own
database, or when the provider issues no ID token, pass a `ResolveUser` to
`resolve_user`.

## Protect your routes

`BffRoutes::protect` returns middleware for `axum::middleware::from_fn`. It
reads the session cookie, refreshes the access token when it is close to
expiry, and checks it with your resource server (see
[Protect an API](protect-an-api.md)), with an optional scope. Handlers read the
token with the `Protected` extractor, as in that guide.

```rust
# use std::sync::Arc;
# use udibo_oauth2::OAuth2Types;
# use udibo_oauth2::resource::ResourceServer;
# use udibo_oauth2::services::{ResourceContext, Resolver};
use axum::Router;
use axum::middleware;
use axum::routing::get;
use udibo_oauth2::scope::Scope;
use udibo_oauth2_axum::bff::BffRoutes;

fn app<T, R>(
    bff: &BffRoutes,
    resource: Arc<ResourceServer<T, R>>,
) -> Result<Router, Box<dyn std::error::Error>>
where
    T: OAuth2Types,
    R: Resolver<T> + Send + Sync + 'static,
    R::Context: ResourceContext<T> + Send + Sync,
{
    let read: Scope = "read".parse()?;
    let api = Router::new()
        .route("/api/messages", get(|| async { "messages" }))
        .layer(middleware::from_fn(bff.protect(resource, Some(read))));
    Ok(bff.mount(api))
}
```

A scope says what the user let your app do, not which records the user owns;
check ownership in the handler.

## Call it from the browser

On the same origin, read the session with a GET after the callback.
A request to `/auth/session` that carries a session cookie must include
the BFF's CSRF header by default. A cross-origin page needs a CORS
preflight to send the custom header. The sign-in form needs no such
header.

```html
<form action="/auth/login" method="post"><button>Sign in</button></form>
<output id="session">Checking sign-in…</output>
<script type="module">
  const status = document.getElementById("session");
  try {
    const response = await fetch("/auth/session", { headers: { "X-CSRF": "1" } });
    if (!response.ok) throw new Error("Session check failed");
    const { isAuthenticated } = await response.json();
    if (typeof isAuthenticated !== "boolean") throw new Error("Invalid session");
    status.textContent = isAuthenticated ? "Signed in" : "Signed out";
  } catch {
    status.textContent = "Could not check sign-in";
  }
</script>
```

A signed-out visitor gets `{ "isAuthenticated": false, "user": null }`.
A failed request leaves the session state unknown. Use the same header
when you call `/api/messages` and when the user chooses to
[sign out](#sign-out). Check authorization on the server for every
protected operation.

## When the API is a separate service

For a proxy mounted at `/remote-api`, send the CSRF header from the same
origin even on GET. For example, use
`await fetch("/remote-api/orders", { headers: { "x-csrf": "1" } })`.

When the API runs elsewhere, forward to it instead of checking tokens
in-process. `BffRoutes::proxy` reads the session, attaches the access token
server-side, and streams the answer back. When the API answers
`401 invalid_token` to a request without a body, it refreshes and retries once.
Mount it on a catch-all route. The target is fixed when you build the route, so the browser cannot choose where the
token goes.

```rust
# fn app(bff: &udibo_oauth2_axum::bff::BffRoutes) -> Result<axum::Router, Box<dyn std::error::Error>> {
use std::sync::Arc;

use udibo_oauth2::bff::ProxyOptions;
use udibo_oauth2_axum::bff::ReqwestProxyClient;

let api = bff.proxy(
    "https://api.internal.example.com/api",
    ProxyOptions::new().strip_prefix("/remote-api"),
    Arc::new(ReqwestProxyClient::new()?),
)?;
Ok(bff.mount(axum::Router::new().route("/remote-api/{*rest}", api)))
# }
```

If the API runs in the same process, you can omit the `reqwest` feature of
`udibo-oauth2-axum`. The proxy example above uses it for `ReqwestProxyClient`.

## Sign out

`POST /auth/logout` ends the BFF session and revokes its refresh token at the
provider (best effort). To end the provider's session too, so the next
sign-in shows its form, turn on `rp_initiated_logout`; the BFF then redirects
to the provider's end-session endpoint. Providers that send back-channel
logout tokens can reach `backchannel_logout`.

## Run it locally

The [`app-with-external-auth` example](../../examples/app-with-external-auth/)
is this guide as a runnable app. It signs in at the
[`app-with-own-auth` example](../../examples/app-with-own-auth/) on port 8001
by default, and forwards `/remote-api/*` to the
[`api-service` example](../../examples/api-service/). To develop against a
provider without running an app, use
[the local identity provider](run-a-local-identity-provider.md).

## Test an OpenID Connect (OIDC) login callback in Actix Web

Pass the callback's original query and cookies to
`Bff::handle_callback`. The authorization code reaches your app
through the browser. The pending login cookie connects that response
to the browser that requested it.

The example exercises one Actix Web route. It starts the login directly
on the BFF and lets a test issuer approve the
signed-in user. It calls the callback twice with the same URL. The first
request lacks the pending cookie. The second carries the cookie set
at login.

The handler uses a configured callback URL and passes the
[raw query](https://docs.rs/actix-web/4.23.1/actix_web/struct.HttpRequest.html#method.query_string)
through once. It [appends each response header](https://docs.rs/actix-web/4.23.1/actix_web/struct.HttpResponseBuilder.html#method.append_header)
separately so the redirect can set a session cookie and clear the login
cookie together.

Actix Web 4.23.1 requires Rust 1.89 or later. The SDK still supports
Rust 1.88. Create a separate project for this example and add these
dependencies.

```toml
[dependencies]
actix-web = { version = "=4.23.1", default-features = false }
bytes = "1"
http = "1"
udibo-oauth2 = { version = "=0.11.3", features = ["bff"] }
udibo-oauth2-testing = { version = "=0.11.3", features = ["tenant"] }
url = "2"
```

Replace `src/main.rs` with this program and run `cargo run`.
The test uses an in-process issuer, a public client and memory stores.

```rust
use actix_web::{App, HttpRequest, HttpResponse, test, web};
use bytes::Bytes;
use std::sync::Arc;
use udibo_oauth2::bff::{Bff, MemoryAuthRequestStorageFactory, MemorySessionStore};
use udibo_oauth2::client::{DirectClient, DirectClientOptions};
use udibo_oauth2_testing::tenant::{
    FakeTenant, FakeTenantClient, FakeTenantOptions, FakeTenantSignIn, FakeTenantUser,
};
use url::Url;

const CALLBACK: &str = "https://app.example/auth/callback";

async fn finish(req: HttpRequest, bff: web::Data<Bff>) -> actix_web::Result<HttpResponse> {
    let mut callback = http::Request::get(format!("{CALLBACK}?{}", req.query_string()));
    for pair in req.headers().get_all("cookie") {
        callback = callback.header("cookie", pair.as_bytes());
    }
    let request = callback
        .body(Bytes::new())
        .map_err(|_| actix_web::error::ErrorBadRequest("invalid callback"))?;
    let response = bff.handle_callback(&request).await;
    let status = actix_web::http::StatusCode::from_u16(response.status().as_u16())
        .map_err(|_| actix_web::error::ErrorInternalServerError("invalid status"))?;
    let mut out = HttpResponse::build(status);
    for (name, value) in response.headers() {
        out.append_header((name.as_str(), value.as_bytes()));
    }
    Ok(out.body(response.into_body()))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    actix_web::rt::System::new().block_on(run())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let tenant = Arc::new(FakeTenant::new(FakeTenantOptions::new(
        "https://id.example",
    ))?);
    tenant.add_client(FakeTenantClient::new("web").with_redirect_uris([CALLBACK]))?;
    tenant.add_user(FakeTenantUser::new("42", "alex"))?;
    tenant.sign_in_as(Some("42"), FakeTenantSignIn::new());
    let client = DirectClient::new(
        DirectClientOptions::new("web", tenant.clone())
            .with_issuer(tenant.issuer())
            .with_redirect_uri(CALLBACK),
    )?;
    let login = web::Data::new(
        Bff::builder(
            Arc::new(client),
            Arc::new(MemorySessionStore::new()),
            Arc::new(MemoryAuthRequestStorageFactory::new()),
        )
        .spawn(Arc::new(|job| {
            actix_web::rt::spawn(job);
        }))
        .scope("openid")
        .default_return_to("/reports")
        .build()?,
    );
    let service = test::init_service(
        App::new()
            .app_data(login.clone())
            .route("/auth/callback", web::get().to(finish)),
    )
    .await;
    let start = http::Request::get("https://app.example/auth/login").body(Bytes::new())?;
    let pending = login.handle_login(&start).await?;
    let cookie = pending
        .headers()
        .get("set-cookie")
        .ok_or("expected login cookie")?
        .to_str()?
        .split(';')
        .next()
        .ok_or("missing cookie")?;
    let issuer = pending
        .headers()
        .get("location")
        .ok_or("expected authorization URL")?
        .to_str()?;
    let approval = tenant
        .handle(http::Request::get(issuer).body(Bytes::new())?)
        .await;
    let target = Url::parse(
        approval
            .headers()
            .get("location")
            .ok_or("expected authorization response")?
            .to_str()?,
    )?;
    let callback = &target[url::Position::BeforePath..url::Position::AfterQuery];
    let missing = test::TestRequest::get().uri(callback).to_request();
    let refused = test::call_service(&service, missing).await;
    assert_eq!(refused.status().as_u16(), 400);
    let complete = test::TestRequest::get()
        .uri(callback)
        .insert_header(("cookie", cookie))
        .to_request();
    let accepted = test::call_service(&service, complete).await;
    assert_eq!(accepted.status().as_u16(), 302);
    let prefix = format!("{}=", login.cookie_name());
    let stored = accepted
        .headers()
        .get_all("set-cookie")
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .find(|v| v.starts_with(&prefix))
        .ok_or("expected session cookie")?;
    let probe = http::Request::get("https://app.example/reports")
        .header("cookie", stored)
        .body(Bytes::new())?;
    let state = login.read_session(&probe).await?.state;
    assert!(state.is_authenticated);
    let claims = state.user.ok_or("expected user claims")?;
    assert_eq!(claims.get("sub").and_then(|v| v.as_str()), Some("42"));
    println!("400 302 verified");
    Ok(())
}
```

Expect `400 302 verified`. The first request fails the browser check.
The second creates a session. Reading that session returns the verified
subject `42`. The test checks the callback and session in one process.
It does not start a production login server.

Register the exact HTTPS callback URL. Set up login, session and logout
routes for the browser too. Do not use a request header supplied by the
browser as the issuer. Keep the [authorization request and session
stores](#mount-the-bff) available to every instance that
can receive the callback. The earlier setup uses Axum to mount its routes.
