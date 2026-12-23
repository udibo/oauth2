# `app-with-external-auth` example (Rust)

One axum process with a page, a backend-for-frontend (BFF) and a resource
server that leaves sign-in to an **external** identity provider, reached over
real HTTP. It is the Rust port of the TypeScript
`examples/hono/app-with-external-auth`.

Use this shape when your users sign in at an OpenID or OAuth 2.0 identity
provider (Udibo, or any provider that speaks RFC 6749, 6750 and 7662) and you
want full control of your pages and your API without building the identity
layer yourself.

The layout matches the `app-with-own-auth` example: the same `/auth/*` BFF
routes, the same `/api/*` routes and the same scope handling. Diff the two
folders to see what changes between hosting sign-in yourself and delegating
it.

## What this example includes

- **OAuth2 client**: a `DirectClient` with a client secret, sending through
  `ReqwestHttpClient` to the identity provider's endpoints. Code exchanges and
  refreshes go over the network like any other HTTP call.
- **BFF** at `/auth/*`, mounted with `udibo_oauth2_axum::bff::BffRoutes`:
  `/auth/login`, `/auth/callback`, `/auth/logout` and `/auth/session`.
  `/auth/login` sends the browser to the identity provider's
  `/oauth2/authorize`, and `/auth/callback` exchanges the returned code
  server-side.
- **Resource server** with an `IntrospectionTokenReader` that checks tokens
  against the identity provider's `/oauth2/introspect` (RFC 7662).
- **Protected routes** with scope gates: `/api/me` (any valid token),
  `/api/write` (`write`) and `/api/admin` (`admin`), each behind
  `BffRoutes::protect`.
- **BFF CSRF protection left on** (the default). The page's hand-written
  `fetch` calls send the `x-csrf` header themselves. This matters most for the
  proxied route below: a catch-all proxy is exactly what you do not want to
  expose without it.
- **A proxied route to a separate API** at `/remote-api/*`, mounted with
  `BffRoutes::proxy` over `ReqwestProxyClient`. The `/api/*` routes are checked
  in this process; this one is forwarded to the `api-service` example on port
  8002 with the session's access token attached, and the answer is streamed
  back. The browser only talks to this origin, so there is no CORS to set up
  and no token in the page.
- **A page** at `/` with sign-in, sign-out and buttons that call each route.
  There is no sign-in form or consent page here: those live at the identity
  provider.
- **Tests** (`tests/app.rs`) that build the app over a stub `TokenReader` and
  a stub proxy client, seed BFF sessions with
  `udibo_oauth2_testing::bff::create_test_session`, and call the routes
  in-process. The introspection wire format is covered by the crate's own
  tests, so these focus on routing, scope gates, CSRF and the proxy.

## The migration path is the diff

Against `app-with-own-auth`, two parts change:

1. **The client's HTTP client.** Own auth reaches its own token endpoint in
   process; here `ReqwestHttpClient` reaches the identity provider.
2. **The resource server's token reader.** Own auth reads its own token store;
   here an `IntrospectionTokenReader` asks the identity provider.

Everything the identity provider owns goes away: `/oauth2/*`, `/login`,
`/consent`, `/device` and the user store.

## Running it

By default this app uses the `app-with-own-auth` example on port 8001 as its
identity provider; that example already registers
`http://localhost:8003/auth/callback` for the `spa` client. From `rust/`:

```bash
# Terminal 1: the identity provider
cargo run -p example-app-with-own-auth

# Terminal 2: this app
cargo run -p example-app-with-external-auth

# Terminal 3 (optional): the separate API behind /remote-api/*
cargo run -p example-api-service
```

Open <http://localhost:8003/> and sign in as `admin` or `user` (password
`password`). Every route answers `200` for `admin`. For `user`, `/api/admin`
answers `403` with the RFC 6750 `insufficient_scope` error, because the
identity provider narrowed the granted scope to `read write`. Without terminal
3 the page still works; only the `/remote-api/private` button answers `502`.

The TypeScript examples on the same ports work in place of either Rust one.

Configuration is read from the environment and checked at startup, which lists
every invalid variable at once. Every variable is optional; the defaults pair
this app with the local examples.

| Variable            | Default                     | Meaning                                                               |
| ------------------- | --------------------------- | --------------------------------------------------------------------- |
| `PORT`              | `8003`                      | Port to listen on (`0` picks a free one)                              |
| `HOST`              | `127.0.0.1`                 | Interface to bind; set `0.0.0.0` to listen on all                     |
| `PUBLIC_URL`        | `http://localhost:PORT`     | Origin of this app; `${PUBLIC_URL}/auth/callback` is the redirect URI |
| `IDP_BASE_URL`      | `http://localhost:8001`     | Origin of the identity provider                                       |
| `IDP_CLIENT_ID`     | `spa`                       | Client this app is registered as                                      |
| `IDP_CLIENT_SECRET` | `spa-secret`                | Secret for `IDP_CLIENT_ID`                                            |
| `API_SERVICE_URL`   | `http://localhost:8002/api` | Separate API that `/remote-api/*` forwards to                         |

Run the tests with `cargo test -p example-app-with-external-auth`.

## What to change to make this production-ready

- **Set every variable above for your deployment.** `IDP_BASE_URL` points at
  your identity provider, `PUBLIC_URL` is your deployed origin, and the client
  id and secret come from registering this app as a client there.
- **Register your redirect URI** (`${PUBLIC_URL}/auth/callback`) with the
  identity provider, which refuses any redirect URI it does not know.
- **Refuse private networks** once the identity provider is public: build the
  HTTP client with `ReqwestHttpClient::new()` instead of allowing private
  addresses as `App::new` does for local development.
- **Choose the BFF's two stores for your deployment.** `MemorySessionStore`
  and `MemoryAuthRequestStorageFactory` keep sessions and pending sign-ins in
  this one process: a restart signs everyone out, and with more than one
  instance a session or a callback served by another instance is unknown. For
  several instances use `EncryptedCookieSessionStore` and
  `EncryptedCookieAuthRequestStorage`, each with its own secret that every
  instance shares (stateless; sign-out cannot invalidate a copied session
  cookie before it expires), or stores over a shared database or cache,
  checked with `run_session_store_contract_tests!` and
  `run_auth_request_storage_contract_tests!` from `udibo-oauth2-testing`.
- **Remove the `secure = Some(false)` cookie override.** Cookies are `Secure`
  by default; the example turns that off only so it works over plain HTTP.
- **Decide whether to cache introspection answers.** The reader asks the
  identity provider on every request. `with_cache_ttl` reuses an active answer for
  at most five minutes; until then a revoked token, or one whose user lost a
  permission, still works.
- **Resolve the user from UserInfo or the ID token** if your identity provider
  is an OpenID provider. Introspection is meant for resource servers; the
  example's `ResolveUser` uses it only because the local identity provider
  issues no ID tokens.
- **Keep your own user record** keyed on the identity provider's `sub`, for
  app data such as roles and preferences.
- **Sign the user out at the identity provider too.** "Sign out" ends only the
  BFF session; also send the user to the provider's end-session endpoint so the
  next sign-in shows its form instead of signing in silently.
- **Add rate limiting, logging and tracing** on `/api/*`.
