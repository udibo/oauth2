# Java examples

Runnable programs, one per common shape, with tests that run with
`./gradlew :examples:test` from `java/`. More shapes land with their features
(see udibo/oauth2#724).

| Example                       | Shape                                                                |
| ----------------------------- | -------------------------------------------------------------------- |
| [`api-service`](#api-service) | An API that accepts bearer tokens from an outside identity provider. |
| [`app-with-own-auth`](#app-with-own-auth) | An app that is its own identity provider, with a BFF and an API. |
| [`app-with-external-auth`](#app-with-external-auth) | An app with a BFF and an API whose users sign in at an outside identity provider. |

## `api-service`

A standalone Spring Boot backend whose API routes are gated by OAuth2 bearer
tokens that an outside identity provider issues. Use this shape for a backend,
such as a microservice or a machine-to-machine API, that accepts tokens but
has no pages of its own. The source is in
[`src/main/java/com/udibo/oauth2/examples/apiservice`](src/main/java/com/udibo/oauth2/examples/apiservice).

### What this example includes

- An `IntrospectionTokenReader` that checks each bearer token at the identity
  provider's introspection endpoint (RFC 7662), as the `api-service` client.
  The Spring Boot starter builds the `ResourceServer` over it.
- A `SecurityFilterChain` with a different requirement per route, using
  `UdiboAuthorization` so a missing scope is answered with the resource
  server's `insufficient_scope` challenge:
  - `GET /api/public`: no token required
  - `GET /api/private`: any valid token
  - `GET /api/write`: the token must carry `write`
  - `GET /api/admin`: the token must carry `admin`
- Tests that start the service on a free port against a stand-in
  authorization server and call each route.

### Running it

Start the Java development identity provider, set up by
[`go/examples/idp.json`](../../go/examples/idp.json) (the file format is
shared by every port), from `java/` in its own terminal:

```bash
./gradlew :cli:installDist
cli/build/install/udibo-oauth2/bin/udibo-oauth2 idp dev --config ../go/examples/idp.json
```

Then, from `java/`:

```bash
./gradlew :examples:runApiService
```

Ask the identity provider for a token and call the API with it:

```bash
token=$(curl -s -u api-service:api-service-secret \
  -d 'grant_type=client_credentials&scope=read write' \
  http://127.0.0.1:9000/token | jq -r .access_token)
curl -H "Authorization: Bearer $token" http://127.0.0.1:8002/api/write
curl -i -H "Authorization: Bearer $token" http://127.0.0.1:8002/api/admin
```

The `write` call answers `200`. The `admin` call answers `403` with a
`WWW-Authenticate` challenge naming `insufficient_scope` and `admin`.

Every variable is optional:

| Variable          | Default                 | Meaning                                   |
| ----------------- | ----------------------- | ----------------------------------------- |
| `PORT`            | `8002`                  | Port to listen on                         |
| `HOST`            | `127.0.0.1`             | Interface to bind (an IP address)         |
| `AUTH_SERVER_URL` | `http://127.0.0.1:9000` | Issuer of the identity provider           |
| `CLIENT_ID`       | `api-service`           | Client this service introspects tokens as |
| `CLIENT_SECRET`   | `api-service-secret`    | Secret for `CLIENT_ID`; empty is refused  |

### What to change for production

- Point `AUTH_SERVER_URL` at your identity provider over HTTPS and drop
  `allowLoopbackHttp` and `allowPrivateNetwork`.
- Keep the client secret in your secret manager, not in the environment of a
  shared shell.
- If the identity provider issues JWT access tokens, set
  `udibo.oauth2.resource-server.issuer` and `audience` and drop the
  `tokenReader` bean: the starter then verifies tokens with a
  `JwksTokenReader` instead of introspecting on every request.
- Check the token's audience when one authorization server issues tokens for
  several APIs.

## `app-with-own-auth`

One Spring Boot process that runs its own authorization server, sign-in
pages, a backend-for-frontend (BFF) and a resource server: the app is also the
identity provider. It is the Java port of the TypeScript and Rust
`app-with-own-auth` examples, with server-rendered pages in place of the React
front end. Use this shape when you want to own the sign-in flow, the consent
screen and the user data, with no outside identity provider. The source is in
[`src/main/java/com/udibo/oauth2/examples/ownauth`](src/main/java/com/udibo/oauth2/examples/ownauth).

### What this example includes

- **Authorization server** at `/oauth2/*`, served by the Spring Boot starter
  from the `AuthorizationServer`, `UserAuthenticator` (`SignIn`) and
  `ConsentHandler` (`Approval`) beans: `/authorize`, `/token`, `/revoke`,
  `/introspect` and `/device_authorization`. Grants: authorization code with
  PKCE, refresh token, client credentials and device authorization
  (RFC 8628).
- **Sign-in page** at `/login`, over `IdentityService.signIn`, with two
  seeded users: `admin` and `user`, both with the password `password`.
- **Sign-up page** at `/create-account`. It creates the user, signs them in
  and hands back to the OAuth2 flow: it resumes an authorize URL in flight,
  or starts a fresh `/auth/login` through `Bff.loginContinuation` when the
  page is reached directly.
- **Password reset** at `/forgot-password` and `/reset-password`, through
  `IdentityService`. The request form answers the same for any address. The
  link is single use, and the form checks it without spending it. A
  completed reset signs the user out everywhere through `AppSessions`: their
  IDP sessions and BFF sessions end, their codes and device approvals not
  yet exchanged are revoked, and so is every access and refresh token issued
  to them. There is no mailer: links are printed to the console (`Mailbox`);
  a real app sends mail in the two delivery hooks.
- **Email verification** at `/verify-email`. Sign-up with an email sends a
  verification link. The link verifies only from a session for the account
  it was sent for; anyone else is asked to sign in, and the link stays
  usable.
- **Consent page** at `/consent`. The decision is recorded server-side, once,
  bound to the user, client and scope and keyed by a short-lived cookie, and
  never rides the authorize URL, which the client builds. The granted scope
  is narrowed to what the user may grant, so `user` cannot reach
  `/api/admin`.
- **Re-authentication for `prompt=login` and `max_age`.** `SignIn` reports
  when the IDP session signed in, and counts the sign-in as fresh only when
  it was made for this exact authorize URL in the last ten minutes;
  otherwise it sends the user to `/login`.
- **Device verification page** at `/device` for the device flow. The
  approval stores the requested scope narrowed to what the user may grant.
- **Per-user scope cap** in the token policy (`DemoTokenPolicy`), so no flow
  can issue a user more than they may grant, even if a page forgets to
  narrow it.
- **BFF** at `/auth/*`, served by `BffServlet`. Its `DirectClient` has a
  client secret and reaches the token endpoint in process through
  `AuthorizationServer.localTransport()`, with no socket round trip. This
  server issues no ID tokens, so its `resolveUser` reads the user from the
  shared token store.
- **Resource server** reading the same token store, so a bearer token is
  checked without introspection. `/api/me`, `/api/write` and `/api/admin`
  sit behind `BffProtectFilter`, which turns the session cookie into a
  bearer token and requires a scope.
- **Home page** at `/` with sign-in, sign-out and buttons that call each API
  endpoint, showing how scope governs access.

The consent and authorize hooks get no servlet request, so
`AuthorizeRequestFilter` binds the IDP session and the consent cookie in a
`ThreadLocal` (`IssuerSession`) for `/oauth2/authorize` and `/device`, where
TypeScript uses `AsyncLocalStorage` and Rust a task-local. Codes and device
approvals are bound to the IDP session that granted them
(`SessionBoundCodes`, `SessionBoundDevices`), so a reset that ends the
session also refuses a code or approval saved while it ran; a database keeps
the user and session ids on the row instead. The in-memory stores come from the
`testing` project; a real app implements the store interfaces over its
database.

### Running it

From `java/`:

```bash
./gradlew :examples:runAppWithOwnAuth
```

Open <http://127.0.0.1:8001>, sign in as `admin` or `user` with the password
`password`, and call the API endpoints. Use `127.0.0.1`, not `localhost`:
the BFF's `DirectClient` allows plain HTTP only to a literal loopback
address. To try the device flow:

```bash
curl -s -u spa:spa-secret -d 'scope=read write' \
  http://127.0.0.1:8001/oauth2/device_authorization
```

Open the `verification_uri` it answers, enter the `user_code` and approve,
then exchange the `device_code`:

```bash
curl -s -u spa:spa-secret \
  -d 'grant_type=urn:ietf:params:oauth:grant-type:device_code' \
  -d "device_code=$DEVICE_CODE" \
  http://127.0.0.1:8001/oauth2/token
```

Every variable is optional:

| Variable              | Default                     | Meaning                                                    |
| --------------------- | --------------------------- | ---------------------------------------------------------- |
| `PORT`                | `8001`                      | Port to listen on                                          |
| `HOST`                | `127.0.0.1`                 | Interface to bind (an IP address)                          |
| `PUBLIC_URL`          | `http://127.0.0.1:${PORT}`  | The issuer and the origin the browser uses                 |
| `API_SERVICE_ORIGIN`  | `http://127.0.0.1:8002`     | The `api-service` example, registered as a redirect origin |
| `EXTERNAL_APP_ORIGIN` | `http://127.0.0.1:8003`     | The `app-with-external-auth` example, likewise             |

Everything is in memory and is lost when the process stops.

### Tests

`OwnAuthAppTest` starts the app on a free port and drives it over HTTP,
porting the Rust example's `tests/app.rs` cases: pages, sign-in and sign-out,
consent, the device flow, `prompt=login` and `max_age`, sign-up, password
reset and email verification. The Rust cases that pause a request in the
middle of a reset (its `seams` module) are not ported yet.

### What to change for production

- Serve it over HTTPS with `PUBLIC_URL` set to the public origin, and drop
  `allowLoopbackHttp`.
- Replace the in-memory stores with your database, and the seeded users and
  the `spa-secret` client secret with real ones kept in your secret manager.
- Sign tokens with keys you rotate (see the key rotation guide in `docs/`).

## `app-with-external-auth`

One Spring Boot process with a page, a backend-for-frontend (BFF) and a
resource server that leaves sign-in to an **external** identity provider,
reached over real HTTP. It is the Java port of the TypeScript and Rust
`app-with-external-auth` examples. Use this shape when your users sign in at
an OpenID or OAuth 2.0 identity provider and you want full control of your
pages and your API without building the identity layer yourself. The source
is in
[`src/main/java/com/udibo/oauth2/examples/externalauth`](src/main/java/com/udibo/oauth2/examples/externalauth).

The layout matches `app-with-own-auth`: the same `/auth/*` BFF routes, the
same `/api/*` routes and the same scope handling. Diff the two packages to see
what changes between hosting sign-in yourself and delegating it.

### What this example includes

- **OAuth2 client**: a `DirectClient` with a client secret and the identity
  provider's endpoints named up front, so the app starts without the
  provider running. Code exchanges and refreshes go over the network.
- **BFF** at `/auth/*`, served by `BffServlet`. `/auth/login` sends the
  browser to the identity provider's `/oauth2/authorize`, and
  `/auth/callback` exchanges the returned code server-side.
- **Resource server** over an `IntrospectionTokenReader` that checks tokens
  at the identity provider's `/oauth2/introspect` (RFC 7662).
- **Protected routes** with scope gates: `/api/me` (any valid token),
  `/api/write` (`write`) and `/api/admin` (`admin`), each behind
  `BffProtectFilter`.
- **BFF CSRF protection left on** (the default). The page's `fetch` calls
  send the `x-csrf` header themselves. This matters most for the proxied
  route below: a catch-all proxy is exactly what you do not want to expose
  without it.
- **A proxied route to a separate API** at `/remote-api/*`, served by
  `BffProxyServlet` over `Bff.proxy`. The `/api/*` routes are checked in this
  process; this one is forwarded to the `api-service` example on port 8002
  with the session's access token attached. The browser only talks to this
  origin, so there is no CORS to set up and no token in the page.
- **A page** at `/` with sign-in, sign-out and buttons that call each route.
  There is no sign-in form or consent page here: those live at the identity
  provider.

### The migration path is the diff

Against `app-with-own-auth`, two parts change:

1. **The client's transport.** Own auth reaches its own token endpoint in
   process through `AuthorizationServer.localTransport()`; here the
   `DirectClient` reaches the identity provider over HTTP.
2. **The resource server's token reader.** Own auth reads its own token
   store; here an `IntrospectionTokenReader` asks the identity provider.

Everything the identity provider owns goes away: `/oauth2/*`, `/login`,
`/consent`, `/device` and the user store.

### Running it

By default this app uses the `app-with-own-auth` example on port 8001 as its
identity provider, which already registers
`http://127.0.0.1:8003/auth/callback` for the `spa` client. From `java/`:

```bash
# Terminal 1: the identity provider
./gradlew :examples:runAppWithOwnAuth

# Terminal 2: this app
./gradlew :examples:runAppWithExternalAuth

# Terminal 3 (optional): the separate API behind /remote-api/*,
# introspecting at the same identity provider
AUTH_SERVER_URL=http://127.0.0.1:8001 CLIENT_ID=spa CLIENT_SECRET=spa-secret \
  ./gradlew :examples:runApiService
```

Open <http://127.0.0.1:8003/> and sign in as `admin` or `user` (password
`password`). Every route answers `200` for `admin`. For `user`, `/api/admin`
answers `403` with the RFC 6750 `insufficient_scope` error, because the
identity provider narrowed the granted scope to `read write`. Without
terminal 3 the page still works; only the `/remote-api/private` button
answers `502`.

Configuration is read from the environment and checked at startup, which
lists every invalid variable at once. Every variable is optional; the
defaults pair this app with the local examples.

| Variable            | Default                     | Meaning                                                               |
| ------------------- | --------------------------- | --------------------------------------------------------------------- |
| `PORT`              | `8003`                      | Port to listen on (`0` picks a free one)                              |
| `HOST`              | `127.0.0.1`                 | Interface to bind (an IP address)                                     |
| `PUBLIC_URL`        | `http://127.0.0.1:${PORT}`  | Origin of this app; `${PUBLIC_URL}/auth/callback` is the redirect URI |
| `IDP_BASE_URL`      | `http://127.0.0.1:8001`     | Origin and issuer of the identity provider                            |
| `IDP_CLIENT_ID`     | `spa`                       | Client this app is registered as                                      |
| `IDP_CLIENT_SECRET` | `spa-secret`                | Secret for `IDP_CLIENT_ID`                                            |
| `API_SERVICE_URL`   | `http://127.0.0.1:8002/api` | Separate API that `/remote-api/*` forwards to                         |

### Tests

`ExternalAuthAppTest` starts the app on a free port over a stub token reader
and a stub transport for the API service (`ExternalAuthParts`), seeds BFF
sessions with `BffTesting.createTestSession`, and calls the routes. The
introspection wire format is covered by the library's own tests, so these
focus on routing, scope gates, CSRF, the proxy and the configuration.

### What to change for production

- **Set every variable above for your deployment**, and register
  `${PUBLIC_URL}/auth/callback` with the identity provider, which refuses any
  redirect URI it does not know.
- **Serve HTTPS and drop `allowLoopbackHttp` and `allowPrivateNetwork`** once
  the identity provider is public.
- **Choose the BFF's two stores for your deployment.** `MemorySessionStore`
  and the in-memory auth request storage keep sessions and pending sign-ins
  in this one process: a restart signs everyone out, and with more than one
  instance a session or a callback served by another instance is unknown.
  Use the encrypted cookie stores or stores over a shared database, checked
  with the contract tests in the `testing` artifact.
- **Decide whether to cache introspection answers.** The reader asks the
  identity provider on every request. `cacheTtl` reuses an active answer for
  at most five minutes; until then a revoked token, or one whose user lost a
  permission, still works.
- **Resolve the user from UserInfo or the ID token** if your identity
  provider is an OpenID provider. Introspection is meant for resource
  servers; the example's `resolveUser` uses it only because the local
  identity provider issues no ID tokens.
- **Sign the user out at the identity provider too.** "Sign out" ends only
  the BFF session; also send the user to the provider's end-session endpoint
  so the next sign-in shows its form instead of signing in silently.
