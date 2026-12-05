# `app-with-own-auth` example (Rust)

One axum process that runs its own authorization server, sign-in pages, a
backend-for-frontend (BFF) and a resource server: the app is also the
identity provider. It is the Rust port of the TypeScript
`examples/hono/app-with-own-auth`, with server-rendered pages in place of the
React front end.

Use this shape when you want to own the sign-in flow, the consent screen and
the user data, with no outside identity provider, and to issue your own
tokens to other clients as well as power your own pages.

## What this example includes

- **Authorization server** at `/oauth2/*`, mounted with
  `udibo_oauth2_axum::authorization::AuthorizationRoutes`: `/authorize`,
  `/token`, `/revoke`, `/introspect` and `/device_authorization`. Grants:
  authorization code with PKCE, refresh token, client credentials and device
  authorization (RFC 8628).
- **Sign-in page** at `/login`, over the identity service's `sign_in`, with
  two seeded users: `admin` and `user`, both with the password `password`.
- **Sign-up page** at `/create-account`. It creates the user, signs them in
  and hands back to the OAuth2 flow: it resumes an authorize URL in flight,
  or starts a fresh `/auth/login` through `Bff::login_continuation` when the
  page is reached directly.
- **Password reset** at `/forgot-password` and `/reset-password`, through
  `udibo_oauth2_identity::service::IdentityService`. The request form answers
  the same for any address. The link is single use, and the form checks it
  without spending it. A completed reset signs the user out everywhere: their
  IDP sessions and BFF sessions end, their codes and device approvals not
  yet exchanged are revoked, and so is every access and refresh token issued
  to them. There is no mailer: links are printed to the console
  (`identity::Mailbox`); a real app puts its mailer in the two delivery
  hooks.
- **Email verification** at `/verify-email`. Sign-up with an email sends a
  verification link. The link verifies only from a session for the account it
  was sent for; anyone else is asked to sign in, and the link stays usable.
- **Consent page** at `/consent`. The decision is recorded server-side, once,
  bound to the user, client and scope and keyed by a short-lived cookie, and
  never rides the authorize URL, which the client builds. The granted scope
  is narrowed to what the user may grant, so `user` cannot reach
  `/api/admin`.
- **Re-authentication for `prompt=login` and `max_age`.** The authorize hook
  reports when the IDP session signed in as `auth_time`, and counts the
  sign-in as fresh only when it was made for this exact authorize URL in the
  last ten minutes; otherwise it sends the user to `/login`.
- **Device verification page** at `/device` for the device flow. The
  approval stores the requested scope narrowed to what the user may grant.
- **Per-user scope cap** in the token policy (`server::DemoTokenPolicy`):
  every grant asks the policy's `accepted_scope` for the scope of a user
  token, so no flow can issue a user more than they may grant, even if a
  page forgets to narrow it.
- **BFF** at `/auth/*`, mounted with `udibo_oauth2_axum::bff::BffRoutes`. Its
  `DirectClient` has a client secret and reaches the token endpoint
  in process (`server::LocalHttpClient`), with no socket round trip. This
  server issues no ID tokens, so its `ResolveUser` reads the user from the
  shared token store; a BFF in front of another OpenID provider would call
  its UserInfo endpoint there.
- **Resource server** reading the same token store, so a bearer token is
  checked without introspection. `/api/me`, `/api/write` and `/api/admin`
  sit behind `BffRoutes::protect`, which turns the session cookie into a
  bearer token and requires a scope.
- **Home page** at `/` with sign-in, sign-out and buttons that call each API
  endpoint, showing how scope governs access.

Codes and device approvals are bound to the IDP session that granted them
(`server::SessionBoundCodes`, `server::SessionBoundDevices`), so a password
reset that ends the session also refuses a code or approval saved while it
ran. A database keeps the user and session ids on the row instead.

## Running it

From `rust/`:

```bash
cargo run -p example-app-with-own-auth
```

It prints `Listening on http://127.0.0.1:8001`. Open
<http://localhost:8001>, sign in as `admin` or `user` with the password
`password`, and call the API endpoints. To try the device flow:

```bash
curl -s -u spa:spa-secret -d 'scope=read write' \
  http://localhost:8001/oauth2/device_authorization
```

Open the `verification_uri` it answers, enter the `user_code` and approve,
then exchange the `device_code`:

```bash
curl -s -u spa:spa-secret \
  -d 'grant_type=urn:ietf:params:oauth:grant-type:device_code' \
  -d "device_code=$DEVICE_CODE" \
  http://localhost:8001/oauth2/token
```

The configuration comes from the environment, and every variable is
optional:

| Variable              | Default                     | Meaning                                                    |
| --------------------- | --------------------------- | ---------------------------------------------------------- |
| `PORT`                | `8001`                      | The port to listen on                                      |
| `HOST`                | `127.0.0.1`                 | The address to listen on                                   |
| `PUBLIC_URL`          | `http://localhost:${PORT}`  | The issuer and the origin the browser uses                 |
| `API_SERVICE_ORIGIN`  | `http://localhost:8002`     | The `api-service` example, registered as a redirect origin |
| `EXTERNAL_APP_ORIGIN` | `http://localhost:8003`     | The `app-with-external-auth` example, likewise             |

With the defaults, the Rust `api-service` example on port 8002 accepts this
app's tokens through introspection.

Everything is in memory and is lost when the process stops.

## Tests

```bash
cargo test -p example-app-with-own-auth
```

`tests/app.rs` ports the TypeScript example's `main.test.ts` case for case
and drives the router in process. Where the TypeScript cases spy on a store
to run a password reset in the middle of a code exchange, a device approval
or a refresh, these pause the request at one of the example's `seams`
instead. `seams` exists for those tests; an application has no use for it.

## How it differs from the TypeScript example

- Pages are rendered on the server; there is no React front end or Vite
  build.
- The IDP session that started an authorize request is carried in a Tokio
  task-local (`server::ISSUER_SESSION`), where TypeScript uses
  `AsyncLocalStorage`.
- Credentials live in `identity::DemoUsers`, the example's
  `IdentityUserStore`, since the Rust `MemoryUserService` has no credential
  setter; `/login` signs in through `IdentityService::sign_in`.
- The BFF reaches the token endpoint through `server::LocalHttpClient`, an
  `HttpClient` that calls the server's handlers, where TypeScript uses
  `localAuthServerFetch`.
