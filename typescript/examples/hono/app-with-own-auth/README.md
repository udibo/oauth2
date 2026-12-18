# Hono OAuth2 server with sign-in and a protected API

This [Hono](https://hono.dev/) app runs an OAuth2 authorization server,
a backend for frontend (BFF) and a resource server in one process. Use it
when your application owns user data, login and consent. The server issues
tokens for the web app and for separately registered clients.

If your application signs people in elsewhere, start with
[the external issuer example](../app-with-external-auth/README.md).
It keeps the BFF and resource server and delegates sign-in to a provider.

## What this example includes

- **Authorization server** (`HonoAuthorizationServer`) mounted at `/oauth2/*`
  with the standard endpoints: `/authorize`, `/token`, `/revoke`, `/introspect`,
  `/device_authorization`, plus `/.well-known/oauth-authorization-server`
  metadata.
- **Supported grants**: authorization code (with PKCE), refresh token, client
  credentials, and device authorization (RFC 8628).
- **Real login UI** at `/login` backed by the `MemoryUserService` (seeded with
  two demo users: `admin` and `user`, both `password`).
- **Sign-up UI** at `/create-account` that creates a user, auto-signs-in, and
  hands back to the OAuth2 flow — _resuming_ an in-flight authorize URL or
  _starting_ a fresh `/auth/login` when reached as a normal entry point. This is
  the handoff `routes/login.ts` (only ever reached mid-authorize) never has to
  do, and it's why the example ships it: an own-auth app almost always owns
  sign-up too. (The BFF lifts that decision into the library itself as
  `bff.loginContinuation()`.)
- **Password reset** at `/forgot-password` + `/reset-password` — the library's
  `IdentityService` flow end to end: an enumeration-safe request form mints a
  single-use, expiring token (hashed at rest via `MemoryTokenFlowStore`), the
  consume form validates without burning the token, and a completed reset
  signs the user out everywhere: it ends their IDP sessions and BFF sessions,
  their codes and device approvals not yet exchanged, and every access and
  refresh token issued to them, for every client, so a copied session cookie,
  refresh token, callback URL or approved device code stops working. No email
  transport in the example — the
  reset link is logged to the server console; a real app swaps the two delivery
  hooks in `oauth2/identity.ts` for its mailer.
- **Email verification** at `/verify-email` — sign-up with an email mints a
  verification link (also console-logged) whose consumption marks the user
  verified, with distinct expired vs. invalid outcomes. The link verifies only
  from a session for the account it was sent for; anyone else is asked to sign
  in and the link stays usable.
- **Real consent UI** at `/consent` that records the user's decision in a
  server-side one-time record (keyed by a short-lived cookie, bound to the
  user/client/scope) before redirecting back to `/oauth2/authorize` — the
  decision never rides the authorize URL, which the client builds and could
  forge. The consent handler narrows the granted scope to the user's `maxScope`
  field — so an `admin`-only endpoint rejects tokens issued for the regular
  `user`.
- **Re-authentication for `prompt=login` and `max_age`.** The authorize
  handler in `main.ts` reports when the IDP session signed in as `auth_time`.
  It reports `reauthenticated: true` only when that session signed in for this
  exact authorize URL within the last ten minutes, and otherwise sends the user
  to `/login`, which records the URL it returns to on the new session.
- **Device-verification UI** at `/device` for the RFC 8628 device flow. The
  approval stores the requested scope narrowed to the user's `maxScope`.
- **Per-user scope cap** in the token policy (`oauth2/server.ts`): every grant
  asks `tokenPolicy.acceptedScope` for the scope of a user token, so no flow can
  issue a user more than their `maxScope`, even if a page forgets to narrow it.
- **BFF** (`HonoBff`) mounted at `/auth/*` wrapping a `DirectClient` with a
  client secret against the in-process auth server via `localAuthServerFetch` —
  no socket roundtrip for token exchanges. Its `resolveUser` hook populates
  `session.user` after the code exchange by looking the user up through the
  shared in-process `tokenService` — this auth server is OAuth2-only (no
  `id_token`), so the BFF can't decode claims from a JWT; a BFF talking to a
  separate OIDC provider would call `/userinfo` (or introspection) here instead.
- **Resource server** (`HonoResourceServer`) sharing the auth server's
  in-process `tokenService` so bearer-token validation skips introspection
  entirely.
- **Interactive SPA homepage** at `/` with sign-in, sign-out, and endpoint-call
  buttons that show how scope governs access.

## Running it

This example is a pnpm workspace member that depends on the package through
`@udibo/oauth2: workspace:*`, which resolves to the package's built `dist/`.
From the `typescript/` directory of the repository, install and build once, then start it:

```bash
pnpm install
pnpm build
pnpm --filter example-app-with-own-auth start
```

Then open <http://localhost:8001/>. Use
`pnpm --filter example-app-with-own-auth dev` to restart on file changes
(`node --watch`). The `api-service` and `app-with-external-auth` examples use
this app as their identity provider.

Configuration is read from the environment by `config.ts`, which validates it
at startup and lists every invalid variable at once. Every variable is optional.

| Variable              | Default                 | Meaning                                                              |
| --------------------- | ----------------------- | -------------------------------------------------------------------- |
| `PORT`                | `8001`                  | Port to listen on (`0` picks a free one)                             |
| `HOST`                | `127.0.0.1`             | Interface to bind; set `0.0.0.0` to listen on all                    |
| `PUBLIC_URL`          | `http://localhost:PORT` | Origin of this app; it is the OAuth2 issuer and base of emailed links |
| `API_SERVICE_ORIGIN`  | `http://localhost:8002` | Origin of `api-service`, whose `/dev/callback` redirect is registered  |
| `EXTERNAL_APP_ORIGIN` | `http://localhost:8003` | Origin of `app-with-external-auth`, whose `/auth/callback` is registered |

Run the tests with `pnpm --filter example-app-with-own-auth test`. The main
suite drives the whole sign-in, consent, device, reset and verify flows
in-process through `app.request()`; `serve.test.ts` starts the real Node server
on a free port.

## Check the Hono routes without a listener

After the build, save this as `check.mts` next to `main.ts` and run
`node check.mts` with Node.js 22.18 or later. It loads the same Hono app
the server uses. [Hono's request helper](https://hono.dev/docs/guides/testing)
lets the test read the authorization server metadata and try the protected
profile route without a browser session.

```ts
import assert from "node:assert/strict";
import app from "./main.ts";
import { config } from "./config.ts";

const metadata = await app.request("/oauth2/.well-known/oauth-authorization-server");
assert.equal(metadata.status, 200);
const document = await metadata.json();
assert.equal(document.issuer, config.publicUrl);
assert.equal(document.token_endpoint, config.publicUrl + "/oauth2/token");
const profile = await app.request("/api/me");
assert.equal(profile.status, 401);
console.log(metadata.status, profile.status);
```

The expected output is `200 401`. Anyone can read the metadata. The BFF
requires a session to return the user's profile.

The `/oauth2` mount puts the metadata route under the same prefix. Clients
that discover a root issuer request `/.well-known/oauth-authorization-server`
at the origin. For those clients, also serve `authServer.metadataHandler()`
there and test that the advertised endpoints match their public URLs.
See [discovery metadata](../../../docs/guides/host-an-authorization-server.md#discovery-metadata)
for the fields a client uses.

## What to change to make this production-ready

- **Replace `MemoryUserService`, `MemoryClientService`, `MemoryTokenStore`,
  `MemoryAuthorizationCodeService`, and `MemoryDeviceAuthorizationService`**
  with DB-backed implementations of the corresponding interfaces
  (`UserService`, `ClientService`, `TokenStore`,
  `AuthorizationCodeService`, `DeviceAuthorizationService`).
  `oauth2/server.ts` shows the shape: its session-bound code and device
  services implement those interfaces by wrapping a store, rather than
  extending one. Your token store's `exchangeCode` and `exchangeDeviceCode`
  must claim the code or approval and save the token in one step. The contract
  test runners in `@udibo/oauth2/testing/contract` will verify your
  implementations conform.
- **Replace the BFF's `MemorySessionStore` and
  `MemoryAuthRequestStorageFactory`**, which keep sessions and pending sign-ins
  in this one process. The stateless choices that ship are
  `EncryptedCookieSessionStore` and `EncryptedCookieAuthRequestStorage`
  (AES-GCM cookies, in `@udibo/oauth2/hono/bff`): give each store instance a
  secret of its own, used by no other app; every instance that shares a
  store's secret can read its cookies. For
  server-side storage (Redis, Postgres, …), implement `SessionStore` and
  `AuthRequestStorageFactory` —
  `runSessionStoreContractTests` and `runAuthRequestStorageContractTests`
  verify your implementations conform.
- **Remove the `secure: false` cookie overrides** — the BFF cookie defaults to
  `secure: true`, and the `idp_session` cookie in `sessions.ts` also hardcodes
  `secure: false`. The example sets `false` only so it works over local HTTP;
  production should always be HTTPS. (The in-memory `sessions` Map in
  `sessions.ts` is also a demo store — replace it alongside
  `MemorySessionStore`.)
- **Set `PUBLIC_URL` (the issuer) to your deployed HTTPS origin** and register
  your real clients' redirect URIs in place of the companion-example origins in
  `oauth2/server.ts`. The localhost defaults ship with the demo because the
  example must stand up without setup.
- **Persist consent decisions per `(userId, clientId, scope)`** so users aren't
  re-prompted on every login. The example always shows the consent screen for
  visibility.
- **Calibrate the password work factor** if you stick with the built-in PBKDF2
  helper — `new PasswordIdentityService({ iterations })`, defaulting to 600,000
  — or swap it for argon2id / scrypt through the `PasswordHasher` seam.
  Persist the credential's `params` field either way: it records the algorithm
  and work factor, which is what lets the factor be raised later and applied one
  login at a time instead of by a forced reset.
- **Keep `markEmailVerified` bound to the address the link was minted for.**
  This example's store compares the second argument with the account's current
  address and verifies nothing when they differ; a DB-backed store predicates
  its update on the id **and** the email in the same way.
- **Keep a password reset ending every session.** `appSessions` in
  `oauth2/identity.ts` ends the IDP sessions, destroys the user's BFF sessions
  through the session store's `destroyByLogout({ sub })`, revokes the user's
  pending codes and device approvals through by-user indexes
  (`SessionBoundCodeService` and `SessionBoundDeviceService` in
  `oauth2/server.ts`, which wrap the memory stores), and then revokes the user's tokens with
  `tokenService.revokeByUser`. Give your code and device stores the same
  indexes (delete every row for the user id), implement `revokeByUser` on your
  token store, keep your token store's `exchangeCode` and `exchangeDeviceCode` claiming
  from the code and device stores so each exchange claims and stores in one
  step, and give your session store
  `destroyByLogout`. Each
  code and device approval also records the IDP session that granted it
  (`issuerSession`, entered for `/oauth2/authorize` and `/device` in
  `main.ts`) and exchanges only while that session is live.
  `EncryptedCookieSessionStore` keeps no server-side record, so it cannot end
  a user's sessions: with it, revoking the tokens is what makes
  `bff.protect()` refuse a stale cookie, and the cookie's cached user claims
  live until it expires.
- **Add CSRF protection on `/login`, `/create-account`, and `/consent`** — the
  example omits it for readability. Use Hono's CSRF middleware or a similar
  pattern. The BFF itself ships CSRF protection on by default (a required
  `x-csrf` header on credentialed requests); this example passes `csrf: { enabled: false }`
  only because the homepage uses hand-written `fetch` calls. Real SPAs use the
  React adapter (or the `BffClient`'s wrapped `fetch`), which sends the header
  automatically — so drop the override and keep the secure default.
- **Add rate limiting** on `/login`, `/create-account`, `/forgot-password`,
  `/oauth2/token`, and any other endpoint that gates authentication or token
  issuance.
- **Wire real email transport** — the reset and verification flows are complete
  (token lifecycle, enumeration safety, session revocation), but delivery is
  console-only: replace the two hooks in `oauth2/identity.ts` with your mailer.
  Enqueue the send instead of awaiting your mail provider in-request: the
  forgot-password response body is enumeration-safe, but an awaited send would
  make response _timing_ reveal which emails have accounts. Add MFA, lockout,
  and captcha as needed. `DefaultRateLimiter` and `DefaultAccountLockout` require a `store`:
  give them a `RateLimitStore` and a `LockoutStore` that every instance
  shares, or `MemoryRateLimitStore` and `MemoryLockoutStore` for a single
  process only.
- **Wire OpenTelemetry / your tracing system** through the auth server's request
  handlers and the BFF's middleware so you can correlate sign-ins to sessions to
  API calls.
- **Rotate signing keys** if/when you swap opaque tokens for JWT access tokens.
  The current `MemoryTokenStore` issues opaque tokens validated through the
  token service — JWT support is a future addition.

## Trusted-first-party SPA shortcut

The example's consent handler shows the consent page even for its own SPA so the
per-user scope-narrowing behaviour stays visible. If all your clients are
first-party you can skip consent two ways:

- **Omit `handleConsent` entirely.** With no handler the framework treats the
  request as consented and grants the accepted scope without a prompt — the
  simplest path when you don't need to narrow scope at the consent step.
- **Auto-approve inside `handleConsent`** when you still want to cap scope per
  user. Replace the `if (decision === undefined)` branch in `main.ts`'s
  `handleConsent` with:

  ```ts ignore
  if (!requestedScope) return Promise.resolve({ approved: true });
  return Promise.resolve({
    approved: true,
    scope: requestedScope.intersection(new Scope(u.maxScope)),
  });
  ```

Third-party clients (apps your users authorize to access their data on your
behalf) should always go through the full consent screen.

## Variation: standalone IDP without an app frontend

If you're running an IDP that serves _other_ applications and doesn't have its
own SPA, omit the `HonoBff` and the `/api/*` mount:

- Drop the `HonoBff` construction in `oauth2/server.ts`.
- Drop the `bff` export.
- Drop `app.route("/auth", bff.routes())` and `app.route("/api", api)` in
  `main.ts`.
- Optionally drop `routes/api.ts`, `routes/home.ts`, and the SPA-side homepage
  UI.

What remains is a pure RFC 6749 issuer that other apps point their
`IntrospectionTokenReader` at. See `api-service/` for the consuming side.
