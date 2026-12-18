# React Router app with auth preconfigured

Your app: a [React Router](https://reactrouter.com/) **framework mode** app with
server-side rendering, served by a [Hono](https://hono.dev/) server on Node
through [`react-router-hono-server`](https://github.com/rphlmr/react-router-hono-server),
built with Vite, Tailwind CSS 4 and the React Compiler. A complete
authentication layer from [`@udibo/oauth2`](https://github.com/udibo/oauth2) is
already wired up:

- **Sign-up, sign-in, sign-out, and a protected page** work out of the box.
- **The browser never holds a token.** The server runs the OAuth2
  Backend-For-Frontend (BFF) pattern: tokens live in a server-side session
  behind an HttpOnly cookie, and the app reads auth state through the
  `@udibo/oauth2/react` adapter (`OAuth2Provider`, `useOAuth2`).
- **Pages render signed in on the first paint.** The server reads the BFF
  session for each request (`bff.readSession`), passes it to React Router
  through the load context, and the root route seeds `OAuth2Provider` with it,
  so there is no signed-out flash and no session probe on load.
- **You own the identity layer.** An embedded OAuth2 authorization server issues
  the tokens, and the app's own `/login` and `/signup` pages are the credential
  surface (via the library's `IdentityService`). No third-party IdP in the loop.
- **The auth pages use the package's own components.** Sign-in, sign-up, and
  both password-reset pages render `@udibo/oauth2/react/components`
  (`SignInForm`, `SignUpForm`, `RequestPasswordResetForm`, `ResetPasswordForm`),
  so you inherit their accessibility — programmatic labels, `aria-invalid` /
  `aria-describedby`, focus moved to the first errored field, a re-announced
  error summary — instead of hand-rolling it. They ship unstyled with per-slot
  `className` hooks; theme them, or pass a function as `children` to keep the
  wiring and own the markup.

## Scaffold

Copy this directory, or:

```bash
npx degit udibo/oauth2/typescript/templates/react-router my-app
```

### Point `@udibo/oauth2` at a published version

Inside this repository `package.json` depends on the package through
`"@udibo/oauth2": "workspace:*"`, which resolves to the repository's own build.
Everything else in `package.json` is a plain version range, so a copy outside
the workspace needs one edit: install the current published release, which
replaces that line with its version range.

```bash
pnpm add @udibo/oauth2@latest
```

Tests use MSW 3, which Vitest 5 does not list among its accepted peer ranges.
If your package manager warns about it, allow it (pnpm:
`peerDependencyRules.allowedVersions` for `@vitest/mocker>msw` set to `3`) or
pin `msw` to a 2.x release.

## First run

Requires Node 24.2 or later.

```bash
pnpm install
pnpm dev      # http://localhost:8000, with hot reloading
```

Open <http://localhost:8000/>, click **Dashboard**, and sign in as the seeded
demo user (`demo@example.com` / `password`) — or create an account and watch the
server console for the email-verification link.

For production:

```bash
pnpm build
pnpm start    # node build/server/index.js
```

Other scripts:

```bash
pnpm test        # server tests (no build or network) and component tests (jsdom + MSW)
pnpm typecheck   # react-router typegen, then tsc
```

In development, editing a server file reloads the server module, which resets
the in-memory stores (accounts and sessions) — sign in again after a server
change.

## Check a protected loader

A React Router loader can stop a signed-out request before the server
renders the dashboard. Use [redirectDocument](https://reactrouter.com/api/utils/redirectDocument)
for login so the browser follows the backend redirect out of the router.
Pass the local path and query as a single `return_to` value. A user
who starts on the billing tab should land back on that tab.

After installing this template, save the following as `check.mts` next
to `package.json` and run `node check.mts`. It uses the template's
`requestContext` and a fresh [RouterContextProvider](https://reactrouter.com/api/utils/RouterContextProvider)
for each simulated request. This small guard returns the redirect response
for inspection. The dashboard loader throws that response to stop route
processing.

```ts
import { RouterContextProvider, redirectDocument } from "react-router";
import type { SessionState } from "@udibo/oauth2/client";
import { requestContext } from "./app/context.ts";

function dashboard(request: Request, context: RouterContextProvider) {
  if (context.get(requestContext).session.isAuthenticated) return null;
  const { pathname, search } = new URL(request.url);
  return redirectDocument(
    `/auth/login?return_to=${encodeURIComponent(pathname + search)}`,
  );
}

function check(session: SessionState) {
  const context = new RouterContextProvider();
  context.set(requestContext, { session, demoAccount: false });
  const request = new Request("https://app.example/dashboard?tab=billing");
  return dashboard(request, context);
}

const signedOut: SessionState = {
  isAuthenticated: false,
  user: null,
  sessionExpiresIn: null,
  logoutUrl: null,
};
const response = check(signedOut);
if (!response || response.headers.get("x-remix-reload-document") !== "true") {
  throw new Error("Expected a document redirect");
}
const login = new URL(
  response.headers.get("Location") ?? "",
  "https://app.example",
);
if (login.origin !== "https://app.example") {
  throw new Error("Login must stay on the app origin");
}
const active = check({
  ...signedOut,
  isAuthenticated: true,
  user: { sub: "42" },
});
if (active !== null) throw new Error("Signed-in requests should continue");
console.log(
  response.status,
  login.pathname,
  login.searchParams.get("return_to"),
);
```

Expect `302 /auth/login /dashboard?tab=billing`. A signed-in request
continues without a redirect. Run
`pnpm test app/routes/dashboard.test.tsx` to check the actual route
loader and the request to the protected API.

On the server, `server/load-context.ts` gets the session from
`bff.readSession(c)`. Keep that lookup inside the request. The example
session values belong only in tests. A production routing rule must send
`/auth/*` to the BFF before React Router handles the rest of the app.
Preserve the query string through your proxy and test a deep link after
deployment. Check permissions again in the API before returning records.

## Project tour

```
server/
  index.ts               # the server entry: logs requests (query values redacted), mounts the auth
                         #   layer, hands the rest to React Router
  auth.ts                # /oauth2, /auth, /identity, /api as one Hono app (tested with app.request)
  api.ts                 # your protected API (/api/*), guarded by bff.protect()
  config.ts              # zod-validated environment (see below)
  sessions.ts            # the issuer's login session (in-memory demo store)
  load-context.ts        # builds the router context: BFF session + demo-account flag
                         #   + the in-process /identity/* poster for route actions
  identity-post.ts       # reposts a no-JavaScript form to /identity/* with the browser's headers
  oauth2/
    server.ts            # authorization server + BFF + resource server, one process
    identity.ts          # sign-up/sign-in/reset/verify flows + console "mailer"
app/
  root.tsx               # html shell, <OAuth2Provider> seeded from the load context
  context.ts             # the typed router context the server provides
  routes.ts              # layout, home, login, signup, dashboard, verify-email,
                         #   forgot-password, reset-password
  routes/                # one module per page, each with a colocated *.test.tsx
  lib/identity.ts        # posts the login/signup forms to /identity/*
  lib/identity-action.ts # relays /identity/* results from the auth pages' route actions
  oauth2/browser-client.ts  # browser-safe BffClient for the React adapter
test/                    # shared test setup, MSW server, route-stub renderer, server-build stub
```

### How a sign-in flows

1. A signed-out request for `/dashboard` hits the route's `loader`, which
   redirects (a document redirect, so the browser leaves React Router) to the
   BFF's `/auth/login?return_to=/dashboard` before any HTML is sent.
2. The BFF redirects to the authorization server's `/oauth2/authorize`; with no
   issuer session, that bounces to the `/login` page carrying the in-flight
   authorize URL as `return_to`.
3. The login form posts to `/identity/signin`. On success the server opens the
   issuer session and redirects into `bff.loginContinuation(returnTo)`, which
   resumes the authorize URL.
4. The authorize endpoint issues a code to the BFF's `/auth/callback`, which
   exchanges it in-process and stores the tokens in the server-side session —
   the browser gets only the HttpOnly `oauth2_session` cookie and lands back on
   `/dashboard`.

An authorize request with `prompt=login` or `max_age` asks for a fresh sign-in.
The authorize handler in `server/auth.ts` reports when the issuer session signed
in as `auth_time`. It reports `reauthenticated: true` only when the session
signed in for this exact authorize URL within the last ten minutes, and
otherwise sends the user to `/login` again.

**Without JavaScript.** A submit before the page hydrates, or after its bundle
fails to load, is a native form `POST` to the page itself. The sign-in,
sign-up, forgot-password and reset-password routes each export an `action`
that reposts the fields to the matching `/identity/*` endpoint in-process
(`server/identity-post.ts`). Sign-in and sign-up relay the endpoint's redirect
and session cookie, so the browser walks the same chain as step 3 onward; a
failure re-renders the page with the error. The reset page reads its token
from its own URL. The repost carries the browser's own `Origin`,
`Sec-Fetch-Site` and cookies, so the endpoints' same-origin guard refuses a
cross-site post to the page the same way it refuses one sent to `/identity/*`.

Signing out via the header button hits `/auth/logout`, which revokes the refresh
token and clears both sessions.

A completed password reset signs the account out everywhere. `appSessions` in
`server/oauth2/identity.ts` ends the user's issuer sessions, revokes the
authorization codes not yet exchanged and every access and refresh token
issued to them, and destroys their BFF sessions through the session store's
`destroyByLogout({ sub })`, so a session cookie, refresh token or
`/auth/callback` URL copied before the reset stops working. That includes an
account someone registered with the address before its owner recovered it by
reset.

Sign-in, reset and verification requests are throttled per identifier, with
the email's case folded (10 per 15 minutes, then `429` with `Retry-After`), and
an account locks for 15 minutes after 10 consecutive failed passwords.

The loader is what protects the page. A rendering guard such as
`<RequireAuth>` is for client-rendered apps; here the check runs on the server,
and `/api/*` is guarded separately by `bff.protect()`.

## Seed & configuration

**Seeded account** (in-memory, recreated on every restart). It is seeded only
for local development: when `ORIGIN` is a loopback `http` origin
(`localhost`, `127.0.0.1` or `[::1]`), `HOST` is loopback (`127.0.0.1`,
`localhost` or `::1`) and `APP_ENV` is not `production`. Any other origin or
`HOST` skips it, so no known credential ships to a deploy that forgot
`APP_ENV`:

| Email              | Password   | Notes                            |
| ------------------ | ---------- | -------------------------------- |
| `demo@example.com` | `password` | Email already marked as verified |

**Email delivery is the server console.** Sign-up prints the verification link
(`/verify-email?token=…`) to the terminal running the server, and **Forgot your
password?** on the sign-in page prints a reset link (`/reset-password?token=…`)
the same way — both links land on real pages that consume the token. Swap the
two hooks in `server/oauth2/identity.ts` for your mailer.

**Environment variables** (all optional; see `.env.example`, loaded with
`--env-file-if-exists` when a `.env` exists). `server/config.ts` validates them
once at startup and lists every invalid variable at once:

| Variable               | Default                 | Purpose                                                                                                               |
| ---------------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `ORIGIN`               | `http://localhost:8000` | Public origin the app is served from. Issuer, redirect URIs, and emailed links derive from it; https ⇒ Secure cookies. Plain http is accepted for a loopback host only (`localhost`, `127.0.0.1`), since the BFF's `DirectClient` refuses other plain-http endpoints |
| `PORT`                 | `8000`                  | Port `pnpm start` listens on. `pnpm dev` uses the port in `vite.config.ts`                                            |
| `HOST`                 | `127.0.0.1`             | Interface `pnpm start` binds. Set `0.0.0.0` behind a container or proxy that must reach it; that skips the demo user and requires a client secret |
| `APP_ENV`              | `development`           | `production` skips seeding the demo user and requires a client secret. Independent of `NODE_ENV`                      |
| `OAUTH2_CLIENT_SECRET` | `dev-only-secret`       | Secret for the app's OAuth2 client. **Required** (no fallback) when `APP_ENV=production`, or `ORIGIN` or `HOST` is not loopback |

Everything is hermetic: in-memory stores, no database, no external services.

## Going to production

The demo shortcuts to replace before shipping:

- Swap the `Memory*Service` stores (`server/oauth2/server.ts`) and the in-memory
  session `Map` (`server/sessions.ts`) for persistent implementations —
  `@udibo/oauth2/testing/contract` has conformance tests for yours. Keep the
  issuer session's 14-day expiry, which `readSession` enforces.
- **Keep a password reset ending every session.** The code and token stores
  need a way to revoke everything one user holds: `SessionBoundCodeService`
  in `server/oauth2/server.ts` wraps the memory store with a by-user index, and
  the token store implements `revokeByUser`; a database store deletes every row
  for the user id.
  Revoke the codes before the tokens, and keep the code exchange atomic
  (`exchangeCode`), so an exchange running during the reset cannot store
  tokens after they are revoked. Each code also records the issuer session
  that granted it (`issuerSession`, entered for `/oauth2/authorize` in
  `server/auth.ts`) and exchanges only while that session is live; keep that
  id on the code row. The BFF session store
  needs `destroyByLogout({ sub })`, which `MemorySessionStore` implements and a
  stateful store of your own should too.
- **The BFF session store.** `server/oauth2/server.ts` passes `HonoBff` a
  `MemorySessionStore`, separate from the issuer's login `Map` in
  `sessions.ts`, so a restart signs everyone out and a second instance does
  not know the sessions the first holds. Replace it with a shared stateful
  store, or `EncryptedCookieSessionStore` when its
  [revocation and cookie limits](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md#cookies-and-sessions)
  suit your app. That store keeps no server-side record, so a password reset
  cannot destroy its sessions: revoking the user's tokens is then what makes
  `bff.protect()` refuse a stale cookie, and the cookie's cached user claims
  live until it expires.
- **Pending browser login.** The BFF's `authRequestStorage` is a
  `MemoryAuthRequestStorageFactory`, which keeps each pending `state` and PKCE
  verifier in this process, so a callback that reaches another instance fails.
  Replace it with `EncryptedCookieAuthRequestStorage` or a factory over shared
  storage. See
  [environment configuration](https://github.com/udibo/oauth2/blob/main/docs/deploy-across-environments.md)
  for both options.
- Set `OAUTH2_CLIENT_SECRET` — the app refuses to start without it in
  production, on any origin other than loopback or on a `HOST` other than
  loopback, since the development fallback is public in the template source.
- Set `HOST` if something outside the machine must reach `pnpm start`
  directly; it binds `127.0.0.1` by default.
- Wire a real mailer into `server/oauth2/identity.ts`, and replace the
  `MemoryRateLimitStore` and `MemoryLockoutStore` the identity service's
  `DefaultRateLimiter` and `DefaultAccountLockout` use with stores every instance shares;
  the memory stores count for one process only.
- Keep request logs free of credentials. `server/index.ts` turns off
  `react-router-hono-server`'s default logger, which prints each raw query
  string — reset and verification tokens, callback codes — and mounts
  `requestLogger()` from `@udibo/oauth2/hono/log`, which logs every query value
  as `[redacted]`. If you switch to your own logger, record the target from
  `redactedRequestTarget(c.req.url)` instead of the raw URL.
- Serve over HTTPS (cookies become `Secure` automatically via `ORIGIN`).
- Decide how long a sign-in lasts. `sessionMaxAgeMs` in
  `server/oauth2/server.ts` is the single place that says so: it stamps the
  session cookie's `Max-Age` and bounds the session server-side. The template
  states the package default of 14 days explicitly so the knob is visible; raise
  it for a longer "stay signed in", and if you pass your own session store with
  its own maximum age, keep the two in agreement — the BFF refuses a
  configuration whose cookie would expire before the session does.
- Pages that depend on the session send `Cache-Control: private, no-store`
  (the root route's `headers` export). Keep that on any page you render from the
  session.
