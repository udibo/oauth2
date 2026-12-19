# `api-service` example

Use this Hono service when a separate issuer supplies bearer tokens and
your API has no sign-in screen. The service asks the issuer to validate a
token, then checks the scope required by the route.

Start with two requests. Call `GET /api/private` without a token and
expect 401. Then call `GET /api/write` with an active read-only token
and expect 403. [Compare the bearer challenges](../../../docs/guides/protect-an-api.md#what-failures-look-like-on-the-wire)
before deciding whether to sign in again or request another scope.

## What this example includes

- `HonoResourceServer` with `IntrospectionTokenReader` validating bearer tokens
  against the external IDP's `/oauth2/introspect` endpoint (RFC 7662).
- API routes demonstrating different scope requirements:
  - `GET /api/public` — no token required
  - `GET /api/private` — any valid token
  - `GET /api/write` — token must carry `write` scope
  - `GET /api/admin` — token must carry `admin` scope
- An interactive `GET /` walkthrough for the four grants enabled by the
  companion `app-with-own-auth/` example. Try authorization code, client
  credentials, refresh token or device code, then test the resulting
  access token against `/api/*`.
- A dev-only `/dev/callback` redirect target and `/dev/token` proxy so the
  homepage can exercise the auth-code flow with server-side client credentials.
  They attach the client secret to whatever the caller posts and need no
  sign-in, so `main.ts` mounts them only with `DEV_ROUTES=1`, and `config.ts`
  refuses that flag unless `PUBLIC_URL` and `HOST` are loopback. `pnpm start`
  and `pnpm dev` set it from `dev.env`; anything else that runs `serve.ts`
  gets no `/dev/*` routes.
  Displayed curl commands use a client-secret placeholder for local terminal
  use. Real api-services don't host these. The auth-code flow uses PKCE
  (required by default under OAuth 2.1, even for confidential clients): the
  homepage mints a verifier, stashes it in an HttpOnly cookie, and puts only the
  S256 challenge in the authorize URL; `/dev/callback` reads the verifier back
  to complete the token exchange.
- Tests that stub `tokenReader.getToken` directly (no introspection wire format
  faked in test code — the framework owns that).

## Running it

This example is a pnpm workspace member that depends on the package through
`@udibo/oauth2: workspace:*`, which resolves to the package's built `dist/`.
From the `typescript/` directory of the repository, install and build once:

```bash
pnpm install
pnpm build
```

By default this example points at `app-with-own-auth/` on port 8001 as its IDP.
Start both:

```bash
# Terminal 1 — the IDP
pnpm --filter example-app-with-own-auth start

# Terminal 2 — this service
pnpm --filter example-api-service start
```

Then open <http://localhost:8002/>. `pnpm --filter example-api-service dev`
restarts the service when a file changes (`node --watch`).

Configuration is read from the environment by `config.ts`, which validates it
at startup and lists every invalid variable at once. Every variable is optional;
the defaults pair this service with the local `app-with-own-auth` example.

| Variable          | Default                 | Meaning                                              |
| ----------------- | ----------------------- | ---------------------------------------------------- |
| `PORT`            | `8002`                  | Port to listen on (`0` picks a free one)             |
| `HOST`            | `127.0.0.1`             | Interface to bind; set `0.0.0.0` to listen on all    |
| `PUBLIC_URL`      | `http://localhost:PORT` | Origin of this service, used to build `redirect_uri` |
| `AUTH_SERVER_URL` | `http://localhost:8001` | Origin of the identity provider                      |
| `CLIENT_ID`       | `spa`                   | Client this service introspects tokens as            |
| `CLIENT_SECRET`   | `spa-secret`            | Secret for `CLIENT_ID`                               |
| `DEV_ROUTES`      | unset (`1` in `dev.env`) | `1` mounts `/dev/*`; refused unless `PUBLIC_URL` and `HOST` are loopback |

Run the tests with `pnpm --filter example-api-service test`. They stub
`tokenReader.getToken` and call the app in-process; `serve.test.ts` also starts
the real Node server on a free port.

## What to change to make this production-ready

The example deliberately skips operational concerns to keep the OAuth2 wiring
readable. When you copy this to a real project:

- **Replace the demo credential defaults in `config.ts`.** `CLIENT_ID` and
  `CLIENT_SECRET` fall back to the demo client so the example stands up without
  setup; a real deployment sets them from your secret store and drops the
  fallbacks so a missing value fails at startup.
- **Register the service for introspection.** Confirm that the issuer
  allows this client to check the intended access tokens. The example
  authenticates the introspection request with `CLIENT_ID` and
  `CLIENT_SECRET` at `/oauth2/introspect`. If the issuer advertises a
  different path, update the endpoint in `oauth2/server.ts`.
- **Drop the demo `/` walkthrough, the `/dev/*` mount and `dev.env`.** Token
  acquisition is a client-app concern; this service shouldn't host it.
- **Choose how long an active answer can be reused.** This example
  disables caching by leaving `cacheTtlMs` unset. The next lookup can
  see a revocation once the issuer reports the token as inactive.
  Caching can delay that result until the entry expires.
- **Add rate limiting and logging** on `/api/*` — both standard hardening,
  neither shown here.
- **Wire OpenTelemetry / your tracing system** through the resource server's
  `getContext(c)` so you can correlate API calls back to the client and user
  that made them.
- **Check how the issuer identifies people.** The example maps `sub`
  to a user because the paired development server omits it for tokens
  without a user. Another issuer may put a client ID in `sub`. Check
  both grant types before using this mapper. For an API that only
  needs client identity, omit `getUser`. For user-only actions, refuse
  requests without a verified user.

The introspection wire format itself is covered by
`@udibo/oauth2/server/resource`'s `IntrospectionTokenReader` — you do not write
that code yourself, just the `getClient` / `getUser` projection mappers in
`oauth2/server.ts`.
