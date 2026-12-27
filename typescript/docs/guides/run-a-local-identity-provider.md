# Run a Local Identity Provider

`idp dev` runs a real OAuth2/OIDC authorization server on a port of your
machine, seeded from a JSON file. Point any application at it — in any language
— and sign in without an internet round trip, a shared development tenant, or a
rate limit.

```sh
npm install --save-dev @udibo/oauth2
npx udibo-oauth2 idp dev
```

`udibo-oauth2` is the package's `bin`, so `npx` (or `pnpm exec`) finds it once
`@udibo/oauth2` is installed. To run it once without installing the package, name
the package explicitly: `npx --package @udibo/oauth2 udibo-oauth2 idp dev`. Do
not run `npx udibo-oauth2` where the package is not installed, because `npx`
then offers to download whichever npm package has that bare name.

The protocol behavior is the same `AuthorizationServer` a production deployment
runs: the same grants, the same PKCE enforcement, the same discovery document.
What makes it a development tool is where state lives (a `Map`, dropped when the
process exits) and the `/__admin/` endpoints, which mint tokens for any seeded
user without their password.

> **Development and CI only.** Anyone who can reach this server can sign in
> with a seeded password, and anyone who also holds its admin token can mint a
> token for any seeded user. Never point a production application at it.

To sign a real application in against it, with no account anywhere, follow
[Start from npm, no account](../quickstart.md#start-from-npm-no-account). It
holds the one complete app; [Pair an app with the provider](#pair-an-app-with-the-provider)
below says which provider setting each app option must match.

## What is enforced, and what is only documented

What the server enforces rather than leaving to your discipline:

- **The admin endpoints require a token.** `idp dev` prints one at startup (or
  choose one of at least 16 characters with `IDP_ADMIN_TOKEN`, or
  `--admin-token`, which other local users can see in the process list; a
  token you chose is not printed), and every `/__admin/`
  request must carry it in the `x-admin-token` header. Because that is a custom
  header, a browser has to send a CORS preflight first, which this server never
  answers under `/__admin/` — so a page you happen to visit while developing
  cannot drive the admin API. Admin POSTs must also be `content-type: application/json`, which
  rules out the "simple" request shapes a cross-origin form can send, and any
  request arriving with an `Origin` header is refused outright.
- **A non-loopback bind needs an explicit opt-in.** The default is `127.0.0.1`.
  Binding anything else — `0.0.0.0` in a container, a LAN address — fails unless
  you pass `--unsafe-remote-access`, and when you do, the banner says so, a
  warning goes to stderr, and the one-click sign-in buttons are turned off.
- **On loopback, only this server's own names are answered.** A request whose
  `Host` is not the issuer's host or `localhost`, `127.0.0.1` or `[::1]` on the
  bound port gets `421`, so a web page that points its own domain at
  `127.0.0.1` (DNS rebinding) cannot read the server or use its token
  endpoint. Bound to a specific address beyond loopback, it answers only that
  address and the issuer's host; a wildcard bind such as `0.0.0.0` answers any
  host.
- **The issuer is fixed at startup**, never read from a request's `Host` header,
  so a forged `Host` cannot change what your tokens claim.
- **The sign-in and consent forms carry single-use tokens**, so another site
  cannot sign your browser in or approve a request for you. A consent decision
  applies only to the authorization request it was made on, for two minutes.
- **The pages cannot be framed and run no scripts** (`Content-Security-Policy`,
  `X-Frame-Options: DENY`), and every response carries
  `X-Content-Type-Options: nosniff`.

Everything else is documentation, not enforcement: seeded passwords are
plaintext in a config file and printed in the startup banner, nothing is rate
limited, and handing out tokens is the admin API's whole purpose. Treat the
admin token as a gate that stops accidents, not as a boundary you would put on
the internet. Once the server is bound beyond loopback, anyone on that network
can sign in with a seeded password and use a seeded client secret; the demo
config's are public.

## What you get out of the box

With no config file, the server starts on port 9000 with one user and two
clients, and prints all of it:

```
Listening on http://127.0.0.1:9000
Reachable from: this machine only (loopback)
Issuer: http://127.0.0.1:9000 (derived from the bind address; pin it with --issuer)
Discovery: http://127.0.0.1:9000/.well-known/openid-configuration
Admin token: 4f1c…  (send as the x-admin-token header)

Users:
  alice@example.com  password: password  sub: user-alice

Clients:
  dev-client  secret: dev-secret
    grants: authorization_code, refresh_token, client_credentials
    redirect URIs: http://localhost:3000/callback, ...
    access tokens: opaque
  dev-public-client  public client
```

Endpoints are mounted at the root, so discovery sits exactly where an OIDC
client library looks for it:

| Path                                      | What it is                      |
| ----------------------------------------- | ------------------------------- |
| `/.well-known/openid-configuration`       | OIDC discovery                  |
| `/.well-known/oauth-authorization-server` | RFC 8414 metadata               |
| `/authorize`, `/token`                    | The authorization code flow     |
| `/userinfo`, `/jwks`                      | OIDC issuance                   |
| `/revoke`, `/introspect`                  | RFC 7009 / RFC 7662             |
| `/end_session` (also `/logout`)           | OIDC RP-Initiated Logout        |
| `/login`, `/consent`                      | The browser-facing pages        |
| `/__admin/*`                              | The test control surface        |
| `/`                                       | A status page listing all of it |

Most client libraries need nothing but the issuer. If yours wants explicit
endpoints, read them from the discovery document rather than hardcoding them.

### The issuer is fixed at startup

The issuer is resolved once, when the server starts: `"issuer"` from the config
(or `--issuer`) if you set one, otherwise the bind address — so the default is
`http://127.0.0.1:9000`. It is deliberately **not** derived from each request's
`Host` header, which a client controls and can forge.

The practical consequence: if your app reaches the server under a different name
than it bound — `localhost` rather than `127.0.0.1`, or a container service
hostname like `idp` — the tokens' `iss` will not match the URL your app used,
and a strict OIDC client will reject them. Pass `--issuer` with the URL your app
actually uses:

```sh
npx udibo-oauth2 idp dev \
  --hostname 0.0.0.0 --unsafe-remote-access --issuer http://idp:9000
```

A `DirectClient` accepts plain `http:` for a loopback host only, so a client
pointed at `http://idp:9000` needs `allowInsecureEndpoints: true` — see
[CI service containers](#in-ci) below. When the browser that signs in runs on
your machine rather than inside the container network, publish the port and use
`--issuer http://localhost:9000` instead: the browser cannot resolve `idp`, and
a loopback issuer needs no opt-in.

## Pair an app with the provider

The [quickstart](../quickstart.md#start-from-npm-no-account) has the complete
Hono app: redirect sign-in, callback, a protected page, and sign-out. What
follows is how its settings line up with this server's.

Pin the port and the issuer in the config and give the app the same values, so
the startup output never has to be copied by hand. The quickstart's app does
this by reading `idp.json` itself, so each value below is written once:

| Provider (`idp.json`)    | App (`DirectClient`)     | Must match                                               |
| ------------------------ | ------------------------ | -------------------------------------------------------- |
| `issuer`                 | `issuer`                 | Character for character, including the port              |
| `clients[].id`           | `clientId`               | Exactly                                                  |
| `clients[].secret`       | `clientSecret`           | Exactly                                                  |
| `clients[].redirectUris` | `redirectUri`            | Listed exactly (a loopback IP literal ignores the port)  |

Alternatively, pin them with flags, which override the file:

```sh
npx udibo-oauth2 idp dev --config idp.json --port 9000 --issuer http://127.0.0.1:9000
```

Leave `port` unset and the server still starts on 9000, but `"port": 0` picks a
new port each run, so no fixed issuer can match it. Use `127.0.0.1` in the issuer
and the redirect URI, and browse the app at `127.0.0.1`: the app's pending-sign-in cookie is
host-only, so a sign-in started at `localhost` returns to `127.0.0.1` without it
and fails with a 400 at the callback.

Three traps the quickstart's app avoids:

- **`bff.protect()` needs a `resourceServer`.** Without that option it throws
  when called. It guards `/api/*` routes with a session cookie or a bearer
  token. For cookie requests, send the CSRF header even on GET, for example
  `await fetch("/api/me", { headers: { "x-csrf": "1" } })`.
  For a page behind the session cookie, call `bff.readSession(c)` in the
  handler instead.
- **The session field is `isAuthenticated`.** `readSession` returns
  `{ isAuthenticated, user, sessionExpiresInSeconds, logoutUrl }`.
  The JSON response from `GET /auth/session` keeps the key `sessionExpiresIn`.
- **A form `POST` to `/auth/logout` is refused with 403.** That route requires
  the BFF's CSRF header, which a plain HTML form cannot send. A same-origin link
  to `GET /auth/logout` works from a page, because the BFF accepts a `GET` only
  for same-origin browser navigations (a scripted `GET` with no `Sec-Fetch-Site`,
  `Origin`, or `Referer` gets 403). For production, sign out with a `POST` that
  carries the `x-csrf: 1` header, the stronger path.

Signing out of the app does not sign out of this provider unless the app asks
it to: the provider keeps its own browser session, so the next sign-in is
silent. The discovery document advertises an `end_session_endpoint`, so set
`rpInitiatedLogout: true` on the BFF, or follow the URL `DirectClient.logout()`
returns, to end both. See [Signing out](#signing-out).

## Configuration

Everything is declared in one JSON file — using this tool means running a
program, not writing one.

```sh
npx udibo-oauth2 idp dev --config idp.json
```

```json
{
  "port": 9000,
  "hostname": "127.0.0.1",
  "consent": "auto",
  "scopesSupported": ["openid", "profile", "email", "orders:read"],
  "accessTokenLifetime": 3600,
  "grants": {
    "authorization_code": true,
    "client_credentials": true,
    "refresh_token": true,
    "password": false
  },
  "users": [
    {
      "id": "user-alice",
      "username": "alice@example.com",
      "password": "password",
      "claims": {
        "name": "Alice Example",
        "email": "alice@example.com",
        "email_verified": true
      }
    }
  ],
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": ["http://localhost:3000/callback"],
      "postLogoutRedirectUris": ["http://localhost:3000/"],
      "grants": ["authorization_code", "refresh_token"],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    }
  ],
  "corsOrigins": ["http://localhost:4200"]
}
```

| Field                    | Default                               | Notes                                                                                                                                                            |
| ------------------------ | ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `issuer`                 | the bind address                      | Pin it to the URL your app uses to reach the server.                                                                                                             |
| `hostname` / `port`      | `127.0.0.1` / `9000`                  | `0` asks the OS for a free port.                                                                                                                                 |
| `consent`                | `"auto"`                              | `"prompt"` shows a consent screen instead of granting silently.                                                                                                  |
| `requirePKCE`            | `true`                                | Public clients always need PKCE. With `false`, only a [confidential OpenID Connect client using a nonce](../../../docs/upgrades/authorization-code.md) may omit the challenge. |
| `scopesSupported`        | `openid profile email offline_access` | Advertised in discovery.                                                                                                                                         |
| `accessTokenLifetime`    | `3600`                                | Seconds. Drop it to a few seconds to test expiry handling.                                                                                                       |
| `grants`                 | all but `password`                    | Server-wide switches; each client also lists its own grants.                                                                                                     |
| `signingKey`             | generated per process                 | A private JWK, or one per algorithm with the default first. See below.                                                                                           |
| `signingAlgorithms`      | `["ES256", "RS256"]`                  | Algorithms to generate when no key is pinned. The first key is the default. See [RS256 ID tokens](#rs256-id-tokens). |
| `users[].id`             | the username                          | Becomes the `sub` claim.                                                                                                                                         |
| `users[].claims`         | `{}`                                  | Released in the id_token and UserInfo response. Standard claims need their scope (`name` needs `profile`, `email` needs `email`); other claims are always released. |
| `clients[].secret`       | none                                  | Omit for a public (PKCE-only) client, which cannot use `client_credentials`.                                                                                     |
| `clients[].redirectUris` | none                                  | Matched **exactly** (no wildcard seam here) — list every URI. A loopback IP literal (`http://127.0.0.1`, `http://[::1]`) matches on any port, per RFC 8252 §7.3. |
| `clients[].postLogoutRedirectUris` | none                        | Extra `post_logout_redirect_uri` values the client may send, matched as exact strings. Its `redirectUris` are always accepted too. See [Signing out](#signing-out). |
| `clients[].grants`       | `authorization_code refresh_token`    | A grant the client does not list is rejected.                                                                                                                    |
| `clients[].ownerUserId`  | none                                  | Puts a user on the client's `client_credentials` token. Omit it for a machine token with no user, whose subject is the client itself.                            |
| `clients[].accessTokenFormat` | `"opaque"`                       | `"jwt"` issues signed RFC 9068 access tokens an API can verify offline. See [JWT access tokens](#jwt-access-tokens).                                             |
| `clients[].audience`     | the client id                         | The `aud` claim of the client's JWT access tokens. Refused unless `accessTokenFormat` is `"jwt"`.                                                                |
| `clients[].idTokenSignedResponseAlg` | the default key's algorithm | `"ES256"`, `"RS256"` or an ML-DSA level: the algorithm the client's ID tokens are signed with. The server must hold a key for it, and, for a client with a grant other than `client_credentials`, its ID tokens must fit 3,900 bytes for every configured user, or it refuses to start.                       |
| `clients[].accessTokenSignedResponseAlg` | the default key's algorithm | The algorithm the client's JWT access tokens are signed with. Refused unless `accessTokenFormat` is `"jwt"`; the server must hold a key for it, and the tokens must fit 7,900 bytes, or it refuses to start. |
| `corsOrigins`            | `[]`                                  | Browser origins allowed to call the provider cross-origin, beyond the clients' redirect URI origins. Each is a bare `http(s)` origin; a path, a wildcard or `null` is refused. See [Browser apps and CORS](#browser-apps-and-cors). |

Unknown fields are rejected rather than ignored, so a typo fails at startup
instead of silently doing nothing. Flags (`--port`, `--hostname`, `--issuer`)
override the file.

The device authorization grant is not served — it needs a verification UI that
this tool does not ship. Everything else in the package's grant set is
available.

## JWT access tokens

By default every access token is opaque: a random string only this server can
resolve, through `/introspect` or `/userinfo`. An API that verifies access
tokens offline with `JwksTokenReader` (Strategy 2 in
[Protect an API](protect-an-api.md)) needs signed tokens instead. Set
`accessTokenFormat` to `"jwt"` on each client whose tokens that API receives:

```json
{
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": ["http://localhost:3000/callback"],
      "grants": ["authorization_code", "refresh_token", "client_credentials"],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    },
    {
      "id": "reports-job",
      "secret": "reports-secret",
      "grants": ["client_credentials"],
      "accessTokenFormat": "jwt",
      "audience": "https://reports.example.com"
    }
  ]
}
```

That client's access tokens are then RFC 9068 `at+jwt` tokens, signed with the
same key `/jwks` publishes, from every grant the server serves (authorization
code, refresh, client credentials) and from `/__admin/tokens`. Their `iss` is the
issuer pinned at startup, their `aud` is the client's `audience` (the client id
when you leave it out), and their `exp` is never later than the expiry the
server itself stores, so `accessTokenLifetime` still drives expiry tests. A
client-credentials token with no `ownerUserId` names the client as its `sub`.

Point the API under test at the provider the same way it points at a production
issuer:

```ts
import { JwksTokenReader } from "@udibo/oauth2/server/resource";

interface ApiClient {
  id: string;
}
interface ApiUser {
  id: string;
}

const tokenReader = new JwksTokenReader<{ client: ApiClient; user: ApiUser }>({
  issuer: "http://127.0.0.1:9000",
  audience: "https://api.example.com",
  getClient: (claims) => ({ id: String(claims.client_id) }),
  getUser: (claims) =>
    claims.sub && claims.sub !== claims.client_id
      ? { id: claims.sub }
      : undefined,
});
```

The reader discovers `/jwks` from the issuer's metadata, so `issuer` must be the
exact issuer the provider printed at startup (pin it with `--issuer` when your
API reaches the server under another name).

`audience` is per client so one config can serve more than one API. That is what
lets a test prove the API enforces its audience, which RFC 9068 §4 requires: in
the config above, a `client_credentials` token for `reports-job` is correctly
signed by the same issuer but carries `aud: "https://reports.example.com"`, and
the reader configured for `https://api.example.com` must refuse it.

`audience` on a client without `"accessTokenFormat": "jwt"` is refused at
startup rather than ignored: an opaque token has no `aud`, so the setting would
silently do nothing.

Introspection, UserInfo, and revocation keep working for both kinds, because the
server stores every token it issues. Revoking a JWT marks it inactive at
`/introspect`, but an API verifying it offline keeps accepting it until `exp` —
the trade-off of offline verification, the same as in production. Clients
without the field keep opaque tokens, so a config can mix both.

## Stable signing keys

By default the server generates a key per process, so tokens signed before a
restart fail verification after it. That is fine for a run-to-completion test
suite and wrong for anything that caches JWKS or holds a token across a restart.

Generate a key once and hand it to the server:

```sh
npx udibo-oauth2 oidc keygen
```

Pass it as `IDP_SIGNING_KEY`, or paste the JWK into the config file's
`signingKey` field. `IDP_SIGNING_KEY` wins when both are set, so CI can
override a committed config without editing it. The variable is not your
server's `OIDC_SIGNING_KEY` on purpose: a shell that holds the production key
never hands it to the development provider.

```sh
IDP_SIGNING_KEY='{"kty":"EC",...}' npx udibo-oauth2 idp dev --config idp.json
```

The server never writes key material to disk. When no key is supplied it says so
on stderr — if you see that warning in CI, the key is not reaching the process.

### RS256 ID tokens

The development provider generates ES256 and RS256 keys and advertises both.
It signs ID tokens with ES256 by default. For a client such as Spring Security
that expects RS256, set `idTokenSignedResponseAlg` on that client.

```json
{
  "clients": [
    {
      "id": "legacy-rp",
      "secret": "dev-secret",
      "redirectUris": ["http://localhost:3000/callback"],
      "idTokenSignedResponseAlg": "RS256"
    }
  ]
}
```

To pin both keys, generate the second with `oidc keygen --alg RS256` and pass a
JSON array of the two JWKs, ES256 first, as `IDP_SIGNING_KEY` or `signingKey`.
`signingAlgorithms` only applies when no key is pinned. Discovery lists every
algorithm the server holds a key for, and `/jwks` publishes every key.

## Connect an existing client

Keep PKCE enabled. Register the callback the client actually sends and
include `openid` in its scopes. The server also requires `state` even when
the client uses PKCE.

- **openid-client 6**. Generate a fresh value with `randomState()`, store it
  with the PKCE verifier for that browser session and pass it as `state` to
  `buildAuthorizationUrl`. Supply the stored value as `expectedState` to
  `authorizationCodeGrant`.
- **oidc-client-ts**. Register a public client without a secret and include
  the browser origin in `corsOrigins`. The origin has no callback path.
- **Spring Security 6.5**. For a confidential client, apply
  `OAuth2AuthorizationRequestCustomizers.withPkce()` to the authorization
  request resolver. For Spring's default ID token decoder, use the
  [RS256 registration above](#rs256-id-tokens).
- **oauth2-proxy**. Set `--code-challenge-method=S256`, register the
  proxy's `/oauth2/callback` URL and seed a verified email in a domain the
  proxy allows.

## Signing in

`GET /authorize` behaves the way a hosted provider does: with no session it
returns a sign-in page, and after sign-in it redirects back to your
`redirect_uri` with a code. A `POST` with the same parameters in a form body
works too, as OpenID Connect requires. The session cookie is `SameSite=Lax`, so a
form posted from your app's origin arrives without it: a POSTed request shows the
sign-in page even for a signed-in browser, and `prompt=none` answers
`login_required`. Send silent and single sign-on requests as a `GET`.

The page has a `username` and `password` field, plus a one-click button per
seeded user (`name="as"`), which signs that user in without a password —
convenient by hand, and the fastest path in a browser test that is not about
credentials. The buttons exist only while the server is bound to loopback.
Elements carry stable ids: `#sign-in-form`, `#username`, `#password`,
`#sign-in`, `#sign-in-error`. The form carries a single-use `form_token`, so a
test that posts it without a browser fetches the page first; a test that only
needs a signed-in session uses `POST /__admin/session` instead.

With `"consent": "prompt"`, an approval screen (`#consent-form`, `#approve`,
`#deny`) appears before the code is issued. Denial redirects back with
`error=access_denied`, which is the branch most applications never test.
With the default `"consent": "auto"`, every request is approved without a
page, including one that sends `prompt=consent`.

The authorize endpoint honors the OpenID Connect controls a relying party sends.
`prompt=login`, `max_age=0`, or a `max_age` the session is older than shows the
sign-in page again even for a signed-in browser, and the ID token's `auth_time`
records that sign-in. `prompt=none` never shows a page: a signed-out browser
goes back with `error=login_required`, and with `"consent": "prompt"` a pending
approval goes back with `error=consent_required`.

## Signing out

`/end_session` is the provider's OpenID Connect RP-Initiated Logout endpoint,
advertised in both discovery documents as `end_session_endpoint`. `/logout` is
the same endpoint under its earlier name. It takes `id_token_hint`, `client_id`,
`post_logout_redirect_uri` and `state` from the query of a `GET` or the form
body of a `POST`.

Every request to it drops the browser's provider session, so the next
`/authorize` shows the sign-in page. That includes a request with no
`id_token_hint`, or one that no longer verifies: the provider does not ask the
user to confirm. A page on another site can therefore sign a developer out of
this provider by linking to it, which costs one sign-in and is why the same
choice would be wrong for a production server. The one request that ends no
session is a `client_id` that is not an audience of the `id_token_hint` sent
with it, which is answered with a 400 `invalid_request`.

What happens next depends on `post_logout_redirect_uri`:

- **Absent**: a "Signed out" page, with status 200.
- **Registered**: a 303 redirect to it, with `state` added to its query when
  the request sent one. A value is registered when it is exactly one of the
  client's `postLogoutRedirectUris` or `redirectUris`. The client is the one
  `client_id` names, or the audience of a valid `id_token_hint`. A request
  that names neither gets the 400 page below, even for a registered value,
  as does one whose only hint does not verify: an ID token from before a
  restart needs a pinned `signingKey` to keep verifying.
- **Anything else**: a 400 page and no redirect, so the endpoint cannot be used
  as an open redirect. Comparison is by exact string: no prefix, no added
  query, and no loopback port rule.

## Browser apps and CORS

A single-page app calls the provider from its own origin with `fetch`, so the
browser needs CORS headers on the response. The provider sends
`Access-Control-Allow-Origin` for the origin of every client's `redirectUris`
and `postLogoutRedirectUris`, and for each entry in `corsOrigins`. With the
default config an app on `http://localhost:3000`, `:5173` or `:8000` can
discover, exchange a code, read UserInfo and revoke with no proxy.

| Rule                 | Behavior                                                                                                                                              |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Endpoints            | Both discovery documents, `/token`, `/revoke`, `/userinfo` and `/jwks`. Nothing else sends a CORS header.                                              |
| Origin match         | The request's `Origin` must equal an allowed origin exactly (scheme, host and port). No wildcard, no suffix or prefix match, never `null`.             |
| Preflight            | `OPTIONS` from an allowed origin gets 204 allowing `GET, POST` with the `authorization` and `content-type` headers. Any other origin gets 403.         |
| Credentials          | `Access-Control-Allow-Credentials` is never sent. These endpoints read no cookie, so call them without `credentials: "include"`.                       |
| Caching              | Responses from these endpoints carry `Vary: Origin`.                                                                                                   |
| Cookie-backed pages  | `/authorize`, `/login`, `/consent`, `/end_session` and `/logout` are browser navigations and never answer CORS.                                        |
| `/__admin/`          | Still refuses every request that carries an `Origin` header, preflight included.                                                                       |

A redirect URI on a loopback IP literal matches on any port at `/authorize`,
but its CORS origin is the one written in the config. If your app's port
changes per run, list each origin in `corsOrigins` or pin the port. A
custom-scheme redirect URI (`com.example.app:/callback`) adds no origin.
`/introspect` is for confidential clients and resource servers, so it is not
reachable cross-origin.

## The test control surface

Four endpoints under `/__admin/` exist so end-to-end tests can skip the parts
they are not testing. Every one of them requires the `x-admin-token` header
carrying the token printed at startup, and every POST must be
`content-type: application/json`. Choose the token up front with
`IDP_ADMIN_TOKEN` (at least 16 characters) so your tests can hold it before the
server starts.

**Reset between scenarios.** Drops every session, authorization code, and token,
and re-seeds from the config:

```sh
curl -X POST http://localhost:9000/__admin/reset \
  -H "x-admin-token: $IDP_ADMIN_TOKEN" -H 'content-type: application/json'
```

**Sign a user in without the form.** Returns a session cookie; a browser context
that stores it goes straight through `/authorize`:

```sh
curl -X POST http://localhost:9000/__admin/session \
  -H "x-admin-token: $IDP_ADMIN_TOKEN" -H 'content-type: application/json' \
  -d '{"username":"alice@example.com"}'
```

**Mint tokens without a browser.** Runs the real authorization-code exchange
internally and returns the ordinary token response — `access_token`,
`refresh_token`, and `id_token` signed by the published key:

```sh
curl -X POST http://localhost:9000/__admin/tokens \
  -H "x-admin-token: $IDP_ADMIN_TOKEN" -H 'content-type: application/json' \
  -d '{"clientId":"web-app","username":"alice@example.com","scope":"openid email"}'
```

Accepts `userId` instead of `username`, and `redirectUri` when the client has
more than one. Omit `scope` to get every supported scope.

**Inspect what is seeded.** `GET /__admin/state` (also token-gated) returns the
users, clients (including each client's `accessTokenFormat` and, for a JWT
client, its `audience`), and live session count — useful when a test fails and you want
to know whether a reset actually happened.

## In CI

No container is required: the CLI is one command, and GitHub Actions can run it
in the background once `@udibo/oauth2` is a dev dependency.

```yaml
- uses: actions/setup-node@v6
  with:
    node-version: 24

- run: npm ci

- name: Start the identity provider
  env:
    IDP_SIGNING_KEY: ${{ secrets.CI_IDP_SIGNING_KEY }}
    IDP_ADMIN_TOKEN: ${{ github.run_id }}-idp-admin
  run: |
    npx udibo-oauth2 idp dev --config idp.ci.json \
      --issuer http://localhost:9000 &
    timeout 30 bash -c \
      'until curl -sf http://localhost:9000/.well-known/openid-configuration \
        >/dev/null; do sleep 0.5; done'

- run: npm test
  env:
    OIDC_ISSUER: http://localhost:9000
    IDP_ADMIN_TOKEN: ${{ github.run_id }}-idp-admin
```

Setting `IDP_ADMIN_TOKEN` yourself is what lets the test step reach the admin
API — otherwise the token is random per run and only printed on stdout. The
signing key does not have to be a secret (nothing it signs is trusted outside
CI), but pinning it is what makes a cached JWKS survive a job that restarts the
server.

If your pipeline prefers service containers, wrap the CLI in an image:

```dockerfile
FROM node:24-alpine
WORKDIR /app
RUN npm install @udibo/oauth2
COPY idp.ci.json /idp.json
EXPOSE 9000
CMD ["npx", "udibo-oauth2", "idp", "dev", \
     "--config", "/idp.json", "--hostname", "0.0.0.0", \
     "--unsafe-remote-access", "--issuer", "http://idp:9000"]
```

A container has to bind `0.0.0.0` for its port to be reachable, which is exactly
the case `--unsafe-remote-access` exists to make deliberate: anything on that
network can sign in with a seeded password, use a seeded client secret, and
reach the admin API, so keep it to a CI job's private network and set
`IDP_ADMIN_TOKEN`. Pin `--issuer` to the hostname your tests use
to reach the service.

A `DirectClient` refuses plain `http:` on a host that is not loopback, since
tokens, codes and client secrets would cross the network unencrypted. A test
client on the job's private network opts in with `allowInsecureEndpoints`,
which is for development and CI only:

```ts
import { DirectClient, MemoryRefreshTokenStorage } from "@udibo/oauth2/client";

const client = new DirectClient({
  issuer: "http://idp:9000",
  clientId: "ci-app",
  clientSecret: "ci-secret",
  allowInsecureEndpoints: true,
  refreshTokenStorage: new MemoryRefreshTokenStorage(),
});
```

When the browser under test runs on the host instead, as in the
[Playwright](#with-playwright) setup below, publish port 9000 and pin
`--issuer http://localhost:9000`: the browser resolves `localhost`, and a
loopback issuer needs no opt-in.

## With Playwright

Start the server once for the run, and reset between tests:

Run `npm install -D @playwright/test @types/node` and run
`npx playwright install chromium`. Set `IDP_ADMIN_TOKEN` as above. Start
your app at `http://localhost:3000` with the matching callback in `idp.json`.
Use `http://localhost:9000` as the issuer in your app and in Playwright
so the browser sends the session cookie to the same host.
Save this as `playwright.config.ts` alongside `idp.json`.

```ts ignore
import { defineConfig } from "@playwright/test";

export default defineConfig({
  use: { baseURL: "http://localhost:3000" },
  webServer: {
    command:
      "npx udibo-oauth2 idp dev --config idp.json --issuer http://localhost:9000",
    env: { IDP_ADMIN_TOKEN: process.env.IDP_ADMIN_TOKEN! },
    url: "http://localhost:9000/.well-known/openid-configuration",
    reuseExistingServer: !process.env.CI,
  },
});
```

Save these tests as `sign-in.spec.ts` next to the config. Adjust the
selectors and dashboard text to match your app, then run `npx playwright test`.

```ts ignore
import { expect, test } from "@playwright/test";

const IDP = "http://localhost:9000";
const admin = { "x-admin-token": process.env.IDP_ADMIN_TOKEN! };

test.beforeEach(async ({ request }) => {
  await request.post(`${IDP}/__admin/reset`, { headers: admin, data: {} });
});

test("signs in through the identity provider", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Sign in" }).click();
  await page.fill("#username", "alice@example.com");
  await page.fill("#password", "password");
  await page.click("#sign-in");
  await expect(page.getByText("alice@example.com")).toBeVisible();
});

test("shows the dashboard for a signed-in user", async ({ page, context }) => {
  await context.request.post(`${IDP}/__admin/session`, {
    headers: admin,
    data: { username: "alice@example.com" },
  });
  await page.goto("/dashboard");
  await expect(page.getByRole("heading", { name: "Orders" })).toBeVisible();
});
```

The second test never touches the sign-in page: the admin session cookie is
stored in the browser context, so the redirect through `/authorize` completes
without a stop. Tests about sign-in drive the form; tests about everything else
skip it.

## How this differs from production

|               | `idp dev`                      | A production authorization server              |
| ------------- | ------------------------------ | ---------------------------------------------- |
| Storage       | In memory, dropped on exit     | Your database, behind `@udibo/oauth2/server`   |
| Users         | Seeded from a JSON file        | Your identity flows (`@udibo/oauth2/identity`) |
| Passwords     | Plaintext in a config file     | Hashed, with lockout and rate limiting         |
| Token minting | Anyone holding the admin token | Only the protocol                              |

It is also not a self-host path for Udibo's hosted identity service, which adds
tenants, persistence, and an administrative dashboard. `idp dev` is a
development and test dependency, deliberately.

To point the same app at a hosted OpenID Connect issuer, see
[Moving to a hosted OpenID Connect issuer](../quickstart.md#moving-to-a-hosted-openid-connect-issuer).
To build the real thing, see
[Become an OAuth provider](host-an-authorization-server.md). To wire an application
to any provider — this one included — see the BFF wiring in
[Use Udibo's identity service](use-udibo.md#put-the-bff-on-your-apps-origin) and
[Configure local, preview, and production environments](https://github.com/udibo/oauth2/blob/main/docs/deploy-across-environments.md).

## Checklist

- [ ] The server is bound to loopback, or `--unsafe-remote-access` was a
      deliberate choice on a network only the test job can reach.
- [ ] `IDP_ADMIN_TOKEN` is set wherever a test needs the admin API, and is not
      shared outside that job.
- [ ] `--issuer` matches the URL your application uses to reach the server.
- [ ] Every redirect URI your app sends is listed on the client, exactly, and
      any `post_logout_redirect_uri` is one of them or is listed in
      `postLogoutRedirectUris`.
- [ ] A browser app's origin is the origin of one of those URIs, or is listed
      in `corsOrigins`.
- [ ] `IDP_SIGNING_KEY` is set wherever a token or a cached JWKS has to outlive
      a restart.
- [ ] The application reads its endpoints from discovery, not from constants.
- [ ] Tests reset state between scenarios instead of depending on order.
- [ ] Nothing in production configuration points at this server.
