# Protect an API with Bearer Tokens

This guide takes you from an unprotected Hono app to an API that validates
OAuth2 bearer tokens (RFC 6750), gates routes by scope, and answers failures
with spec-correct `WWW-Authenticate` challenges. You will set up a resource
server with the Hono adapter, pick between the two token-validation strategies
the package supports, and call the protected API from a client that holds a
token.

The runnable version of everything here is
[`examples/hono/api-service/`](https://github.com/udibo/oauth2/tree/main/typescript/examples/hono/api-service)
— a backend service that validates tokens against an external identity provider.

## The pieces

`ResourceServer` (from `@udibo/oauth2/server/resource`) is framework-agnostic:
it validates bearer tokens on web `Request` objects and knows nothing about
routing. For a Hono app you use its subclass `HonoResourceServer` (from
`@udibo/oauth2/hono/resource-server`), which adds the `protect()` and
`requireScope()` middleware and the `getContext()` accessor.

The resource server itself never talks to a database or an identity provider. It
delegates token lookup to a `tokenService` — any object implementing
`TokenReader` from `@udibo/oauth2/server`:

```ts
import type { OAuth2Types, Token } from "@udibo/oauth2/server";

interface TokenReader<App extends OAuth2Types> {
  getToken(accessToken: string): Promise<Token<App> | undefined>;
}
```

Return the token record (with its `client`, optional `user`, `scope`, and
`accessTokenExpiresAt`) for a live token, or `undefined` for an unknown one.
Choosing how `getToken` answers is choosing your validation strategy.

## Strategy 1: Introspection against the authorization server

The built-in `IntrospectionTokenReader` validates tokens by calling the
authorization server's RFC 7662 introspection endpoint. This is the standard
choice when your API is a separate service from the identity provider: every
request costs one HTTP call to the introspection endpoint, and revocation takes
effect immediately because the authorization server is the source of truth.

RFC 7662 only fixes a minimal response shape, so the reader takes two mappers —
`getClient` and `getUser` — that project the introspection response into your
app's own `Client` / `User` types. Both may be async if you want to enrich from
your database.

```ts
import { IntrospectionTokenReader } from "@udibo/oauth2/server/resource";

interface Client {
  id: string;
}

interface User {
  id: string;
  username?: string;
}

const tokenReader = new IntrospectionTokenReader<{ client: Client; user: User }>({
  introspectionEndpoint: "https://auth.example.com/oauth2/introspect",
  clientId: "my-api",
  clientSecret: process.env.INTROSPECTION_CLIENT_SECRET!,
  getClient: (data) => ({ id: data.client_id ?? "" }),
  getUser: (data) =>
    data.sub ? { id: data.sub, username: data.username } : undefined,
});
```

This mapper assumes the introspection behavior of this package's
authorization server. For a token with no user, that server returns
`client_id` and omits `sub`. Another issuer may put the client's ID in
`sub` for a machine token. Check the issuer's rules before treating a
subject as a person (RFC 9700 §4.15.1).

Test both a user grant and a client credentials grant against the same
API. The machine call must fail on a route reserved for people, even if
the client has the required scope. If the issuer gives you no reliable
way to tell them apart, leave `getUser` out and refuse user-only actions.

The reader distinguishes failure modes so your API doesn't misreport them: an
inactive token resolves to `undefined` (the caller gets `invalid_token`), an
unreachable or 5xx introspection endpoint throws `TemporarilyUnavailableError`
(503 — the identity provider is down, the caller's token isn't necessarily bad),
and a 4xx throws `ServerError` (your introspection credentials are
misconfigured).

**Audience caveat:** the introspection response this package's authorization
server emits omits `aud`, `iat`, `nbf`, and `jti` unless its
`introspectionClaims` hook adds them, and `IntrospectionTokenReader` does not
check an audience. If you need audience restriction, use JWT access tokens
(strategy 2). See [Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md).

**The call is bounded, and caching is opt-in.** This reader takes `fetchTimeoutMs`
(default 5000), the same option, default, and semantics as `JwksTokenReader`, so
an issuer that accepts connections and then stops answering fails at the
deadline instead of stalling. By default it caches nothing: it calls the
authorization server on every authenticated request. Set `cacheTtlMs` (at most
300000, five minutes) to reuse an `active: true` answer for the same token
for that long, or until the token's `exp` if sooner:

```ts
import { IntrospectionTokenReader } from "@udibo/oauth2/server/resource";

const tokenReader = new IntrospectionTokenReader<{
  client: { id: string };
  user: { id: string };
}>({
  introspectionEndpoint: "https://auth.example.com/oauth2/introspect",
  clientId: "my-api",
  clientSecret: process.env.INTROSPECTION_CLIENT_SECRET!,
  getClient: (data) => ({ id: data.client_id ?? "" }),
  getUser: (data) => (data.sub ? { id: data.sub } : undefined),
  cacheTtlMs: 30_000,
  cacheMaxEntries: 10_000,
});
```

A reused answer still goes through the `token_type`, `cnf`, `act` and `exp`
checks and through `getClient` and `getUser` on every request. Inactive answers
and failures are never kept, and entries are keyed by a SHA-256 digest of the
token. Each entry keeps the answer as JSON text of at most `maxResponseBytes`
(up to twice that in memory for text outside Latin-1), so plan for about
`cacheMaxEntries` times that. The cost is revocation lag: for up to `cacheTtlMs`, a token the
authorization server revoked, or whose user lost a permission, role,
organization or second factor, still authenticates at this API. Leave it at 0
where that matters, or keep it to seconds. The `fetch` option remains
the seam for mTLS, retries, or a different bound; note that an injected `fetch`
which ignores `AbortSignal` also ignores `fetchTimeoutMs`:

In the first introspection example, keep the reader's existing options
and add this `fetch` property alongside them.

```ts ignore
const tokenReader = new IntrospectionTokenReader<{ client: Client; user: User }>({
  // …
  fetch: (input, init) =>
    fetch(input, { ...init, signal: AbortSignal.timeout(2_000) }),
});
```

An aborted call surfaces as `TemporarilyUnavailableError` (503), which is the
honest answer — the issuer is down, the caller's token is not necessarily bad.
The reader reads at most `maxResponseBytes` (default 64 KiB) of the response and
throws `ServerError` for a larger one.
On Deno, a call that misses `fetchTimeoutMs` on the default `fetch` also stops
later calls to that issuer from reusing the pooled HTTP/2 connection it stalled
on, so one stuck connection cannot keep the reader unavailable; see
[Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md#typescript-runtime). A wrapper like the one
above calls the global `fetch` itself and does not get that recovery.

**This package's introspection endpoint answers for refresh tokens too**, with
`active: true` and no `token_type` (an access token carries
`token_type: "Bearer"`). `IntrospectionTokenReader` accepts an active response
only when its `token_type` names a bearer token, so a refresh token presented as
`Authorization: Bearer …` resolves to `undefined` (`invalid_token`) rather than
bypassing rotation and reuse detection. The consequence is that this reader
cannot read an authorization server that omits `token_type` from active
responses. A custom `TokenReader` over introspection needs the same
check.

## Strategy 2: Local JWT validation against the JWKS endpoint

When the authorization server issues **signed JWT access tokens** (RFC 9068
`at+jwt`, enabled server-side via `jwtTokenGenerator` — see
[Become an OAuth Provider](./host-an-authorization-server.md)), your API can
verify signatures locally. The reader fetches and caches public keys,
then refreshes them as needed. You can [trace the key lookup in
Node.js](#where-does-a-nodejs-api-get-the-public-key-for-a-jwt).

For a NestJS API using the Express adapter, [check the JWT before the
controller runs](nestjs.md#verify-a-jwt-before-a-nestjs-controller-runs).
Mount the middleware at the full route, including the global prefix.

`JwksTokenReader` passes verified claims to the mappers. This API needs
only the client, so the example omits `getUser`. An RFC 9068 access token
must have a subject even when the client acts alone. For a route that
needs a person, check how the issuer identifies delegated access before
mapping the subject to a local account. See
[Strategy 3](#strategy-3-accept-both-formats-with-combinedtokenreader)
if you need both formats.

```ts
import { JwksTokenReader } from "@udibo/oauth2/server/resource";

interface Client {
  id: string;
}

interface User {
  id: string;
  username?: string;
}

const tokenReader = new JwksTokenReader<{ client: Client; user: User }>({
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
  getClient: (claims) => ({ id: String(claims.client_id) }),
});
```

`issuer` and `audience` are required: RFC 9068 §4 obliges a resource server to
reject tokens minted for another issuer or another audience, and with local
validation there is no authorization server in the request path to do it for
you. `audience` is your API's identifier — pass an array to accept several.
Prefer an identifier that names the API (`https://api.example.com`) over a
client id: `jwtTokenGenerator` defaults `aud` to the client id when
you leave its `audience` unset, and while listing client ids works, it is the
same value an `id_token` carries in `aud` — see the `id_token` warning below
before combining that with a relaxed `types`.

`jwksUri` is optional: omit it and the reader discovers the key set from
`issuer`, trying `/.well-known/oauth-authorization-server` and then
`/.well-known/openid-configuration` inserted ahead of the issuer's path
component (RFC 8414 §3.1), then the OIDC Discovery form with
`/.well-known/openid-configuration` appended. Pass `jwksUri` explicitly
to skip discovery.

A token is accepted only when all of these hold:

- its `typ` header is `at+jwt`,
- it identifies the client in `client_id` and the token in `jti`. If your
  issuer uses different names, set `clientIdClaim` and `tokenIdClaim`
  to the corresponding claims. Check their meaning with the issuer and
  update `getClient` to read the same client ID field. Renaming a claim
  cannot make an ID token valid for an API,
- it carries the client ID, token ID and `sub` as non-empty strings and
  `iat` as a number (RFC 9068 §2.2),
- it carries no `id_token`-only claim (`nonce`, `at_hash`, `c_hash`, `s_hash`)
  and no `crit` header (RFC 7515 §4.1.11 — this reader implements no JWS
  extensions, so it must reject any token that requires one). `auth_time`, `acr`
  and `amr` are fine: RFC 9068 §2.2.1 permits them on an access token,
- its `alg` is an asymmetric algorithm you accept **and** the one the matched
  key publishes. Defaults to every algorithm Web Crypto covers (`ES256`/`384`/
  `512`, `RS256`/`384`/`512`, `PS256`/`384`/`512`, and the post-quantum
  `ML-DSA-44`/`65`/`87` of RFC 9964, which need a runtime whose Web Crypto
  implements them, such as Node.js 24.7 or later, and an `AKP` key that names
  its `alg`); pin it with `algorithms`
  when you know what your issuer signs with. `none` and `HS*` are never
  accepted, and symmetric keys in a JWKS are ignored, so an algorithm-confusion
  token cannot verify,
- its signature verifies against a published key,
- `iss` and `aud` match the configuration, `exp` is in the future and `nbf` (if
  present) is in the past, both within the reader's `clockSkewSeconds` (default
  30).

`ResourceServer` then re-checks `exp` itself, with its **own**
`ResourceServerOptions.clockSkewSeconds` — which defaults to `0`. Set both to
tolerate drift end to end; the resource-server option is also the only one that
reaches an `IntrospectionTokenReader`, which has no notion of skew.

Anything else resolves to `undefined` — the same `invalid_token` response as an
unknown opaque token, with no detail leaked about which check failed.

Both clock-skew options accept non-negative finite seconds, including fractional
values, whose conversion to milliseconds is also finite. An invalid value throws
`RangeError` during construction, rather than producing an HTTP authentication
refusal. You can change `ResourceServer.clockSkewSeconds` after construction; an
invalid assignment throws `RangeError` and keeps the previous value.

**Don't let an `id_token` in.** The three checks above — `typ`, the required
client-id claim, and the `id_token`-claim rejection — exist because an
`id_token` is signed by the same issuer with the same keys, and accepting one as
an access token hands your API a token the browser was allowed to see. `typ` is
the strongest of the three, so prefer configuring your issuer to stamp `at+jwt`
over relaxing `types`. If your issuer only stamps a plain `JWT` and you must set
`types: ["at+jwt", "jwt"]`, then also give this API an `audience` that is
**not** one of your client ids — an `id_token`'s `aud` _is_ a client id, so an
audience of `"my-client"` plus a relaxed `types` would leave the client-id claim
as the only thing standing between the two token kinds. Most IdPs let you
register a distinct API identifier for exactly this reason.

**Key rotation.** Keys are cached on the reader instance for `cacheMaxAgeMs`
(default 10 minutes). A token that no cached key verifies triggers one refetch,
and concurrent requests share it — including tokens with no `kid`, so a
single-key issuer that publishes its JWK without one still rotates promptly. The
exception is a token whose `kid` matched a cached key and still failed to
verify: that's a forgery, not a rotation, and it provokes no fetch at all.
Refetches are throttled to one per `minFetchIntervalMs` (default 30 seconds) so
a flood of junk tokens can't turn your API into a DoS amplifier against the JWKS
endpoint; the cost is that a rotation is picked up at most one interval late.

A refresh that fails is absorbed — the cached keys keep serving — and once keys
are cached the refresh happens **in the background**: requests are answered from
the cache rather than blocked behind the issuer. That lasts for `maxStaleMs`
(default 24 hours) after the last successful fetch; past it the cached keys are
dropped and requests get `temporarily_unavailable` (or `server_error`, when the
JWKS answers with an error status or a body that is not a key set) until a fetch
succeeds, so a key the issuer withdrew stops verifying even on a server that
cannot reach it. Keep `maxStaleMs` at least `minFetchIntervalMs`; the
constructor refuses a shorter value. A background refresh that fails is silent,
so alert on the JWKS endpoint itself if you want warning before that point.

Requests are bounded by `fetchTimeoutMs` (default 5 seconds), so a blackholed
JWKS host fails fast instead of hanging every request that joins the shared
fetch. On Deno, a fetch that misses that deadline also moves the next one to a
new connection rather than the pooled HTTP/2 connection it stalled on; see
[Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md#typescript-runtime).

**Errors.** An unreachable or 5xx JWKS endpoint throws
`TemporarilyUnavailableError` when nothing is cached (a down issuer must not
read as a bad token); a 4xx, a non-JWKS body, a discovery document or JWKS
larger than `maxResponseBytes` (default 256 KiB), or metadata without a
`jwks_uri` throws `ServerError`, because those are your misconfiguration rather than a
verdict on the caller's token.

**The trade-off versus introspection:** local validation cannot see revocation —
a revoked JWT stays valid until it expires. Keep access tokens short-lived, or
introspect on the endpoints where revocation latency matters.

## Strategy 3: Accept both formats with `CombinedTokenReader`

When the authorization server may switch a client between opaque and JWT
access tokens, or change the algorithm it signs with, use
`CombinedTokenReader` so the API needs no change during the switch. It routes a
JWT access token (`typ: at+jwt`) to a `JwksTokenReader` and every other token
to an `IntrospectionTokenReader`, and each reader keeps its own checks. This is
the reader to start with for an API that should stay switchable:

```ts
import {
  CombinedTokenReader,
  IntrospectionTokenReader,
  JwksTokenReader,
} from "@udibo/oauth2/server/resource";

interface Client {
  id: string;
}

interface User {
  id: string;
}

const tokenReader = new CombinedTokenReader<{ client: Client; user: User }>({
  jwt: new JwksTokenReader({
    issuer: "https://auth.example.com",
    audience: "https://api.example.com",
    getClient: (claims) => ({ id: String(claims.client_id) }),
  }),
  introspection: new IntrospectionTokenReader({
    introspectionEndpoint: "https://auth.example.com/introspect",
    clientId: "my-api",
    clientSecret: "my-api-secret",
    getClient: (data) => ({ id: String(data.client_id) }),
  }),
});
```

The introspection examples assume that every active access token has
a nonempty `client_id`. RFC 7662 makes this field optional. If your issuer
omits it, require another verified client identifier or refuse the call.
Converting a missing value to the string `"undefined"` would give unrelated
callers the same identity.

A JWT the JWT reader refuses is refused outright; it is never retried through
introspection. A JWT with no `typ` or another one, such as an ID token, goes
to introspection, and only introspection checks it, without the JWT reader's
issuer and audience checks. This package's authorization server marks its JWT
access tokens `at+jwt` and does not recognise its ID tokens at introspection.
If your issuer puts another `typ` on its JWT access tokens, list it in
`jwtTypes` and in the JWT reader's `types`.

The JWT reader's `algorithms` decides which algorithms the API accepts. Left
unset, it accepts any algorithm the issuer publishes a key for, so when the
issuer adds ML-DSA or retires ES256, tokens signed before and after keep
verifying as long as their key stays in the issuer's JWKS. Pinning it, as
[Strategy 2](#strategy-2-local-jwt-validation-against-the-jwks-endpoint)
recommends when you know what your issuer signs with, means adding a new
algorithm, such as `["ES256", "ML-DSA-44"]`, before the issuer starts signing
with it. Verification requires Web Crypto support for ML-DSA, available in
Node.js 24.7 or later. A runtime without that support refuses those tokens.

Opaque tokens carry no audience of their own, and the introspection reader
does not check one (see the audience caveat under
[Strategy 1](#strategy-1-introspection-against-the-authorization-server)). When
one authorization server serves several APIs, check the introspected
`client_id` in `getClient`, or bind tokens to a resource on the server so
introspection reports an `aud` you can check.

A fourth option worth naming: if your API shares a database with the
authorization server, implement `TokenReader` directly against that
token table — no HTTP and no JWT parsing. The
[`app-with-own-auth`](https://github.com/udibo/oauth2/tree/main/typescript/examples/hono/app-with-own-auth)
example uses this in-process shape.

## Where does a Node.js API get the public key for a JWT?

For a JWT access token signed with an asymmetric key, start with the
issuer you configured for the API. The issuer keeps its private key.
Its [metadata](https://www.rfc-editor.org/rfc/rfc8414#section-2) can
publish a `jwks_uri` that points to a JSON Web Key Set (JWKS). The token's
[`kid` header](https://www.rfc-editor.org/rfc/rfc7517#section-4.5) can help
the reader pick a key from that set. Never let a token tell your API
which issuer or key URL to trust.

Trace the two requests a new reader makes to this test issuer on its
first check. Run `npm install @udibo/oauth2` with Node.js 22.18 or later,
save this as `keys.mts` and run `node keys.mts`. Both requests stay
inside the test issuer.

```ts
import assert from "node:assert/strict";
import { JwksTokenReader } from "@udibo/oauth2/server/resource";
import { createFakeTenant } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const audience = "https://reports.example";
const tenant = await createFakeTenant({ issuer });
await tenant.addUser({ id: "42", username: "ada" });
await tenant.addClient({ id: "web", audience, accessTokenFormat: "jwt" });

const requests: string[] = [];
const reader = new JwksTokenReader({
  issuer,
  audience,
  algorithms: ["ES256"],
  fetch(input, init) {
    const request = new Request(input, init);
    requests.push(request.url);
    return tenant.fetch(request);
  },
  getClient: (claims) => ({ id: String(claims.client_id) }),
});

async function check() {
  const token = await tenant.issueAccessToken({ clientId: "web", userId: "42" });
  assert.equal((await reader.getToken(token))?.client.id, "web");
}

await check();
assert.deepEqual(requests, [
  issuer + "/.well-known/oauth-authorization-server",
  issuer + "/api/oauth2/jwks",
]);
await check();
assert.equal(requests.length, 2);
console.log(requests.join("\n"));
```

The first URL returns the issuer metadata. The reader checks that its
[`issuer` matches your configuration](https://www.rfc-editor.org/rfc/rfc8414#section-3.3).
The second URL is the `jwks_uri` that this test issuer advertises.
Other issuers can use a different path.

The reader checks a second token using its cached keys.
It still [validates the signature and claims](https://www.rfc-editor.org/rfc/rfc9068#section-4)
each time.

In your API, remove the test `fetch` and reuse the reader. Set the
issuer, audience and signing algorithms from your configuration. If
your issuer publishes no metadata, set `jwksUri` to the HTTPS URL it
documents for the key set. Check scopes and permissions before
returning data.

## Test opaque and JWT access tokens together

An API accepting both formats should reject a signed access token meant for
another audience. Check that rejection and count introspection calls. A
valid opaque token should reach the introspection endpoint once. Neither
JWT should reach it, even when the JWT check fails.

Run `npm install @udibo/oauth2` with Node.js 22.18 or later. Save the
example as `tokens.mts` and run `node tokens.mts`. The test issuer handles
discovery, public keys and introspection in memory.

```ts
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  CombinedTokenReader,
  IntrospectionTokenReader,
  JwksTokenReader,
} from "@udibo/oauth2/server/resource";
import { createFakeTenant } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const audience = "https://reports.example";
const secret = randomUUID();
const tenant = await createFakeTenant({ issuer });
await tenant.addUser({ id: "42", username: "ada" });
await tenant.addClient({ id: "legacy", secret });
await tenant.addClient({ id: "web", audience, accessTokenFormat: "jwt" });
await tenant.addClient({
  id: "other",
  audience: "https://billing.example",
  accessTokenFormat: "jwt",
});

const introspectionEndpoint = issuer + "/api/oauth2/introspect";
let calls = 0;
const send: typeof fetch = (input, init) => {
  const request = new Request(input, init);
  if (request.url === introspectionEndpoint) calls++;
  return tenant.fetch(request);
};
const reader = new CombinedTokenReader({
  jwt: new JwksTokenReader({
    issuer,
    audience,
    algorithms: ["ES256"],
    fetch: send,
    getClient: (claims) => ({ id: String(claims.client_id) }),
  }),
  introspection: new IntrospectionTokenReader({
    introspectionEndpoint,
    clientId: "legacy",
    clientSecret: secret,
    fetch: send,
    getClient(data) {
      assert.equal(data.client_id, "legacy");
      return { id: "legacy" };
    },
  }),
});

async function check(clientId: string) {
  const token = await tenant.issueAccessToken({ clientId, userId: "42" });
  return (await reader.getToken(token))?.client.id;
}

assert.equal(await check("web"), "web");
assert.equal(await check("other"), undefined);
assert.equal(calls, 0);
assert.equal(await check("legacy"), "legacy");
assert.equal(calls, 1);
console.log("Three tokens, one introspection");
```

Expect `Three tokens, one introspection`. The reader accepts the web token
for the reports API, rejects the billing token and asks about the legacy
client's opaque token. The test tenant lets a confidential client
introspect only its own tokens. In your API, verify which clients and
resources each active introspection response represents.

The token header helps select a reader. An accepted token still has to
pass the route's permission checks. See [the Fastify API example](fastify.md)
for the difference between a wrong audience and insufficient scope.

## A minimal protected API

With a token reader in hand, construct the Hono resource server and mount its
middleware. The `services` option holds the token reader it checks every
request with.

```ts
import { Hono } from "hono";
import {
  HonoResourceServer,
  type HonoResourceServerVariables,
} from "@udibo/oauth2/hono/resource-server";
import type { TokenReader } from "@udibo/oauth2/server";

interface Client {
  id: string;
}

interface User {
  id: string;
  username?: string;
}

declare const tokenReader: TokenReader<{ client: Client; user: User }>;

const resourceServer = new HonoResourceServer<{ client: Client; user: User }>({
  services: { tokenService: tokenReader },
  realm: "Example API",
});

const app = new Hono<{
  Variables: HonoResourceServerVariables<{ client: Client; user: User }>;
}>();

app.get("/api/public", (c) => c.json({ message: "No token required." }));

app.use("/api/private", resourceServer.protect());
app.get("/api/private", (c) => {
  const { client, user, scope } = resourceServer.getContext(c);
  return c.json({
    client: client.id,
    user: user?.id,
    scope: scope?.toString(),
  });
});

app.use("/api/write", resourceServer.protect("write"));
app.get("/api/write", (c) => c.json({ message: "Token carries write scope." }));

export default app;
```

`protect()` validates the bearer token from the `Authorization` header and, on
success, stores the authenticated context on the Hono context; `getContext(c)`
reads it back, typed via `HonoResourceServerVariables`. Passing a scope to
`protect("write")` additionally requires that scope.

When a `POST` carries no `Authorization` header and is form-encoded,
`protect()` also looks for an `access_token` field in the body (RFC 6750 §2.2).
It reads at most `maxTokenBodyBytes` of the body for that, 16 KiB by default,
and treats a larger body as carrying no token. That bound covers only the
token search. Mount your own body limit, such as Hono's `bodyLimit`, ahead of
`protect()` on any route that reads its body, so an anonymous oversized body
is refused before authentication:

```ts
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";

declare const app: Hono;
declare const resourceServer: HonoResourceServer<{ client: { id: string }; user: { id: string } }>;

app.use("/api/*", bodyLimit({ maxSize: 64 * 1024 }));
app.use("/api/*", resourceServer.protect());
```

### On Express

`ExpressResourceServer` (from `@udibo/oauth2/express/resource-server`) takes
the same options and offers the same middleware for Express 4 or 5. It stores
the authenticated context on `res.locals`, so `getContext(res)` reads it back:

```ts
import express from "express";
import { ExpressResourceServer } from "@udibo/oauth2/express/resource-server";
import type { TokenReader } from "@udibo/oauth2/server";

interface Client {
  id: string;
}

interface User {
  id: string;
}

declare const tokenReader: TokenReader<{ client: Client; user: User }>;

const resourceServer = new ExpressResourceServer<{ client: Client; user: User }>({
  services: { tokenService: tokenReader },
  realm: "Example API",
});

const app = express();

app.use("/api/private", resourceServer.protect());
app.get("/api/private", (_req, res) => {
  const { client, user } = resourceServer.getContext(res);
  res.json({ client: client.id, user: user?.id });
});

app.post(
  "/api/items",
  resourceServer.protect("write"),
  express.json({ limit: "64kb" }),
  (req, res) => {
    res.status(201).json(req.body);
  },
);
```

The Express `protect()` never reads the request stream, so a body parser
mounted after it still receives the body. It finds a form-encoded
`access_token` only when a body parser has already parsed it onto `req.body`
as a single string; a repeated or nested `access_token` counts as no token. With
no parser in front, send the token in the `Authorization` header.

### Accept DPoP-bound tokens

A token bound to a client key with DPoP (RFC 9449) is useless without that
key. Pass the `dpop` option and the public `origin` of the API, and the
resource server accepts bound tokens under the `DPoP` scheme:

```ts
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import {
  MemoryDpopReplayStore,
  type TokenReader,
} from "@udibo/oauth2/server";

interface Client {
  id: string;
}

interface User {
  id: string;
}

declare const tokenReader: TokenReader<{ client: Client; user: User }>;

const resourceServer = new HonoResourceServer<{ client: Client; user: User }>({
  services: { tokenService: tokenReader },
  origin: "https://api.example.com",
  dpop: { replayStore: new MemoryDpopReplayStore() },
});
```

Each request carries `Authorization: DPoP <token>` and a `DPoP` proof signed by
the token's key, naming the request method, the origin plus the request path,
and the hash of the token. A bound token sent as `Bearer` is refused, and so is
an unbound token sent as `DPoP`; unbound tokens still work as bearer tokens.
A resource server without the `dpop` option refuses a bound token sent as
`Bearer` too, so a stolen bound token never works as a plain bearer token;
`acceptBoundTokensAsBearer: true` turns that off for an API that cannot check
proofs yet.
Refusals carry both a `Bearer` and a `DPoP` challenge. The origin comes from
your configuration, never from the request's `Host`. Both token readers and the
token service path read the binding: `JwksTokenReader` from the `cnf` claim and
`IntrospectionTokenReader` from the introspection response's `cnf`.
`MemoryDpopReplayStore` is per process, so an API on several instances needs a
shared `DpopReplayStore` to refuse a proof replayed to another instance.
`DirectClient` with the `dpop` option sends these requests; see
[calling the API with a token](#calling-the-api-with-a-token).

## Layering scopes under one authenticated mount

When routes under a single mount need different scopes, authenticate once with a
bare `protect()` and layer `requireScope(scope)` per route. `requireScope`
asserts the scope against the context `protect` already populated — no second
token lookup — and emits the identical `insufficient_scope` response:

```ts
import type { Handler, Hono } from "hono";
import type { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import type { Client } from "@udibo/oauth2/server";

declare const app: Hono;
declare const resourceServer: HonoResourceServer<{ client: Client; user: unknown }>;
declare const listItems: Handler;
declare const createItem: Handler;

app.use("/api/items/*", resourceServer.protect());
app.get("/api/items", resourceServer.requireScope("read"), listItems);
app.post("/api/items", resourceServer.requireScope("write"), createItem);
```

This layering fails safe: every route under the mount is authenticated
regardless, and a route missing its `requireScope` is merely under-scoped, never
wide open.

For handlers that want to authenticate inline instead of via middleware,
`resourceServer.authenticate(c, scope?)` throws typed errors on failure; pair it
with `resourceServer.handleAuthError(error)` to convert them to responses.

## Checking the person, not just the client: the Authorization object

Scope answers what the **client application** was delegated. When the issuer
also stamps user-authorization claims into its tokens — `roles`, `permissions`,
and the active organization's `org_id`/`org_slug`/`org_roles` — the
authenticated context carries them as one checkable object,
`context.authorization`, built the same way from either validation strategy (the
JWT's verified payload, or the introspection response's extension fields — the
authorization server's `introspectionClaims` option is what puts them there):

```ts
import type { Handler, Hono } from "hono";
import type { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import { Scope, type Client } from "@udibo/oauth2/server";

declare const app: Hono;
declare const resourceServer: HonoResourceServer<{ client: Client; user: unknown }>;
declare const createPost: Handler;
declare const removePost: Handler;

app.use("/api/*", resourceServer.protect());

app.post(
  "/api/posts",
  resourceServer.require({
    scope: new Scope("posts:write"),
    permission: ["posts:write"],
  }),
  createPost,
);

app.delete(
  "/api/orgs/acme/posts/:id",
  resourceServer.require({
    organization: { kind: "is", organization: { kind: "slug", slug: "acme" } },
    orgRole: ["admin"],
  }),
  removePost,
);
```

An `organization` condition takes `{ kind: "any" }` for any active
organization, or `{ kind: "is", organization }` for one organization, named by
`{ kind: "id", id }`, which matches only the `org_id` claim, or
`{ kind: "slug", slug }`, which matches only `org_slug`. An id is never compared
with the slug, so a slug chosen to spell another organization's id cannot pass
an id check. Prefer the id when you store one: it never changes, while a slug can be
renamed.

`require(conditions)` layers under `protect()` exactly like `requireScope`: AND
semantics across keys, arrays mean all-of. A failed `scope` condition answers
the same `insufficient_scope` challenge `requireScope` sends; a failed
permission, role, or organization condition answers a plain 403 whose body
carries `insufficient_permissions` (RFC 6750 registers no challenge code for
it). Any-of checks are deliberately not expressible in the middleware — branch
on the object in a handler, where the semantics stay visible:

```ts
import type { Context } from "hono";
import type { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import type { Client } from "@udibo/oauth2/server";

declare const c: Context;
declare const resourceServer: HonoResourceServer<{ client: Client; user: unknown }>;

const { authorization } = resourceServer.getContext(c);
authorization.can("posts:write"); // permission — the recommended check
authorization.hasRole("editor"); // issuer-wide role
authorization.hasOrgRole("admin"); // role in the active organization
authorization.inOrganization({ kind: "id", id: "org_7Hk2" }); // active organization's id (org_id)
authorization.inOrganization({ kind: "slug", slug: "acme" }); // or its slug (org_slug)
authorization.hasScope("posts:read"); // client delegation
```

The predicates read the granted scope and the verified claims. With
scope alone, the role, permission and organization checks all fail.
An issuer can grant a service a permission too. A successful `can`
check alone therefore cannot establish that a person signed in.
For a user-only action, require a verified user as well as the permission.

What the credential's own claims cannot answer stays behind a network call — an
organization the credential was not issued in, and any resource-level question,
because a grant on one of your resource instances never rides a credential.
Freshness is not on that list for every reader, because it is a property of the
surface rather than of the token. Strategy 1 gets claims computed for the
request in hand, so against an issuer whose hooks answer from live state they
are not a stale answer; strategy 2 holds what was computed when the token was
signed — the same lag as
[the revocation trade-off above](#strategy-2-local-jwt-validation-against-the-jwks-endpoint).

`checkPermissions` from `@udibo/oauth2/client` wraps a bearer-authenticated
check endpoint for these. **It answers only for the scope you name**, so it
replaces a claim only when it names the claim's scope: pass
`resource: { type: "organization", id: org_id }` to ask what a claim resolved
for that organization answered. Leave `resource` off — `permissions` is always
required, so a request without it is a 400 rather than a wider answer — and you
get the endpoint's default scope, which need not be the claim's; where that
default is narrower, a permission the subject holds through an organization
comes back `false`. That applies to either strategy, because an introspected
claim carries the same organization-granted half. One cost of echoing: an
`org_id` signed into a token can name an organization deleted since, which
answers 404 and reaches you as a thrown `ServerError`.

## Test Hono JWT scopes and permissions

Why can a valid JWT get a 403 in Hono? The token may lack the scope
delegated to the client, or the person may lack a permission in the
active organization. Check both before publishing a report.

With Node.js 22.18 or later, run `npm install @udibo/oauth2 hono`.
Save this as `publish.mts` and run `node publish.mts`. The
[Hono test requests](https://hono.dev/docs/guides/testing) stay in memory.
The same person belongs to two organizations and can publish in only one.

```ts
import assert from "node:assert/strict";
import { Hono } from "hono";
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import { Scope } from "@udibo/oauth2/server";
import { JwksTokenReader } from "@udibo/oauth2/server/resource";
import { createFakeTenant } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const audience = "https://reports.example";
const tenant = await createFakeTenant({ issuer });
await tenant.addClient({ id: "web", audience, accessTokenFormat: "jwt" });
await tenant.addUser({ id: "42", username: "ada" });
tenant.addOrganization({ id: "north", slug: "north" });
tenant.addOrganization({ id: "south", slug: "south" });
tenant.addMember("north", "42", { permissions: ["reports:publish"] });
tenant.addMember("south", "42");

type App = { client: { id: string }; user: { id: string } };
const tokenService = new JwksTokenReader<App>({
  issuer,
  audience,
  fetch: (input, init) => tenant.fetch(new Request(input, init)),
  getClient: (claims) => ({ id: String(claims.client_id) }),
  getUser: (claims) => (claims.sub === "42" ? { id: claims.sub } : undefined),
});
const server = new HonoResourceServer<App>({ services: { tokenService } });
const app = new Hono();
app.use("/api/*", server.protect());
app.post(
  "/api/publish",
  server.require({
    scope: new Scope("reports:write"),
    permission: ["reports:publish"],
  }),
  (c) => {
    const { user } = server.getContext(c);
    if (!user) return c.text("User required", 403);
    return c.json({ user: user.id });
  },
);

async function publish(organizationId: string, scope: string) {
  const token = await tenant.issueAccessToken({
    clientId: "web",
    userId: "42",
    organizationId,
    scope,
  });
  return app.request("/api/publish", {
    method: "POST",
    headers: { Authorization: "Bearer " + token },
  });
}

const readOnly = await publish("north", "reports:read");
assert.equal(readOnly.status, 403);
assert.match(readOnly.headers.get("www-authenticate") ?? "", /insufficient_scope/);
const denied = await publish("south", "reports:write");
assert.equal(denied.status, 403);
assert.equal((await denied.json()).error, "insufficient_permissions");
const allowed = await publish("north", "reports:write");
assert.equal(allowed.status, 200);
assert.deepEqual(await allowed.json(), { user: "42" });
console.log(readOnly.status, denied.status, allowed.status);
```

Expect `403 403 200`. Each request carries a signed JWT for the same API.

| Active organization | Scope | Result |
| --- | --- | --- |
| North | `reports:read` | 403 with `insufficient_scope` in the bearer challenge. |
| South | `reports:write` | 403 with `insufficient_permissions` in the JSON body. |
| North | `reports:write` | 200 with the verified user ID. |

Here `getUser` recognizes one test account. In your app, look up real
users for this issuer. A machine token can name the client in `sub`.

For a real report, check that its organization matches the active
organization before applying the change. A permission in North alone
cannot authorize a write to a report in South. Use an issuer that puts
the expected permission claims into the access token, and remove the test
`fetch` so the reader can retrieve the issuer's keys over HTTPS.

## What failures look like on the wire

The middleware produces RFC 6750-conformant responses; you don't build these
yourself:

- **No token sent** → `401` with
  `WWW-Authenticate: Bearer realm="Example
  API"`. Per RFC 6750 §3.1, a request
  with no credentials gets a bare challenge with no error code.
- **Invalid or expired token** → `401` with
  `WWW-Authenticate: Bearer
  realm="Example API", error="invalid_token", error_description="..."`.
  The `DirectClient`'s `fetch` wrapper keys its silent-refresh retry off exactly
  this challenge.
- **Valid token, missing scope** → `403` with
  `WWW-Authenticate: Bearer
  realm="Example API", error="insufficient_scope", scope="write"`,
  naming the scope the route required.
- **A request target that names another host** → `400 invalid_request` from
  the Hono adapter, before `resolve` runs, when the request URL's host differs
  from the `Host` header, as an absolute-form target
  (`GET http://other.example/… HTTP/1.1`) produces, when that host name ends
  in `.`, and, under
  `@hono/node-server`, when an absolute-form target arrives with no `Host`
  header. A request your code builds with `app.request("/path")` has no `Host`
  and is not refused. The check for a missing `Host` reads the raw target from
  the `env` `@hono/node-server` passes to your fetch handler, so pass that `env`
  on: `serve({ fetch: app.fetch })`, or `(req, env) => app.fetch(req, env)` in a
  wrapper; `(req) => app.fetch(req)` turns that check off. The Express adapter
  passes an error to `next` for the same requests. Only the host and port are
  compared: the URL's scheme is whatever the adapter or proxy configuration
  says. A `resolve` that keys on `request.url` should still check its host
  against a list you trust, and take the public origin from trusted
  configuration: the `Host` header is the caller's to choose too. A middleware
  that rebuilds the request with a public URL from `X-Forwarded-Host` must set
  `Host` on the rebuilt request too:

  ```ts
  import { Hono } from "hono";

  const app = new Hono();
  app.use(async (c, next) => {
    const forwardedHost = c.req.header("x-forwarded-host");
    if (forwardedHost === "api.example.com") {
      const { pathname, search } = new URL(c.req.url);
      const publicUrl = new URL(pathname + search, `https://${forwardedHost}`);
      const { method, headers, body } = c.req.raw;
      const init: RequestInit & { duplex: "half" } = {
        method,
        headers,
        body,
        duplex: "half",
      };
      c.req.raw = new Request(publicUrl, init);
      c.req.raw.headers.set("host", publicUrl.host);
    }
    await next();
  });
  ```

The challenge carries an `error` code only for the three codes RFC 6750 §3.1
registers — `invalid_request`, `invalid_token`, `insufficient_scope`. Any other
code, including the `access_denied` raised when a request presents no
credentials at all, yields a bare `Bearer realm="…"`, because §3.1 says a
challenge must not carry an unregistered code and must not carry one at all when
no credentials were presented. The consequence for your own guards: throw
`InsufficientScopeError` (403) when you mean "the token is fine, the scope is
not", and `InvalidTokenError` (401) when you mean "this token is no good". Throw
anything else and the client sees a bare challenge, which it will read as
"credentials missing" and answer by starting a fresh sign-in.

A header carries only a narrow character set, so the challenge stays inside it.
`realm` must be printable ASCII; the constructor throws a `TypeError` for
anything else, so pass an ASCII form of a product name such as `"Lodz
Projects"` rather than `"Łódź Projects"`. The challenge's `error_description`
is the description the oauth2 response body carries (the error's
`error_description` extension, else its exposed message, so an error built with
`expose: false` shows only the generic text in both), mapped to the RFC 6750 §3
set: `"` becomes `'` and any other character outside it becomes `?`. The body
keeps that description unmapped. A required scope with any token outside the
set is left out of the challenge rather than named in part.

Response bodies default to the RFC 6749 JSON shape (`error`,
`error_description`, `error_uri`). Pass `errorFormat: "problem-details"` to the
constructor to emit RFC 9457 Problem Details (`application/problem+json`)
instead: `status`, `title`, `detail` carrying the message, `type` carrying the
URI when set, the OAuth2 `error` code and any other extension members such as
`requiredScope`. The body does not repeat the message as `error_description`; a
client reads `error` and `error_description` from the `WWW-Authenticate`
challenge, which both formats send. On an authorization server the option covers its
protected resources (`protect()` and UserInfo); its OAuth endpoints always
answer in the RFC 6749 format.
Errors thrown from your own services (any `OAuth2Error` subclass, which are all
`HttpError` instances) are converted through the same path, and only an error's
`detail` reaches the wire, so internal diagnostic detail stays in your
logs.

```ts
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import type { TokenReader } from "@udibo/oauth2/server";

interface Client {
  id: string;
}

interface User {
  id: string;
  username?: string;
}

declare const tokenReader: TokenReader<{ client: Client; user: User }>;

const resourceServer = new HonoResourceServer<{ client: Client; user: User }>({
  services: { tokenService: tokenReader },
  realm: "Example API",
  errorFormat: "problem-details",
});
```

## Calling the API with a token

**Direct clients** (a service or SPA holding its own tokens) use `DirectClient`
from `@udibo/oauth2/client`. After completing a grant, its `fetch` wrapper
attaches `Authorization: Bearer <token>` and, on a 401 whose challenge says
`invalid_token`, silently refreshes and retries once:

```ts
import { DirectClient } from "@udibo/oauth2/client";

const client = new DirectClient({
  clientId: "my-service",
  clientSecret: process.env.CLIENT_SECRET!,
  endpoints: {
    token: "https://auth.example.com/oauth2/token",
    revocation: "https://auth.example.com/oauth2/revoke",
  },
});

await client.getClientCredentialsToken({ scope: "read" });
const response = await client.fetch("https://api.example.com/api/private");
```

`fetch` takes the same arguments the global one does, including a `Request`:
that request's own headers **and** its body reach the server, `init.headers` win
on a name collision, and a caller-set `Authorization` header is left alone. A
`Request`-shaped POST is cloned before the first send, so its body is replayed
on the post-refresh retry rather than arriving empty. The same rules hold for
`BffClient.fetch`, which additionally adds the `x-csrf` header only when the
request does not already carry one. A retry that fails at the transport level
rejects; only a failed _refresh_ falls back to reporting the original `401`.

Give `DirectClient` the `dpop` option to bind its tokens to a key it holds
(RFC 9449). Each token request then carries a proof, and `fetch` and
`getUserInfo` send a bound token as `Authorization: DPoP <token>` with a fresh
proof for that request, retrying once when a server answers `use_dpop_nonce`:

```ts
import { DirectClient, generateDpopKey } from "@udibo/oauth2/client";

const client = new DirectClient({
  clientId: "my-agent",
  clientSecret: process.env.CLIENT_SECRET!,
  issuer: "https://auth.example.com",
  dpop: { key: await generateDpopKey() },
});

await client.getClientCredentialsToken({ scope: "read" });
const response = await client.fetch("https://api.example.com/api/private");
```

`dpop: {}` generates a non-extractable key on first use and keeps it in
memory. A public client's refresh token is bound to the key too, so a client
that keeps its refresh token across restarts must keep the key with it and pass
it back as `{ key }`; a `CryptoKey` can be stored in IndexedDB without
exporting it. For a request `fetch` cannot send, `getAuthorizationHeaders({
method, url })` returns the headers for that one request. A server that does
not support DPoP issues a bearer token, which the client then sends as one.
`HonoBff` refuses a client with this option, because the browser never holds
the BFF's tokens.

`DirectClient` also re-resolves discovery metadata as it ages. Constructed with
an `issuer` and no `discoveryCache`, it re-discovers after
`DEFAULT_DISCOVERY_TTL_MS` (1 hour); given a `discoveryCache`, `resolve` reports
`{ metadata, expiresAt }` and the client holds the document until that
`expiresAt`, so the cache is read once per entry lifetime rather than once per
endpoint lookup. A remote `DiscoveryCache` implementation therefore needs no
memo of its own — it just reports the entry's own expiry, never later.

From the same origin, send the CSRF header even on GET when the browser uses
a session cookie. For example, call the route below with
`await fetch("/api/items", { headers: { "x-csrf": "1" } })`.
The same header is required when the backend proxies the request.

**Browser frontends** should not hold tokens at all — put a `HonoBff` (from
`@udibo/oauth2/hono/bff`) in front. The BFF keeps tokens server-side against a
session cookie, and `bff.protect(scope?)` guards an API route by accepting
**either** the session cookie (resolved to the stored access token, refreshed
near expiry, then validated against your resource server) **or** an inbound
bearer token, so browsers and machine-to-machine clients share one guard:

```ts
import type { Handler, Hono } from "hono";
import type { HonoBff } from "@udibo/oauth2/hono/bff";

declare const app: Hono;
declare const bff: HonoBff;
declare const listItems: Handler;
declare const createItem: Handler;

app.use("/api/*", bff.protect());
app.get("/api/items", bff.requireScope("read"), listItems);
app.post("/api/items", bff.requireScope("write"), createItem);
```

When you'd rather compose the chain yourself — for example, a downstream
middleware expects the bearer token in the `Authorization` header —
`bff.attachToken()` resolves the session and sets the header on the inbound
request, then your `resourceServer.protect()` validates it as usual:

```ts
import type { Hono } from "hono";
import type { HonoBff } from "@udibo/oauth2/hono/bff";
import type { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import type { Client } from "@udibo/oauth2/server";

declare const app: Hono;
declare const bff: HonoBff;
declare const resourceServer: HonoResourceServer<{ client: Client; user: unknown }>;

app.use("/api/*", bff.attachToken(), resourceServer.protect());
```

Prefer `bff.protect()` unless you need the header: it doesn't mutate the
request, so middleware ordering doesn't matter.

**Both let an inbound bearer win.** A request that carries `Authorization:
Bearer …` is authenticated by _that_ token: `protect()` validates it directly,
and `attachToken()` passes it on untouched for the guard behind it. So one guard
serves both the BFF's own frontend (session cookie and CSRF header) and
machine-to-machine callers. For a user-only route, first check that the issuer and
your `getUser` mapper distinguish a person from a service account.
Require that user in `resourceServer.getContext(c)` and check the action
against that user's permissions. Test a valid machine token on the same
route and expect a refusal. Keep the BFF's CSRF check enabled for
cookie requests and review the app's cross-origin policy.

Both BFF examples
([`app-with-own-auth`](https://github.com/udibo/oauth2/tree/main/typescript/examples/hono/app-with-own-auth),
[`app-with-external-auth`](https://github.com/udibo/oauth2/tree/main/typescript/examples/hono/app-with-external-auth))
run this pattern end to end.

### When the API is a separate service

`protect()` and `attachToken()` both assume the resource server is
**co-located** — validation happens in this process. When the API is a different
service, `bff.proxy()` forwards the call instead: it reads the session, attaches
the access token server-side, and streams the response back. This is the full
proxying BFF the IETF "OAuth 2.0 for Browser-Based Apps" BCP §6.1.1 recommends
for sensitive apps: the token never reaches the browser, and since the browser
only talks to its own origin, there is no CORS to configure.

```ts
import type { Hono } from "hono";
import type { HonoBff } from "@udibo/oauth2/hono/bff";

declare const app: Hono;
declare const bff: HonoBff;

app.all(
  "/api/*",
  bff.proxy("https://api.example.com/v1", { stripPrefix: "/api" }),
);
```

`GET /api/things?page=2` becomes `GET https://api.example.com/v1/things?page=2`
with `Authorization: Bearer <the session's token>`. What it does, and what it
deliberately does not do:

| Concern          | Behavior                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Target           | Fixed at mount time. Only the path and query come from the request, so the proxy can't be steered at another host. A query parameter pinned on the target (`https://api.example.com/v1?tenant=acme`) is merged into every call and wins over an inbound parameter of the same name.                                                                                                                                                                                                                                                                                                                                                        |
| Auth             | Session cookie only. An inbound `Authorization` is ignored **and** never forwarded — point machine-to-machine clients at the resource server directly.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Refresh          | Proactive near expiry (as `protect()`), plus one retry after an upstream `401` carrying `error="invalid_token"`. Concurrent requests on one instance share one exchange, and a session store that implements `withRefreshLock` extends that across instances, so a stateful store never presents a rotating refresh token twice ([refresh across instances](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md#bff-sessions)). The session ends only when the IdP says the grant is dead — a network blip, 5xx, or 429 answers `502` and leaves the session intact.                                                                                                                                                                                                                                                                                        |
| CSRF             | The same custom-header check as the rest of the credentialed BFF surface, so mounting a proxy can't reopen it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Request headers  | An allowlist (`DEFAULT_PROXY_FORWARD_HEADERS`, extendable via `forwardHeaders`). The session cookie, `Authorization`, `Host`, and hop-by-hop never cross.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Response headers | Everything except upstream `Set-Cookie` and hop-by-hop — both the fixed set and whatever the response's `Connection` field names. Content coding and length are dropped only when a body is streamed back (`fetch` already decoded it), so a `HEAD` keeps its `Content-Length`. `Location` / `Content-Location` pointing under the target are rewritten into the mount's namespace, so a `201` is followable and the upstream's hostname stays private. The response is marked `private`, `Vary: Cookie`, and `nosniff` — it is cookie-authenticated and served from your origin. Status and problem-details bodies pass through verbatim. |
| Bodies           | Streamed both ways — nothing is buffered. Bodied requests are not retried, since the body has already been sent.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Redirects        | Returned to the browser, never followed, so the token isn't replayed to an unvetted `Location`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Paths            | An encoded separator inside a segment (`/files/a%2Fb`) is forwarded as-is, since it's a legitimate resource id. A segment that decodes to a `..` — or whose percent-escape is malformed, like the overlong `%C0%AF` — is refused, because a lenient upstream decoder could reconstruct `../` from it.                                                                                                                                                                                                                                                                                                                                      |

The BFF generates only four responses of its own: `401` `invalid_token` (no
session, or the refresh failed), `403` `csrf_validation_failed`, `400`
`invalid_request` (a rejected path segment), and `502` `temporarily_unavailable`
(upstream unreachable).

Mount it before any middleware that reads the request body — the proxy forwards
`c.req.raw.body` as a stream, and a middleware that already consumed it leaves
nothing to forward.

One thing the proxy cannot do for you: an upstream that returns `text/html`
renders on **your** origin, same-origin with your session cookie. `nosniff`
stops content-type sniffing, but a genuine `Content-Type: text/html` is still
honored. Proxy APIs that return data, not documents — or add a
`Content-Security-Policy` on the mount.
[`app-with-external-auth`](https://github.com/udibo/oauth2/tree/main/typescript/examples/hono/app-with-external-auth)
runs both topologies side by side: in-process `/api/*` and proxied
`/remote-api/*`.

## Where to go next

- [Become an OAuth Provider](./host-an-authorization-server.md) — stand up the
  authorization server these tokens come from.
- [Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md) — the honest list, including the
  introspection field subset and the signing algorithms.
- The [testing guide](testing.md) covers testing protected routes without a live
  identity provider.
