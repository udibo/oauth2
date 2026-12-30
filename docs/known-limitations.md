# Known Limitations

> **Every language.** This page applies to the TypeScript and Rust
> implementations alike. It names things the TypeScript way: types keep the
> same names in Rust, methods and options use the same words in snake_case
> (`replaceCredential` is `replace_credential`), an option TypeScript takes in
> milliseconds (`maxAgeMs`) takes a `Duration` in Rust, and a contract suite
> `runXContractTests` is the macro `run_x_contract_tests!`.
> [`rust/EXPORTS.md`](../rust/EXPORTS.md) maps every TypeScript export to its
> Rust path. Where the languages differ, the page says so.

Behavior to account for when choosing and deploying an integration. The API
reference documents each option; this page collects cross-cutting limits and
application-owned responsibilities.

## Request logging

OAuth callbacks carry authorization codes and state in query parameters. In
TypeScript, mount
`requestLogger()` from `@udibo/oauth2/hono/log` before authentication routes. It
writes one line per request with every query value replaced by `[redacted]`,
including the requests a handler dispatches to the app in process, which it
folds into the outer request's line. For
other loggers or telemetry, use `redactedRequestTarget(url)` before recording
the URL.

Rust has no request logger of its own: the crates report through `tracing`
and never record a query value. A request-logging layer you add, such as
tower-http's `TraceLayer`, records the URI it is given, so configure it to log
the path without the query, at least on the callback route.

The pathname and parameter names remain visible, so do not put secrets there.
The middleware does not control reverse-proxy access logs, tracing exporters, or
logs your own handlers emit. Configure those separately to avoid recording
credentials, request bodies, or raw callback URLs.

## Request body limits

The package caps the bodies it reads before authenticating the caller. Each read
counts bytes as they arrive and stops at the cap, whatever the `Content-Length`
header claims, and a body with no `Content-Length` (chunked) is counted the same
way. The caps default to 64 KiB, far above the largest legitimate field, a JWT
of a few KiB, except the resource server's token search, which defaults to
16 KiB.

- **`AuthorizationServer`** caps the token, revocation, introspection, device
  authorization and end-session endpoints, and a form `POST` to the
  authorization endpoint, with `maxBodyBytes`. An oversized body
  gets `413` with `error: "invalid_request"`: RFC 6749 §5.2 names no error code
  for size, and `413` tells the client that retrying the same body cannot
  succeed.
- **The BFF** (`HonoBff` and `ExpressBff` in TypeScript, `Bff` in Rust) caps the back-channel logout receiver with
  `backchannelLogout.maxBodyBytes`. An oversized body gets `400` with
  `error: "invalid_request"`, because OIDC Back-Channel Logout 1.0 §2.8 requires
  `400` for every failed logout request. `verifyLogoutToken` is not called. In
  TypeScript, when a middleware mounted before the receiver has already read the body (for
  example with `c.req.parseBody()`), the receiver reads Hono's parsed copy and
  the cap does not apply, so that middleware needs its own limit. Express
  re-encodes single-valued fields from a parsed URL-encoded form and caps
  the reconstructed body. Set a limit on the parser as well, since it already
  read the original bytes. Mount the Express API proxy before body parsers.
  It needs the original stream and refuses a consumed body with 400.
- **`ResourceServer`** (and so `protect()`, `authenticate()` and an
  `AuthorizationServer`'s userinfo endpoint) looks for an RFC 6750 §2.2
  `access_token` in a form-encoded `POST` body when the request carries no
  bearer `Authorization` header. It reads at most `maxTokenBodyBytes` (16 KiB,
  Node's default limit on a request's whole header block) from a copy of the
  body. A larger body is not searched: the request counts as carrying no token,
  so `protect()` answers `401`, and the rest of the body is left unread for the
  route. Send the token in the `Authorization` header from any client whose form
  bodies are larger.
- **The identity routes** (`honoIdentityRoutes`; the axum `IdentityRoutes` in
  Rust) cap the sign-up, sign-in, password-reset and
  email-verification bodies with `maxBodyBytes`. An oversized body gets `413`
  with `error: "invalid_request"` before the identity service is called. As with
  the back-channel receiver, a middleware that already read the body leaves the
  routes Hono's parsed copy, uncapped.

The caps bound what the package reads, not what your own routes read. A route
behind `protect()` that parses its body still needs a request-size limit, in
your framework (for example Hono's `bodyLimit` middleware, or tower-http's
`RequestBodyLimitLayer` in axum) or your reverse
proxy. Mount that limit ahead of `protect()` so an anonymous oversized body is
refused before any authentication work.

The `udibo-oauth2 idp dev` server caps its sign-in, consent and admin bodies at
64 KiB and answers a larger one with `413`.

## Response size limits

The package also caps every response its runtime code reads from a server it
calls; the `@udibo/oauth2/testing` suites, which run only in your tests, do not.
As with request bodies, each read counts bytes as they arrive and cancels the
response at the cap. A `Content-Length` over the cap is refused before any of
the body is read, and a chunked response with no `Content-Length` is cut off at
the cap.

- **`JwksTokenReader`** caps the discovery document and the JWKS with
  `maxResponseBytes`, default 256 KiB. A larger response fails the key refresh
  with `ServerError`, as a malformed one does. A body that stops arriving before
  `fetchTimeoutMs` gives `TemporarilyUnavailableError`.
- **`IntrospectionTokenReader`** caps the introspection response with
  `maxResponseBytes`, default 64 KiB, and fails the same way.
- **`breachedPasswordValidator`** caps the range response with
  `maxResponseBytes`, default 1 MiB. A larger response counts as the range API
  being unavailable, so `failOpen` decides whether the password is allowed.
- **`DirectClient`, `BffClient` and `checkPermissions`** cap every
  authorization-server response at 64 KiB. **The external connectors** cap token, profile, UserInfo and Apple
  JWKS responses at 64 KiB, and an oversized error body is left out of the error
  message. These caps are fixed. An oversized OIDC UserInfo response is
  discarded like any other UserInfo failure, so the profile comes from the
  id_token claims alone.

A cap bounds how much a response can send, not how long it can take. **The
external connectors** also give each request they send a fixed 10-second
deadline: the token exchange, the profile and GitHub API reads, OIDC UserInfo,
and Apple's JWKS. The deadline covers the connection, the response headers and
the whole body, including an error body read for the message. A provider that
stops sending at any point fails the sign-in with `ExternalAuthError`
`provider_error` once it passes, and the connection is closed. An OIDC UserInfo
request that misses it is a UserInfo failure like any other, so the profile
comes from the id_token claims alone. The OIDC connector's discovery and token
requests go through `DirectClient`, which bounds each one at 10 seconds as well.
An injected `fetch` must pass the request's `signal` through, or none of these
deadlines reaches the transport. In Rust the caps and deadlines travel as the
`HttpLimits` each call hands its `HttpClient`: `ReqwestHttpClient` enforces
them, and a client of your own must stop at `max_response_bytes` and `timeout`
as well.

## BFF storage across instances

The BFF requires `sessionStore` and `authRequestStorage` and has no default for
either. In TypeScript, constructing `HonoBff` or `ExpressBff` without one throws a `TypeError`
naming the option; in Rust both are arguments of `Bff::builder`.
The memory stores, `MemorySessionStore` and `MemoryAuthRequestStorageFactory`,
must be chosen explicitly and serve one process only: behind a load balancer a
session created on one instance is unknown on the others, so the user appears
signed out, and a sign-in whose callback reaches another instance fails. See
[choosing the BFF's stores](production-deployment.md#choosing-the-bffs-stores)
for which store fits which deployment.

## Rate limit and lockout storage across instances

`DefaultRateLimiter` and `DefaultAccountLockout` require a `store` and have no default. In
TypeScript, constructing either without one throws a `TypeError` naming the
option; in Rust the store is the argument of `new`.
`MemoryRateLimitStore` and `MemoryLockoutStore` must be chosen explicitly and
serve one process only: behind a load balancer each instance keeps its own
counters, so a client gets the rate limit once per instance, an attacker gets
`maxAttempts` password guesses per instance, and a lock on one instance does not
stop sign-in on another. Pass a `RateLimitStore` and a `LockoutStore` over
Redis or a database every instance shares, with an atomic `increment`.

A `LockoutStore` without the optional `lock` is locked with an unconditional
`set` after `increment`. An over-budget attempt whose lock lands after a
concurrent successful sign-in reset the account locks it again, with no
lockout event, and concurrent attempts past the threshold each overwrite the
lock, so its end can land later than the `lockedUntil` the lockout event
reported. With `lock`, an active lock's end is left alone and every attempt
reports the end the store holds; a lock after a reset is refused and the attempt is counted
again against the fresh record, once. If that second lock is refused as well,
because another reset landed in between or the store's `lock` never writes,
the attempt reports the account unlocked and reaches the password check: no
lock exists to enforce, and `DefaultAccountLockout` does not retry further.

The mail flows (password reset, email verification, account unlock, sign-in
links and sign-in codes) count 10 requests per address per 15 minutes by
default, even without a limiter, so a script cannot flood one inbox. The same
count lets anyone who knows an address spend its budget and hold back that
address's mail for up to 15 minutes. That is the usual trade against mail
bombing. To shift it, pass a limiter for those flows with a larger budget, or
combine the address with the caller's network address in your own
`RateLimiter` key, accepting that a distributed sender then gets more mail
through.

## DirectClient storage outside a browser

In a browser document `DirectClient` keeps pending sign-ins in
`SessionStorageAuthRequestStorage` and the refresh token in memory. Outside a
browser it has no default for either. `login` and `exchangeAuthorizationCode`
throw a `TypeError` unless the client or the call has an `authRequestStorage`,
and `handleAuthorizationCallback`, `startDeviceAuthorization` and
`pollDeviceToken` throw one unless the client has a `refreshTokenStorage`. Each
check runs before any request and before a pending sign-in is claimed. A
client that only runs client credentials needs neither; it never stores a
refresh token, and drops one a non-conforming server returns. Pass
`MemoryAuthRequestStorage` and `MemoryRefreshTokenStorage` explicitly for a
single process, tests and local development.

## Pending sign-in limits

Anyone can start a sign-in. `HonoBff`'s `/auth/login` stores the pending
request (`state`, PKCE verifier, return path) before it knows who the caller is,
so the package bounds what each start can cost:

- **`return_to` is capped at 2048 UTF-16 code units.** `safeReturnTo` treats a longer
  value as unsafe and returns the fallback, so `HonoBff` stores and redirects to
  `defaultReturnTo` instead. Change the cap with `HonoBffOptions.maxReturnToLength`
  (or `safeReturnTo`'s `maxLength` and `loginContinuation`'s
  `maxReturnToLength`); `Infinity` removes it.
- **`MemoryAuthRequestStorage` holds at most 1000 records.** This is what
  `MemoryAuthRequestStorageFactory` gives the BFF, and the client's fallback in
  a browser document without `sessionStorage`. It keeps pending sign-ins in one process, so a callback served by
  another instance fails with an unknown `state`; use it only for a single
  process, tests and local development. A write beyond the cap evicts the oldest-written record,
  so memory stays bounded however many starts arrive. Raise or lower it with
  `maxEntries`. The cap protects memory, not sign-in: a burst of anonymous starts
  evicts real users' pending sign-ins, and their callbacks then fail with an
  unknown `state`.
- **`EncryptedCookieAuthRequestStorage` keeps nothing on the server.** Each
  browser carries its own pending requests: at most `maxPending` (3), and fewer
  when keeping them all would push the sealed cookie past about 4 KB, which a
  browser drops silently. One browser's starts cannot evict another browser's.
  The size trim never drops the record being written, so a single record with a
  long non-ASCII `return_to` (up to three UTF-8 bytes per code unit) can still
  exceed 4 KB; that browser's cookie is dropped and the sign-in fails. Lower
  `maxReturnToLength` if your return paths are not ASCII.
  Use this store for any deployment with more than one instance, and for any
  deployment where sign-in can be reached anonymously from the internet.

A rate limit on the login route, in your framework or reverse proxy, still
limits how often one client can start a sign-in. The caps only bound the memory
each start can cost.

## Authorization response issuer (RFC 9207)

The authorization server adds `iss` to every redirect from its authorization
endpoint and advertises `authorization_response_iss_parameter_supported`.
`DirectClient.handleAuthorizationCallback`, `HonoBff`'s `/auth/callback` and
the external sign-in connectors check it before they redeem the code. The check
has these limits:

- **A request that resolves no `issuer` gets no `iss`.** Such a server cannot
  serve metadata either, so configure `issuer` in `resolve`.
- **A `DirectClient` configured with `endpoints` compares `iss` only with an
  expected issuer.** It refuses an `iss` that is not exactly that issuer, and
  accepts any response when it has none. It reads no metadata: TypeScript, Python,
  Rust, C#, PHP and Ruby accept a missing `iss`, and Go and Java refuse one by
  default. A client that signs in with more than one authorization server needs
  an `issuer` for each.
- **A missing `iss` is accepted from a server that does not advertise it.**
  Such a client is protected against a server that names the wrong issuer, but
  not against one that leaves `iss` out.
- **A login retargeted at another origin accepts two issuers, once the
  callback is told the origin.** The BFF passes its `resolveOrigin` to the
  check. A `DirectClient` that calls `login({ origin })` passes the same origin
  to `handleAuthorizationCallback(params, { origin })`; without it, only the
  discovered issuer is accepted. With the origin, the client accepts the
  discovered issuer and the same issuer moved to that origin, with its path
  unchanged. That covers servers with one issuer for every host and servers
  that take the issuer from the request's host. It trusts the origin, so pass
  only allowlisted origins.
- **`exchangeAuthorizationCode` does not see the response.** A server that
  completes the flow with it calls `verifyAuthorizationResponseIssuer` first.
- **The connectors check `iss` only on a callback that carries a code.**
  `ExternalAuthFlow` surfaces a provider `error` callback as `provider_error`
  without comparing its `iss`, so an error from another provider is reported
  as this one's. No code is redeemed either way.
- **`oauth2Provider` checks `iss` only when configured with `issuer`.** A plain
  OAuth2 provider publishes no discovery document, so the connector has nothing
  to compare against until you set `issuer`, and it requires `iss` only when
  you also set `authorizationResponseIssParameterSupported`.
- **`githubProvider` does not require `iss`.** It refuses an `iss` other than
  `https://github.com` and accepts a callback without one. `discordProvider`
  requires `https://discord.com`.
- **The Apple connector does not require `iss`.** It has no discovery step to
  learn whether Apple sends the parameter. It refuses an `iss` other than
  `https://appleid.apple.com` and accepts a callback without one.
- **The Microsoft connector checks `iss` twice.**
  Microsoft has one issuer per directory, so before redeeming the code it
  accepts any directory that `audience` allows, and afterwards requires the ID
  token's `iss`. It accepts a callback without one unless
  Microsoft's discovery document for your `audience` (for example,
  [`common`](https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration))
  sets `authorization_response_iss_parameter_supported` to `true`.
- **A custom `ExternalProvider` checks `iss` itself.** The flow refuses a
  callback with more than one `iss` and hands a single one to `fetchProfile` as
  `input.iss`; comparing it with the provider's issuer is the connector's job.

## Sign-in while the user store is failing

Password sign-in fails closed. If the user store throws while it looks up the
identifier, reads the stored credential or creates an account, the sign-in
fails with that error and is not held to the failed-sign-in floor. It never
signs anyone in.

A credential read happens only for an identifier that matched an account. So
while the credential store is failing, an existing account answers with an
error and a missing one with the normal held refusal. Someone who can watch
sign-in responses during such an outage can tell which identifiers exist.
Store failures are not something a caller can trigger, so the libraries choose
failing closed over hiding this. If an outage like that matters to you, alert
on store errors and rate-limit sign-in. The shared conformance scenarios fix
this behaviour for every language (`spec/identity.yaml`,
`protection-stores-fail-closed`).

## Deliberate deviations (stricter than spec)

- **Resource indicators are opt-in and single-resource.** Pass a
  `ResourcePolicy` as `ClientCredentialsGrant`'s `resourceIndicators` option
  for single-resource `client_credentials` issuance, and also pass one to the
  authorization code grant, with `resourceIndicators: true` on the refresh
  grant, to bind user tokens. Without them, `resource` remains an ignored extension. A token carries at most one
  resource for its grant's whole life: multiple resources, and the narrowing
  or switching between originally granted resources that RFC 8707 §2.2 allows
  at the token and refresh requests, are unsupported, and so are resource
  indicators on the device authorization and password grants. A bound refresh
  token presented to a refresh grant without `resourceIndicators` is refused
  before rotation. See
  [resource-bound machine tokens](../typescript/docs/guides/host-an-authorization-server.md#restrict-machine-tokens-to-one-resource) (TypeScript; [Rust](../rust/docs/guides/host-an-authorization-server.md))
  and [resource-bound user tokens](../typescript/docs/guides/host-an-authorization-server.md#bind-user-tokens-to-one-resource) (TypeScript; [Rust](../rust/docs/guides/host-an-authorization-server.md))
  for policy, store and audience requirements.

- **DPoP (RFC 9449) proofs are ES256 only.** With the `dpop` option the token endpoint binds tokens to a valid
  proof's key, refuses a public client's bound refresh token without a proof
  from that key, and refuses clients registered with `dpopBoundAccessTokens`
  any token without a proof. A resource server with the `dpop` option accepts
  bound tokens only under the `DPoP` scheme with a matching proof; without
  the option, a bound token sent as a bearer token is refused unless the
  resource server opts in to accepting it. `DirectClient`
  with the `dpop` option keeps a generated key in memory only, so a public
  client that persists its refresh token must persist the key too, and
  `HonoBff` does not use DPoP.
  Every language binds an authorization code to a key with `dpop_jkt`
  (RFC 9449 §10), starting with TypeScript 0.131.0, Rust 0.10.0, Go 0.24.0,
  Python 0.7.0, Java 0.6.0, Ruby 0.5.0, C# 0.3.0 and PHP 0.3.0. Earlier
  releases ignore the parameter and issue an unbound code, so upgrade the
  authorization server before relying on it.
  `dpop_signing_alg_values_supported` advertises proof algorithms. RFC 9449
  defines no separate metadata field for authorization code binding.
  A server that supports this parameter binds the code only when DPoP is
  enabled and the authorization request supplies the key thumbprint.
  The code store must preserve it, and the token request must prove possession
  of the same key. Sending `dpop_jkt` to the token endpoint has no effect.
  Keep using PKCE. `MemoryDpopReplayStore` is per process, so a deployment
  with several instances needs a shared `DpopReplayStore`.

  Bind codes and tokens to a client key:
  [TypeScript](../typescript/docs/guides/host-an-authorization-server.md#bind-tokens-to-a-client-key-with-dpop),
  [Rust](../rust/docs/guides/host-an-authorization-server.md#bind-a-code-to-a-dpop-key),
  [Go](../go/docs/guides/host-an-authorization-server.md#bind-a-code-to-a-dpop-key),
  [Python](../python/docs/guides/host-an-authorization-server.md#bind-authorization-codes-to-a-dpop-key),
  [Java](../java/docs/guides/host-an-authorization-server.md#bind-authorization-codes-to-a-dpop-key),
  [Ruby](../ruby/docs/guides/host-an-authorization-server.md#bind-a-code-to-a-dpop-key),
  [C#](../csharp/docs/guides/host-an-authorization-server.md#bind-authorization-codes-to-a-dpop-key),
  [PHP](../php/docs/guides/host-an-authorization-server.md#bind-a-code-to-a-dpop-key).

  Accept DPoP-bound tokens at an API:
  [TypeScript](../typescript/docs/guides/protect-an-api.md#accept-dpop-bound-tokens),
  [Rust](../rust/docs/guides/protect-an-api.md),
  [Go](../go/docs/guides/protect-an-api.md),
  [Python](../python/docs/guides/protect-an-api.md),
  [Java](../java/docs/guides/protect-an-api.md),
  [Ruby](../ruby/docs/guides/protect-an-api.md),
  [C#](../csharp/docs/guides/protect-an-api.md),
  [PHP](../php/docs/guides/protect-an-api.md).

- **Token exchange (RFC 8693) accepts this server's access tokens only.**
  `TokenExchangeGrant` takes
  `urn:ietf:params:oauth:token-type:access_token` as the subject token type,
  the actor token type and the requested token type, and issues no refresh
  token. Refresh tokens are refused because a refresh token belongs to the
  client it was issued to; ID tokens because their audience is the client that
  requested them; other issuers' JWTs and SAML assertions because trusting
  them is federation, with per-issuer configuration this package does not
  have. Each is refused with `invalid_request`. A subject token must have a
  user: a client-credentials token is refused, since the exchanged token
  would otherwise speak as the exchanging client with another client's scope.
  An actor token must have been issued to the client presenting it and must
  not itself come from token exchange. A signed subject needs verification
  keys and a valid expiry by default, even if the token service returns claims.
  Both stored and signed `may_act` restrictions apply. See the
  [signed subject upgrade](upgrades/signed-subjects.md).
  `resource` and `audience` name one
  absolute URI, as the other grants' resource indicators do; logical audience
  names are unsupported. A token reader refuses a token whose `act` claim is
  malformed or nests more than eight actors. See
  [exchange tokens for a downstream API](../typescript/docs/guides/host-an-authorization-server.md#exchange-tokens-for-a-downstream-api) (TypeScript; [Rust](../rust/docs/guides/host-an-authorization-server.md)).

- **`state` is required at the authorize endpoint.** RFC 6749 §4.1.1 lists
  `state` as RECOMMENDED; this server rejects authorize requests without it
  (`invalid_request`). This is a deliberate CSRF-hardening choice. PKCE also
  defaults to required (`requirePKCE: true`, enforced at both the authorize and
  token endpoints), matching OAuth 2.1. Keep this default for new integrations.
  Public code clients always need PKCE. A confidential client may omit it
  only with the explicit override and an OpenID Connect nonce. See the
  [authorization code upgrade](upgrades/authorization-code.md).
- **Resource Owner Password grant ships but is discouraged.** It exists for
  migration paths; OAuth 2.1 drops it. Nothing in the adapters or examples wires
  it by default.
- **The password grant does not enforce MFA, and cannot.** A token request has
  no interactive step, so `PasswordGrant` issues tokens for whatever user
  `UserService.getAuthenticated` returns — including a user enrolled in
  a second factor. Registering the grant is therefore an opt-out of MFA unless
  your `getAuthenticated` enforces the policy itself: return `undefined`, or
  throw an OAuth2 error (`InvalidGrantError` surfaces as `invalid_grant`), for
  any user who owes a second factor. `@udibo/oauth2/identity/mfa` exposes
  `MfaService`/`MfaStore` to ask that question.

## Defaults that are looser than the specs

Confidential clients authenticate alongside PKCE by default.
`requireClientAuthentication: false` remains an explicit legacy opt-out and
should not be enabled for new deployments.

## Spec-level gaps

- **The adapters' `routes()` serve the authorization endpoint on GET only.**
  `handleAuthorizeRequest` accepts a form `POST` whose URL names no
  `client_id` (OpenID Connect Core §3.1.2.1),
  but the Hono and Express `authenticateUser` and `handleConsent` callbacks
  receive the framework request, whose URL does not carry a POST's parameters,
  so a sign-in page that returns to that URL would lose them. To accept POST
  there, mount your own route that passes the request through
  `authorizeRequestAsGet` first and builds return URLs from the result.
- **Introspection (RFC 7662) emits a subset of the optional fields:** `active`,
  `client_id`, `token_type`, `scope`, `exp`, `iss`, `sub`, `username`. `sub` and
  `username` appear only when the token has a user; a machine token (client
  credentials) has neither, and its `client_id` identifies the caller — so the
  presence of `sub` is how a resource server tells a user token from a machine
  one. The typed response also declares `iat` / `nbf` / `aud` / `jti`, but the
  server never populates them itself; only an `introspectionClaims` hook you
  configure can add them. Practical consequence: without such a hook, a resource
  server cannot enforce audience restriction via introspection `aud` — issue JWT
  access tokens (`jwtTokenGenerator`) and validate them with
  `JwksTokenReader`, which enforces `aud`, if you need in-token
  audience/issued-at claims.
- **Introspection authorization is application policy.** By default,
  `/introspect` allows any admitted client to inspect any live token, preserving
  the separate resource-server use of RFC 7662. Configure
  `AuthorizationServerOptions.canIntrospectToken` to decide which resolved
  tokens each authenticated client may inspect. The callback receives the
  client, token and actual token kind, independent of `token_type_hint`.
  Returning false yields only `{ active: false }`, without claims enrichment;
  throwing fails the request closed. Revocation always checks ownership.

  The disclosure surface of one successful call is `active`, `client_id`,
  `scope`, `exp`, `iss`, and — when the token has a resource owner — `sub` and
  `username`. That is enough to enumerate which user a captured token belongs to
  and what it may do. If your deployment has clients that should not learn that
  about each other, configure this policy or mount the endpoint behind a
  separate authorization boundary. A public client ID does not authenticate its
  holder, so matching a token's client ID alone does not protect public-client
  metadata. For confidential clients inspecting only their own tokens, require
  verified confidentiality as well as matching client IDs. A separately
  registered resource server needs an explicit policy for the tokens it may
  read; do not grant it every client's refresh-token metadata by accident.
- **A live refresh token introspects as `active: true`.** `/introspect` resolves
  both token kinds, so a refresh token reports `active: true` with `exp` taken
  from its own expiry, and carries **no** `token_type` (an access token carries
  `token_type: "Bearer"`). A caller that treats any `active: true` response as
  "this is a valid access token" will accept a refresh token presented as a
  bearer — check `token_type` when the distinction matters. The shipped
  `IntrospectionTokenReader` does exactly that: it accepts an active response
  only when `token_type` names a bearer token, so an authorization server that
  omits `token_type` from active responses cannot be read by it.

- **How completely a code replay revokes depends on the token store.** RFC 6819
  §4.4.1.1 has a replayed authorization code revoke the tokens issued from it.
  The grant asks `revokeCode(code, client, codeVerifierHash)` to do that,
  passing the client that presented the code and, unless that client
  authenticated with its secret, the SHA-256 hex digest of the `code_verifier`
  it presented. The store decides how far it goes:
  - A `revokeCode` that ignores `client` revokes on any client's replay, so a
    client that sees a spent code, such as from a log or a shared browser, can
    end the session it started. Honor `client` and a different confidential
    client's replay revokes nothing.
  - A public client, or any client when `requireClientAuthentication` is
    `false`, is named by `client_id` alone. Its replay revokes only with the
    verifier that redeemed the code, and only when the store persisted
    `Token.codeVerifierHash` and compares it in `revokeCode`. A store that
    ignores `codeVerifierHash` lets anyone holding such a client's spent code
    end the session it started. A replay of such a client's code that presents
    no verifier revokes nothing. Public clients always need PKCE, including
    when `requirePKCE` is false. Tokens saved before the
    store recorded `codeVerifierHash` carry none, so a replay of their code by
    such a client revokes nothing either.
    `onCodeReuse` names the presenting client, which is the code's own client
    only when `revokeCode` honors `client`.
  - The grant claims the code and saves its token in one step through the
    required `exchangeCode`, so with a store whose `exchangeCode` is atomic,
    as the contract requires, a replay finds the token to revoke.
    Its outcomes are listed in
    [`spec/exchange.yaml`](https://github.com/udibo/oauth2/blob/main/spec/exchange.yaml).

  `MemoryTokenStore` honors `client` and `codeVerifierHash`. Its
  `exchangeCode` claims from the `authorizationCodeService` it shares with the
  grant, and throws `ServerError` when the store was constructed without one.

- **Device authorization grant.** The grant redeems an approved device code
  and saves its token in one step through the required
  `TokenStore.exchangeDeviceCode`, so a save that fails leaves the approval
  for the device's next poll.
  `MemoryTokenStore`'s `exchangeDeviceCode` claims from the
  `deviceAuthorizationService` it shares with the grant, and throws
  `ServerError` when the store was constructed without one. The package never
  calls `approve` or `deny`; whether a late or repeated decision is refused is
  up to the store, which the contract requires, including for an approval that
  overlaps the claim.

## Resource servers

- Offline JWT validation does not consult token revocation state. A revoked
  token can remain valid until its signed expiry. Use an appropriate short
  lifetime or online validation when prompt revocation is required.
  `jwtTokenGenerator` clamps `exp` to the request's `expiresAt`, the expiry the
  grant stores, refresh-family cap included, so the revocation window is no
  longer than the stored access-token lifetime.

- **Clock skew is two options, and only one of them is on by default.**
  `JwksTokenReaderOptions.clockSkewSeconds` (default 30) governs the reader's
  own `exp` and `nbf` claim checks; the reader then hands `ResourceServer` a
  token whose `accessTokenExpiresAt` is the issuer's raw `exp`, and
  `ResourceServer.getToken` re-checks it with
  `ResourceServerOptions.clockSkewSeconds`, which defaults to **0**. Set both to
  tolerate drift end to end. The resource-server option is the only one that
  reaches an `IntrospectionTokenReader`, which has no notion of skew at all. The
  `nbf` half is reader-only — nothing re-checks `nbf` — so a slow-clock issuer
  is tolerated only by the reader.
- **`IntrospectionTokenReader` calls the authorization server on every
  request unless you opt in to caching.** It takes `fetchTimeoutMs` (default
  5000, matching `JwksTokenReader`), so an endpoint that accepts connections and
  then stops answering fails at the deadline rather than hanging. By default
  every authenticated request costs a round trip. `cacheTtlMs` (`CacheTTL` in Go,
  `with_cache_ttl` in Rust, `cache_ttl` in Python, `cacheTtl` in Java,
  `cache_ttl_ms` in Ruby, `CacheLifetime` in C#; PHP has no cache; at most
  300000, five minutes) reuses an active answer for that long, never
  past the token's `exp`; for that window a revoked token, or one whose user
  lost a permission, role, organization or second factor, still
  authenticates. The cache holds up to `cacheMaxEntries` answers, each read
  from a response of at most `maxResponseBytes`. The
  `fetch` injection seam remains the escape hatch for mTLS, retries, or a
  different bound; note that an injected `fetch` which ignores `AbortSignal`
  also ignores `fetchTimeoutMs`. Transport failures and timeouts both map to
  `temporarily_unavailable` rather than `invalid_token`, so they are correctly
  reported as "issuer is down", not "your token is bad".
- **`errorFormat` covers protected-resource refusals only.** With
  `errorFormat: "problem-details"`, `protect()`, `handleAuthError`,
  `createErrorResponse` and an authorization server's UserInfo endpoint answer
  RFC 9457 problem details as `application/problem+json`. RFC 6750 §3 defines
  the challenge but no error body. The problem body carries `error`, with the
  message in `detail` and not repeated as `error_description`; the
  `WWW-Authenticate` challenge carries both `error` and `error_description`.
  An authorization server's OAuth endpoints
  ignore the option and always answer in the RFC 6749 §5.2 format as
  `application/json`.

## Not implemented (adjacent specs)

Commonly requested capabilities that are simply not in scope yet — none are
partially implemented or emulated:

- Dynamic client registration (RFC 7591/7592)
- Pushed Authorization Requests (PAR, RFC 9126)
- JWT-secured authorization requests (JAR, RFC 9101) and JARM. The
  authorization endpoint refuses a `request` parameter with
  `request_not_supported` and a `request_uri` with `request_uri_not_supported`,
  and discovery advertises `request_parameter_supported: false` and
  `request_uri_parameter_supported: false`
- Certificate-bound tokens (mTLS, RFC 8705). DPoP covers the same threat for
  clients that hold tokens; see the DPoP bullet above
- OIDC **logout-token emission** (back-channel logout on the provider side),
  OIDC Session Management, and front-channel logout. RP-Initiated Logout **is**
  implemented on the provider side — configure the `endSession` option and the
  server serves `/end_session` and advertises `end_session_endpoint`; without it
  the endpoint 404s and stays unadvertised. The BFF also _consumes_ both
  RP-initiated and back-channel logout as a relying party (`rpInitiatedLogout`,
  `backchannelLogout`)
- OIDC dynamic discovery of anything beyond the served metadata documents

## OpenID Foundation conformance

The OpenID Foundation's conformance suite runs against `idp dev` every week,
once with the defaults and once with `requirePKCE: false`.
The package is not OpenID Certified and has not been submitted for
certification. The run recorded on 2026-12-03 used suite release v5.3.5 with
the Config OP plan and the Basic OP plan (discovery, two clients registered by
hand, `code` response type); the RP-Initiated Logout OP plan was added on
2026-12-07. The Dynamic plan is not run, because dynamic
client registration is not implemented.

- **Config:** the run configures an RS256 key next to the default ES256 key
  (see _OIDC issuance scope_ below), so discovery lists both algorithms.
- **Basic, with the defaults:** most modules stop at the first authorization
  request with `invalid_request`, because the suite's code flow sends no PKCE
  challenge and PKCE is required (see _Deliberate deviations_ above). The
  default was not relaxed to make the suite pass.
- **Basic, with `requirePKCE: false`** (the second scheduled run): the
  claims a scope grants go in the ID token as well as UserInfo, the `claims`
  request parameter is not supported, and `idp dev` sends no `acr` claim. Each
  of these produces a warning. The code binding policy also refuses the
  Basic module that sends neither a challenge nor a nonce. OpenID Connect
  Core permits a code request without a nonce. This stricter policy is a
  deliberate difference. Request objects are refused with
  `request_not_supported`, which the suite accepts.
- **RP-Initiated Logout, with `requirePKCE: false`:** every module passes or
  asks for a screenshot of the error or signed-out page.

[`conformance/oidf/README.md`](../conformance/oidf/README.md) has the full results, the
reason for every expected failure, and how to run the suite yourself. When a
fix changes what a conforming client sees on the wire, it follows the
[stability policy](../typescript/docs/stability.md) for wire behavior.

## OIDC connector validation

In every language, the generic OIDC, Google, Apple and Microsoft connectors
verify the ID token's signature against the provider's JWKS
(ES256 or RS256) and refuse an unsecured token or one whose JWKS cannot be
fetched. They check `iss`, `aud`, `azp`, `nonce`, `at_hash` when present, and
`exp`, `nbf` and `iat` with 120 seconds of clock tolerance. `acr` and
`auth_time` are not checked. The connectors are still designed for a direct
authorization-code exchange, not for ID tokens received out of band. Generic
OIDC requires HTTPS endpoints except loopback development URLs and refuses
provider fetch redirects. A trusted provider configuration is part of that
boundary.

## OIDC issuance scope

- **Signing is ES256, RS256 or ML-DSA** (Web Crypto, zero dependencies). ES256
  is the default. ML-DSA (RFC 9964) is opt-in, needs a runtime whose Web Crypto
  implements it, such as Node.js 24.7 or later, and few client libraries verify
  it yet. OpenID Connect Core §15.1 requires providers to support RS256.
  `idp dev` generates ES256 and RS256 keys unless you supply keys or algorithms.
  In production, configure both keys with ES256 first. Set a client's
  `idTokenSignedResponseAlg` to `"RS256"` when it needs RS256. There is no dynamic client
  registration, so the client store sets it. Discovery lists RS256 only while a
  current RS256 key is configured, so a deployment with ES256 alone does not
  satisfy that requirement. JWT access tokens use the default key unless
  the client has its own `accessTokenSignedResponseAlg` setting.
- `id_token` claims are released per scope through the app-provided `userClaims`
  hook; there is no `claims` request-parameter support. `claims_supported`
  (RECOMMENDED by OIDC Discovery §3) is advertised only when the
  `claimsSupported` option or the resolved context lists it, since only the
  application knows which claims its hook can supply. `idp dev` lists `sub` and
  every claim its seeded users carry, and releases the standard claims by the
  scope OpenID Connect Core §5.4 maps them to.
- The application supplies authentication-event evidence (`auth_time`, `acr`,
  and `amr`), and its code/token stores must retain the captured snapshot across
  refreshes. The ID token carries the recorded `auth_time` and `acr`; `amr` and
  the access-token, UserInfo and introspection claims stay opt-in through the
  claims hooks. The package does not infer assurance or methods. Omit unknown
  evidence; legacy and userless tokens do not gain it automatically. See
  [Preserve the authentication event](../typescript/docs/guides/host-an-authorization-server.md#preserve-the-authentication-event) (TypeScript; [Rust](../rust/docs/guides/host-an-authorization-server.md))
  for store, hook, and BFF integration.
- The server enforces `prompt=none`, `prompt=login`, `prompt=consent` and
  `max_age`, but it cannot show a login page: `authenticateUser` performs the
  re-authentication and reports it with `reauthenticated: true`. Other `prompt`
  values, such as `select_account`, are refused unless listed in
  `promptValuesSupported`, and then the application alone honors them. See
  [Honor `prompt`, `max_age` and `acr_values`](../typescript/docs/guides/host-an-authorization-server.md#honor-prompt-max_age-and-acr_values) (TypeScript; [Rust](../rust/docs/guides/host-an-authorization-server.md)).
- As a relying party, `HonoBff` checks the ID token's `auth_time` only for a
  `max_age` pinned in `extraParams`, with 60 seconds of clock-skew allowance.
  It does not check a token response without an ID token, unless
  `forwardedParams` names `scope` (a browser could then drop `openid` to skip
  the check, so a missing ID token is refused), and for `max_age=0`,
  which means `prompt=login`, it accepts an `auth_time` up to ten minutes
  (the pending request's lifetime) plus the 60 seconds old. Both rules come from the instance that served
  `/auth/login`, recorded on the pending authorization request. A callback
  reads the record, whichever instance serves it. Its own options apply only
  to a record without them: one from an earlier release, or from an
  `AuthRequestStorage` that does not return every field it was given. `DirectClient` does not check `auth_time`; a caller that
  sends `max_age` through `login({ extraParams })` checks the claims itself.

## Identity flows

- Automatic password upgrades require atomic
  `IdentityUserStore.replaceCredential`. Stores without it skip upgrades. A
  failed comparison re-verifies the password against the credential now stored:
  a login that raced with a reset to a different password is rejected, one that
  raced with another correct login is not. An imported-password upgrade is also
  bound to the imported hash it verified, so it fails once that hash is cleared
  or replaced.
- OTP `consume` must atomically return whether this caller consumed the record,
  and a successful claim retires the pair's older codes in the same operation.
  Concurrent issuance is separate: invalidate/create are not one transaction, so
  overlapping requests can leave several codes live until one is verified.
  Serialize requests, or keep one code per pair in the store, when only one code
  may remain outstanding.
- Uniform response bodies do not by themselves make request timing uniform.
  Account lookup, persistence, and email delivery can still expose differences.
  Enumeration-sensitive refusals and mail requests wait out the failed-sign-in
  floor, but work that exceeds it remains visible. Set the floor above the
  slowest account-store and synchronous event-hook path, throttle requests, and
  keep mail provider calls out of the request. A slow queue can also exceed
  the floor. Bound the time spent enqueueing and monitor it separately from
  [worker delivery](hardening-checklist.md#if-your-app-hosts-login).
- The built-in PBKDF2 verifier checks a credential at its stored work factor,
  then performs a second derivation sized so credentials at or below the current
  policy consume its cost plus one iteration across two derivations. Unknown
  identifiers consume that same budget and derivation count. Custom password
  hashers should preserve this invariant when they accept credentials minted
  under older work factors; the failed-sign-in floor alone cannot hide work that
  finishes above it.

- The built-in fixed-window rate limiter is deliberately feature-frozen; it is a
  floor, not a product. Two seams sit under it and they do different jobs:
  **`RateLimiter` replaces the limiter** — implement `check` / `reset` for a
  sliding window, a token bucket, IP reputation, or a limiter you already run —
  while **`RateLimitStore` only relocates the counters** the built-in fixed
  window keeps. A store cannot deliver a sliding window: the window arithmetic
  lives in `DefaultRateLimiter.check` and the store is told nothing but `windowMs`.
  `AccountLockout` is the matching seam for lockout policy. Both are
  structural, so a plain object with the right methods is assignable.
- `MemoryRateLimitStore` sweeps lapsed buckets and is hard-capped at 10,000, so
  attacker-chosen keys cannot grow it without bound — but a bounded store must
  discard something, and at the cap it evicts. It evicts the **coldest** live
  buckets first (fewest hits, ties broken by soonest reset), never the oldest,
  so a unique-key flood discards the attacker's own single-hit junk rather than
  the counter that is throttling them. The residual is that an attacker willing
  to raise ~10,000 keys above a victim's hit count can still displace that
  victim's counter — roughly a 10x cost increase over a naive flood, not an
  impossibility. Bounding memory and resisting eviction are in genuine tension
  in a single process; this is a dev / single-process store, and production
  backs the limiter with Redis or a database where neither compromise is forced.
- `MemoryLockoutStore` is bounded the same way: it forgets an account's failures
  `ttlMs` (24 hours) after the last one, never while the account's lock is
  active, and holds at most `maxEntries` (10,000) records. At the cap it drops
  expired records first, then evicts unlocked records before locked ones: the
  fewest failures first among unlocked records, the lock that ends soonest
  among locked ones, and the record first written on a tie. A store full of
  active locks therefore still tracks a new account, at the cost of its oldest
  lock. Lockout keys are account ids, so displacing an active
  lock takes failures against more than 10,000 other accounts that each end
  locked. The TTL also means a slow guesser who waits a day between failures
  never reaches the threshold in this store; a store over your database keeps
  the count until a successful sign-in clears it.
- An attempt a legacy verifier did not check (`PasswordNotCheckedError`) is
  counted before the verifier runs and taken back afterwards, so while it is in
  flight it holds a place in the account's count. Overlapping unchecked
  attempts that reach `maxAttempts` lock the account until they are taken
  back; sign-ins refused by that lock meanwhile are taken back too. A release
  takes back a count, not a particular attempt, so two cases are approximate.
  When the count is reset while an unchecked attempt is in flight (a
  successful sign-in or an unlock) and a wrong password is counted before
  the release lands, the release takes back the wrong password's count, which
  allows one more guess per such attempt. When a wrong password reaches the
  threshold while an unchecked attempt is in flight, the lockout event fires,
  and the release can then drop that lock, because only the checked attempts
  are left and they are below the threshold; the next wrong password locks
  and announces again. When a release lands between an attempt's count
  reaching `maxAttempts` and its conditional `lock` write, the write is
  refused and `DefaultAccountLockout` counts that attempt a second time, leaving one
  extra count until a successful sign-in clears the record. And when a
  released unchecked attempt that reached the threshold drops its lock, a wrong
  password that locks the account again before the service re-reads the lock
  state is announced twice. A `LockoutStore`
  without `release` keeps every unchecked attempt counted.
- `rateLimiter` covers every flow, keyed only by prefix, so a single threshold
  applies until you override the email-sending flows through `rateLimiters` —
  per-flow limiters are configuration, not a default.
- IP-based throttling is a route-layer concern by design — the service has no
  request context.
- The flows are single-app primitives: multi-tenancy, organizations, and SSO
  orchestration are intentionally out of scope for this library.
- **`resetPassword` voids outstanding passwordless credentials only as far as
  your stores let it.** It drops the subject's pending sign-in links
  (`TokenFlowStore.deleteBySubject(TokenPurpose.SignIn, userId)`) and the
  pending sign-in code (`OtpStore.invalidate(email, purpose)`) after the
  password changes. Both calls are best-effort: a store that throws is logged
  rather than failing the reset, because the password has already changed by
  that point, and the links or code it failed to drop stay redeemable until
  they expire. The OTP half also depends on the reset token carrying
  `data.email`, which `requestPasswordReset` sets; an app that mints reset
  tokens by calling `TokenFlowService.create` itself gets the link half only.
  Account-unlock and email-verification links are deliberately untouched —
  neither authenticates anyone.
- **`invalidateExisting` is atomic only with `TokenFlowStore.replacePending`.**
  Without it, `TokenFlowService.create` deletes the pending tokens and then
  saves the new one in two calls, so concurrent requests for one
  `(purpose, subject)` can each leave a live link.
- **`honoIdentityRoutes`' CSRF guard trusts the browser, and only the browser.**
  The factory mounts a same-origin guard on unsafe methods by default: a request
  whose `Sec-Fetch-Site` is anything but `same-origin`/`none` is refused with
  `403 { "error": "forbidden_origin" }`, and for browsers that omit that header
  it falls back to comparing the `Origin` header with the request's own origin.
  An `https` Origin is also accepted on the same host when the request URL is
  `http:`, since a TLS-terminating proxy leaves it there, while an `http`
  Origin is refused for an `https` request URL. That is sound
  against a cross-site page, because page JavaScript cannot forge either header.
  It is not a synchronizer token: a caller that speaks HTTP directly sends
  neither header and is allowed through by design (that is not CSRF), and an
  intermediary that rewrites those headers defeats it. Safe methods are left to
  the router so preflights still work. Use `csrf: { allowedOrigins: [...] }` for
  a legitimate cross-origin form, or `csrf: { enabled: false }` when an outer middleware
  already terminates CSRF.

## BFF sessions

- **`EncryptedCookieSessionStore` cannot genuinely revoke a session.**
  `destroy()` is a no-op — statelessness is the whole point — so sign-out clears
  the browser's cookie and nothing else, and a captured copy stays valid until
  it either expires or ages out. The same holds when a new sign-in in the same
  browser (an organization switch, a step-up) replaces the session: the browser
  receives the new cookie, but a copy of the earlier one still reads as signed
  in, and the BFF does not revoke its refresh token because an authorization
  server may extend that revocation to the new tokens (RFC 7009 §2.1). Revoke
  the refresh token at the authorization server, or use a database-backed
  `SessionStore` where revocation is real and immediate. Two options shrink the
  window without making `destroy` real:
  - **Secret rotation with a grace window.** `secret` accepts an ordered list:
    the first entry seals every new cookie and `read` tries each in turn, so
    rotating `SESSION_SECRET` is a `[new, old]` deploy that keeps existing
    sessions readable rather than a fleet-wide forced sign-out. Drop the old
    secret once the grace window elapses. This mirrors the multi-key JWKS grace
    window for signing keys. A single secret seals and reads with that one key.
  - **Bounded lifetime, on by default.** `maxAgeMs` stamps each cookie with a
    seal time and rejects any cookie older than the cap on `read`, bounding how
    long a captured cookie stays useful without any server-side state. It
    defaults to 14 days rather than being opt-in, and there is no unbounded
    setting — a bearer cookie `destroy()` cannot revoke has to expire on its
    own. Because `update` re-seals with a fresh stamp, the cap is an inactivity
    window; `HonoBff`'s `sessionMaxAgeMs` (also 14 days) is the absolute one,
    and the constructor throws if the two are configured to disagree. Genuine
    revocation still requires a DB-backed store.
- **`EncryptedCookieSessionStore` has to fit the whole session in one cookie.**
  Browsers are only required to keep 4096 bytes per cookie, attributes
  included (RFC 6265 §6.1), and drop a larger one without an error. `HonoBff`
  refuses to send a session cookie whose name and value pass 3900 bytes and
  throws `SessionCookieTooLargeError` instead: a sign-in fails with
  `server_error`, carrying the error as the `cause` passed to
  `onCallbackError`, and a refresh in `attachToken`, `protect` or `proxy`
  clears the session cookie and lets the error reach your app's error handler.
  A session with ES256-signed ID and access tokens and a few cached claims
  seals to about 2 KB; large cached claims from `resolveUser` add to that. The
  store keeps the ID token while the sealed value stays within 3,800
  characters; a larger one, such as an ML-DSA-44 ID token of about 3.8 KB, is
  left out and the session keeps its claims, so it still fits. Such a session
  signs out without `id_token_hint`, and a refreshed ID token is checked
  against the `iss` and `sub` the session kept. An access token signed with
  ML-DSA does not fit: a session with one seals to about 6 KB or more. The
  session is not split across several cookies, since that would add those
  bytes to every request and pass the 8 KB request-header limit common
  proxies apply. Give a client on this store opaque access tokens, or use a
  stateful `SessionStore`, whose cookie holds only a session id, for any client
  whose access tokens are signed with ML-DSA. An authorization server that
  moves its access tokens to ML-DSA mid-session fails each encrypted-cookie
  session's next refresh the same way, so switch the store before the signing
  algorithm.
- **A new sign-in replaces only the sessions the BFF can see from that
  browser.** In `sessionMode: "own"`, the callback destroys the session cookie
  it receives, the session the browser presented at `/auth/login`, and the
  session an earlier callback opened while another sign-in was still pending
  in the same browser, once that callback has answered. A `SameSite=Strict`
  session cookie is not sent when `/auth/login` is reached from another site,
  so a session the browser held then is not replaced; and two callbacks, or a
  callback and a new sign-in, that the BFF processes at the same moment for
  one browser each see the login-state cookie as it was before the other
  answered, so the session one of them opens may not be replaced. Such a
  session stays valid until it expires or the user signs out on the
  authorization server with back-channel logout. Link to `/auth/login` from
  the app's own pages, or keep the default `SameSite=Lax` session cookie, which
  the browser sends on a cross-site `/auth/login`. Neither changes the case of
  two callbacks processed at the same moment. A session cookie with
  `cookie.maxAge: "session"` gets no record, so its value is never kept in the
  login-state cookie, which outlives the browser session.
- **A refresh whose reply never arrives can end in a new sign-in.** When the
  connection drops during a refresh, the client cannot tell whether the
  authorization server rotated the refresh token. It reports a failed request,
  and the stored refresh token stays in place. Retry once, promptly. If the
  server never rotated, the retry succeeds. If it did, the retry is refused
  with `invalid_grant`, because the server does not hand the lost tokens out
  again: whoever holds a spent token would then receive a working one. The
  user signs in again. Don't treat every `invalid_grant` as temporary. A
  retry that arrives after the server's `replayGraceSeconds` counts as reuse,
  revokes the whole rotation family and fires `onTokenReuse` for what was a
  network failure. The grace is `0` by default, so without it every such retry
  counts as reuse. `HonoBff` keeps the session after a lost reply and presents
  the same token on the browser's next request that needs a refresh, however
  late that is, so expect such reports from it too. `ClientSession` in Go and
  Java, given a credential store, spends the token in the store before sending
  it and so never retries. It keeps its access token, but if the server did
  rotate, that token is revoked too, and only an API that verifies JWTs without
  asking the authorization server still accepts it.
- **Refreshing across instances needs a store with a refresh lock.** `HonoBff`
  shares one token refresh between concurrent requests for a session on the
  same instance. Across instances it relies on the session store: a store that
  implements `withRefreshLock` (`RefreshLockStore`) makes the instances refresh
  a session one at a time, and an instance that waited re-reads the session and
  uses the tokens its peer stored instead of spending the refresh token again.
  `MemorySessionStore` implements it for the BFFs that share one store object.
  A shared `SessionStore` without it leaves a race when parallel requests for
  one session reach different instances near access-token expiry, as when a
  single-page app fires several calls after sitting idle. Against an
  authorization server that rotates refresh tokens, both instances present the
  same refresh token. The loser's exchange fails and it destroys the session,
  or it arrives a moment later with a rotated-out token, reuse detection
  revokes the whole rotation family, and `onTokenReuse` reports a replay that
  was not an attack. Either way the user is signed out. Implement
  `withRefreshLock` on any store more than one instance shares, and check it
  with `runSessionStoreContractTests`.
- **A refresh lock that expires mid-refresh needs a lease to stay safe.** A
  shared store's lock has to expire when its holder dies, so a holder that
  stalls past the expiry, through a paused process or starved timers, can
  resume while another instance holds the lock. When the store passes
  `refresh` a `RefreshLease`, `HonoBff` writes and destroys the session only
  through it, and the former holder can do neither. When the authorization
  server refuses the former holder's token because the new holder already
  spent it, the BFF re-reads the session: it uses the new holder's tokens if
  they are stored, and otherwise answers `502` and keeps the session and its
  cookie. A store whose `withRefreshLock` passes no lease gets no such fence:
  the former holder's write can overwrite the new holder's tokens, or its
  sign-out can end the session the new holder just refreshed.
  `runSessionStoreContractTests` fails such a store unless its options declare
  that the lock never expires (`refreshLockNeverExpires`). Two schedules
  still cost the session, with or without the lease. A holder that stalls
  past its lease and then spends the refresh token before the new holder
  does cannot store what it received, and the new holder's exchange is
  refused, so the new holder ends the session. A holder that stops after its
  exchange and before its write leaves the stored refresh token rotated out,
  so the next refresh is refused, or trips reuse detection against an
  authorization server with no replay grace.
- **With `EncryptedCookieSessionStore`, a request carrying the cookie from
  before a refresh can replay the old refresh token.** The session lives in
  the browser's cookie, so the server has nothing to lock or re-read. A
  refresh seals the rotated token into a new cookie that reaches the browser
  with that response, and a request the browser sent before then still carries
  the old one. `HonoBff`'s `rotatedCookieGrace`, on by default, covers the
  instance that ran the refresh: for 10 seconds it answers the old cookie with
  the new session and its cookie, for up to 1000 replaced cookies. It forgets
  a session's chain when the session ends on that instance: sign-out, a
  sign-in replacing it, or a refresh the authorization server refuses. A request with the old cookie that reaches
  another instance, or arrives after the grace, presents the rotated-out
  refresh token: reuse detection revokes the family, `onTokenReuse` fires, and
  both cookies stop working. An authorization server that does not rotate
  refresh tokens is unaffected. Where it rotates them, route each browser to
  one instance, or prefer a shared stateful store that implements
  `withRefreshLock`.
- **`rotatedCookieGrace` trades some of reuse detection's signal for
  fewer false sign-outs.** Within the grace, a stolen copy of the pre-refresh
  cookie replayed to the instance that ran the refresh receives the new
  session instead of tripping reuse detection. A cookie store cannot revoke a
  copied cookie anyway, but the grace hides the replay from `onTokenReuse` for
  that window. Shorten it with `rotatedCookieGrace: { ttlMs }`, or turn it off
  with `rotatedCookieGrace: { enabled: false }` and accept that stragglers sign the user
  out.
- **A sign-out during a refresh revokes the old refresh token, and only the
  authorization server can reach its successor.** The sign-out request carries
  the session from before the refresh, so the BFF revokes the token the
  refresh is rotating out. `AuthorizationServer` answers that by revoking the
  token's rotation family, which ends the successor too, on any session store
  and any instance. That needs a token service whose `rotate` stamps
  `rotatedAt` and whose `getRevokedRefreshToken` and `revokeFamily` find the
  family, as `MemoryTokenStore` does; see
  [revocation](../typescript/docs/guides/host-an-authorization-server.md#revocation-and-introspection) (TypeScript; [Rust](../rust/docs/guides/host-an-authorization-server.md)).
  Another authorization server may revoke only the token it was given, and
  then the successor stays live until it expires.
- **With `EncryptedCookieSessionStore`, a refresh's own response can put a
  signed-out cookie back.** Sign-out, a replacing sign-in, or a refused
  refresh ends the grace for the whole chain, including a refresh still in
  flight, so no later straggler gets that session back. The request that ran
  the refresh still answers with the new cookie it sealed. If that response
  reaches the browser after the sign-out's, the browser stores the cookie
  again. Where the authorization server revoked the successor's family, as
  above, the next refresh fails, `onTokenReuse` reports it as a replay, and
  the browser is signed out, though an
  access token a resource server validates offline stays usable until it
  expires. Otherwise the browser is signed in again. A stateful store does not
  have this problem, because sign-out destroys the record the cookie names.
- **A token refresh in flight on a replaced session can clear the new cookie.**
  When a request on the earlier cookie starts a refresh just before a new
  sign-in in the same browser replaces that session, the refresh then fails as
  revoked and its response clears the session cookie, which by then names the
  new session. The browser is signed out and signs in again; the new session's
  record stays until it expires.
- Back-channel logout is unavailable on any store that cannot enumerate
  sessions, and `HonoBff` throws at construction rather than degrading silently.
- **Behind a TLS-terminating proxy, the request URL reports `http:`.** A Node
  server such as `@hono/node-server` sees the proxy's plain-HTTP hop. The BFF
  therefore takes the application's origin from configuration wherever that
  origin must match a registration. RP-Initiated Logout's
  `post_logout_redirect_uri` uses `resolveOrigin`, else the origin of the
  client's configured `redirectUri`. The `GET /auth/logout` same-origin
  fallback accepts that origin as well as the request's own. Only with
  `deriveRedirectUri`, or with no `redirectUri` configured, does the BFF use the
  request's origin. That is how sign-in builds its `redirect_uri` then, so a
  deployment like that behind a TLS proxy must set `resolveOrigin`.
- **An inbound bearer wins over the session in both `attachToken()` and
  `protect()`.** `protect()` validates an inbound `Authorization: Bearer …`
  directly, and `attachToken()` passes it on untouched without reading the
  session, so a valid machine-to-machine token reaches a mount behind either
  guard. Neither guard alone restricts a mount to signed-in users: check for
  `resourceServer.getContext(c).user`, or require a scope `client_credentials`
  clients are not granted. The session path is not attacker-forceable from a
  browser: the package writes no `Access-Control-*` header anywhere in `src/`,
  so a cross-origin page cannot set an `Authorization` header on a credentialed
  request, and the CSRF header check runs before the session is read.
- **`SessionData` and `ListableSessionService` are two layers, not a missing
  bridge**. `SessionData` (in `@udibo/oauth2/hono/bff`) is the BFF's _token
  custody_ record — the access token, refresh token, cached claims, `sid`.
  `ListableSessionService` (in `@udibo/oauth2/identity`) is the _app login
  session_ seam a "where you're signed in" screen renders and revokes against.
  They describe different things, so there is deliberately no automatic mapping
  between them.

  The reason this reads as a gap is that `SessionData` carries no id field — but
  it does not need one: every `SessionStore` method is keyed by `cookieValue`
  (`read`, `update`, `destroy` all take it, and `create` returns it), so an
  app-owned store already holds the id for each record and can project its own
  rows into `SessionSummary` directly. The correlating field is that internal
  record ID, which is safe to return as `SessionSummary.id`. Never expose
  `cookieValue` or its hash in a session summary: the cookie value authenticates
  requests. Keep a separate non-secret row identifier. When the app and the BFF
  should share one session record rather than keeping two, the documented bridge
  is `sessionMode: "shared"`, which attaches the tokens to the session your
  login already created.

## TypeScript runtime

- **The `udibo-oauth2` command is Node-only.** It uses `node:http`, `node:fs`
  and `process`, so it runs on Node 22 or later and nowhere else. It is a
  development tool (`oidc keygen`, `oidc rotate`, `idp dev`); nothing on the library path
  imports it, so its floor never constrains the rest of the package. Outside
  the command, the library path is Web-standard apart from `node:crypto`
  (`timingSafeEqual`) in `/identity` and `/identity/migration`, and one feature
  check: the default `fetch` uses `Deno.createHttpClient` when it exists, as the
  next item describes. Install Vitest to run the suites in `/testing/contract`
  and `/hono/bff/testing`. The `/testing` and `/react/testing` fixtures work
  without it. See [the runtime matrix](../typescript/README.md#runtime-support)
  and [the stability policy](../typescript/docs/stability.md#runtime-support).
- **npm 10, the npm Node 22 bundles, can crash installing next to an older
  Vitest.** When a project pins `vitest` to a release older than Vitest's newest
  one, npm before 11.6.0 fails any install in that project with
  `Cannot read properties of null (reading 'edgesOut')`, whether or not it
  installs this package ([npm/cli#9787](https://github.com/npm/cli/issues/9787)).
  Vitest pins its optional peers (`@vitest/browser-playwright`,
  `@vitest/coverage-v8` and the rest) to its own version, and npm 10 crashes
  reconciling those pins with its newest release. npm 11.6.0 carries the fix
  ([npm/cli#8448](https://github.com/npm/cli/pull/8448)) and no npm 10 release
  does. Run `npm install -g npm@11` on Node 22, or move `vitest` to its newest
  release. `--legacy-peer-deps` is not a fix: it avoids the crash by skipping
  peer installation for the whole project. Only the two test suites above
  require Vitest.
- **On Deno, a request that misses the package's own deadline moves later
  requests off the pooled connection.** Deno's global `fetch` sends every
  request to an origin over one pooled HTTP/2 connection, and aborting a request
  at its deadline resets only that request: if the connection itself has stopped
  answering — a proxy still routing it to a backend that restarted, say — it
  stays pooled, and every later request to that origin would time out on it as
  well. So when one of the requests the package bounds with a deadline of its
  own is sent with the default `fetch` to an `https` origin and misses that
  deadline before its response has fully arrived, every later default-`fetch`
  request from that process to that origin opens a connection of its own and
  closes it once the response headers arrive. Those requests are:
  `JwksTokenReader`'s JWKS and discovery fetches and `IntrospectionTokenReader`
  (`fetchTimeoutMs`); `checkPermissions`; `DirectClient`'s discovery, token,
  revocation and userinfo calls and `BffClient`'s session probe;
  `breachedPasswordValidator`; and every request the external connectors send:
  the token exchange, the profile, UserInfo and GitHub API reads, Apple's JWKS,
  and the OIDC connector's discovery. Nothing else triggers the switch: not a
  request aborted for any other reason, not a deadline a caller sets on its own
  signal (`DirectClient.fetch(url, { signal })`), and not the calls that carry
  no package deadline — `DirectClient.fetch` and `BffClient.fetch`, and the BFF
  proxy. Those still take a connection of their own to an origin that has
  already switched, and their responses are the global `fetch`'s, unaltered.
  The switch trades connection reuse to that origin, for the life of the
  process, for not depending on a pooled connection that may be stalled. Plain
  `http` (which Deno sends over HTTP/1.1, where an abort already discards the
  connection) keeps the shared pool, and other runtimes use their global
  `fetch` unchanged. An injected `fetch` manages its own connections and gets
  none of this; one that pins an HTTP/2 client of its own should replace that
  client after a timeout.

## Rust runtime

- **Toolchain.** The crates use the 2024 edition and need Rust 1.88 or later.
- **Crypto backend.** The default `aws-lc-rs` feature builds on the platforms
  aws-lc-rs supports, and its `fips` feature passes through. The
  `rust-crypto` feature, for `wasm32-unknown-unknown` (such as Cloudflare
  Workers) and other targets aws-lc-rs cannot build for, verifies RSA
  signatures but cannot sign with RSA: RustCrypto's `rsa` crate has an
  unpatched timing advisory (RUSTSEC-2023-0071), so a signing key there is
  ES256, EdDSA or ML-DSA. The resource server and client build for
  `wasm32-unknown-unknown` with that feature.
- **No async runtime is chosen for you.** The BFF runs its token refreshes
  detached from the request through a `spawn` you supply, and the identity
  service waits out its failed-sign-in floor through a `sleep` you supply; `udibo-oauth2-axum` provides
  Tokio ones (`tokio_spawn`, `tokio_sleep`). The HTTP client is the
  `HttpClient` trait; `ReqwestHttpClient` (feature `reqwest`) is the one
  provided, and it refuses private network addresses unless told otherwise.
- **Browser code is not ported.** `BffClient`, `SessionStorageAuthRequestStorage`
  and the React bindings exist only in TypeScript, so the items above that name
  them apply only there. A Rust app's frontend talks to the BFF over the same
  HTTP contract (the CSRF header and the `/auth/*` routes).
- **The `udibo-oauth2` command** (`cargo install udibo-oauth2-cli`) offers the
  same `oidc keygen`, `oidc rotate` and `idp dev` commands as the npm one.
- **Logging** goes through `tracing`; see [Request logging](#request-logging).
