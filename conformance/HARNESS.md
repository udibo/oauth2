# Conformance harness contract

Every implementation of `@udibo/oauth2` ships a small **harness**: a process
that serves the implementation's real endpoints, through the language's own
HTTP adapter, plus a control API the conformance runner uses to put the server
in a known state. The runner drives the harness only over HTTP, so the same
scenarios check TypeScript, Rust and any later port.

There are three kinds of harness:

- A **server harness** wraps the authorization server and a protected resource.
  Server scenarios send it protocol requests and check the responses.
- A **client harness** wraps `DirectClient`. Client scenarios point it at a
  scriptable fake authorization server inside the runner and check what the
  client sends and how it reacts.
- A **BFF harness** wraps the backend-for-frontend over `DirectClient`. BFF
  scenarios act as a browser against its routes, with the runner's fakes as
  the authorization server and the upstream API. It is optional: a port
  without a BFF ships no BFF harness and skips the BFF run.

The key words "MUST", "MUST NOT", "SHOULD" and "MAY" are used as in RFC 2119.

## Process

- The harness MUST listen on `127.0.0.1` on a port the operating system picks
  (port `0`) unless `--port <n>` is given.
- Once it accepts connections, it MUST print exactly one line
  `Listening on <url>` to standard output, where `<url>` is its origin, such as
  `Listening on http://127.0.0.1:53817`. The runner reads that line; it never
  guesses a port.
- It MUST exit on `SIGTERM` and `SIGINT`. With `--exit-with-stdin` it MUST
  also exit when its standard input closes, so a test that spawns it can never
  leave it serving after the test process dies.
- It starts **unseeded**: every protocol endpoint answers `503` with a JSON body
  `{ "error": "not_seeded" }` until the first reset.
- It MUST NOT read the environment or files for configuration beyond `--port`.
  Everything a scenario depends on arrives in the seed.

The control API lives under `/__conformance/`. Protocol endpoints use the
implementation's default paths (`spec/endpoints.yaml`), mounted at the root.

## Server harness control API

All control requests and responses are JSON (`Content-Type: application/json`).
A control request that fails answers `400` with
`{ "error": "invalid_request", "error_description": "<why>" }`.

### `POST /__conformance/reset`

Discards every store, key and clock change, then builds a fresh server from
the request body, a **seed** validated by
[`schema/seed.schema.json`](schema/seed.schema.json). Answers `204`.

A reset MUST leave no state from earlier scenarios: tokens, codes, replay
caches, rate-limit counters and the clock all start over. Scenarios never
depend on running in a particular order.

The seed describes:

| Field | Meaning |
| --- | --- |
| `issuer` | The issuer identifier. Defaults to the harness origin. |
| `clock` | Starting time in epoch seconds. Defaults to `1767225600` (2026-01-01T00:00:00Z) so expiry is deterministic. |
| `random` | `"system"` (default) or `{ "seed": "<string>" }` for a deterministic source; see _Deterministic randomness_. |
| `signing_keys` | Private JWKs with `kid` and `alg`, the default first. Fixed keys make JWKS and signatures comparable across languages. |
| `scopes` | The scope vocabulary the server accepts and advertises. |
| `users` | `id`, `username`, `password`, and OpenID Connect `claims`. |
| `clients` | `id`, optional `secret` (absent means public), `redirect_uris`, `post_logout_redirect_uris`, `grant_types`, `token_endpoint_auth_method`, `access_token_format` (`opaque` or `jwt`), `id_token_signed_response_alg`, `audience`, `owner_user_id`. |
| `login` | Who is signed in when `/authorize` runs, and what they approve; see _Login and consent_. |
| `options` | Server options that scenarios vary: `require_pkce`, lifetimes, `refresh_replay_grace` (seconds), enabled grants, DPoP, resource indicators. Unknown options are an error, never ignored. |

Lifetimes and other defaults not given in the seed come from
`spec/defaults.yaml`, so a scenario that relies on a default checks the same
number in every language.

### Faults

`options.faults` makes application code fail, so scenarios can check how an
endpoint converts an application's error (root `PORTING.md` rule 8). Each key
names a fault point, and its value says how the code fails:
`{ "error": "<code>", "status": <n>, "headers": { ... } }` raises a local
OAuth error the application built, with those headers on it, and
`{ "plain": true }` raises an error that is not an OAuth error. Either may
add `after`, the number of calls at that point that succeed first, and
`times`, how many calls fail after them; without `times` every later call
fails.

| Fault point | Application code that fails |
| --- | --- |
| `client_lookup` | The client store's lookups: by id, and by id and secret. |
| `token_lookup` | The token store's lookups of access, refresh and rotated-out refresh tokens. |
| `can_introspect` | The introspection policy, which decides whether a caller may inspect a token. |
| `introspection_claims` | The hook adding members to an active introspection response. |
| `token_policy` | The token policy's scope decision at the token endpoint. |
| `user_claims` | The hook returning a user's OpenID Connect claims, for ID tokens and UserInfo. |

The harness's own setup (seeding clients and users) never fails.

`options.drop_actor` makes a store lose the actor it was given: `"code"`
drops it from authorization codes the code store hands back, and `"token"`
drops it from access tokens the token store's lookup hands back.

### `POST /__conformance/clock`

Moves the server's injected clock. The body is one of:

- `{ "set": <epoch seconds> }`
- `{ "advance": <seconds> }` (a positive integer)

Answers `200` with `{ "now": <epoch seconds> }`. Every time the server reads,
for token expiry, `iat`, `auth_time`, codes, DPoP proof windows and rate
limits, MUST come from this clock. The clock does not move on its own: between
control calls, time stands still.

### `POST /__conformance/login`

Replaces the seed's `login` block for later authorization requests, so one
scenario can sign in a second user or decline consent without a reset. The
body has the same shape as `login`. Answers `204`.

### `POST /__conformance/device`

Records the user's decision on a pending device authorization (RFC 8628), as
the verification page would: `{ "user_code": "...", "approve": "requested" }`
approves every requested scope as the signed-in user, a list of scopes
approves that subset, and `"deny"` declines. An optional `user` approves as
that user id instead of the `login` block's. Answers `204`, or `400` for an
unknown user code or when nobody is there to approve.

### `GET /__conformance/info`

Answers `200` with `{ "language": "<name>", "version": "<package version>",
"features": [ ... ] }`. `features` lists optional capabilities the build has
(for example `dpop`, `device_authorization`, `token_exchange`). The runner
uses it only for the report; a scenario's outcome never depends on it, and a
missing feature is a failure to ledger, not a skip.

## Login and consent

Scenarios never drive a browser. When `/authorize` would show a login or
consent page, the harness decides from the current `login` block instead:

```json
{
  "user": "user-alice",
  "approve": "requested",
  "acr": "urn:udibo:acr:pwd",
  "amr": ["pwd"],
  "auth_time": 1767225000
}
```

- `user` — the signed-in user's `id`, or `null` for nobody signed in (the
  server then behaves as for `prompt=none` without a session: an
  `login_required` error to the redirect URI).
- `approve` — `"requested"` approves every requested scope, a list approves
  that subset, and `"deny"` declines (an `access_denied` error).
- `acr`, `amr`, `auth_time` — the authentication context the ID token carries.
  `auth_time` defaults to the clock's time at the request.
- `actor` — an RFC 8693 actor (`sub`, `client_id`, optional nested `act`)
  that login returns as someone signed in as `user`. The harness passes it as
  given, unchecked, so a scenario can send a malformed one.

An RP-initiated logout at `/end_session` ends the session: afterwards `user`
is `null` until the next reset or `POST /__conformance/login`.

The harness answers the authorization request with the redirect the real
adapter produces after login and consent, so the runner reads the `code`,
`state` and `iss` from the `Location` header.

## Deterministic randomness

With `random: { "seed": "<string>" }`, the harness replaces the source of
random tokens (codes, access and refresh tokens, `jti`, nonces) with a
deterministic one, so a scenario can compare exact values across runs. The
source is HMAC-SHA-256 keyed with the UTF-8 seed over a big-endian 64-bit
counter starting at 0, each output block consumed in order; every language
implements it the same way, and `vectors/` checks it.

This mode exists only in the harness. Implementations MUST NOT expose a way to
make production randomness predictable; the harness swaps the source through
the test seam the library offers for that purpose. Key generation is never
seeded: keys come from `signing_keys`.

## Protected resource

The server harness also serves one protected resource at `GET /__resource`,
built with the implementation's resource-server adapter against the same
server. It requires a bearer (or DPoP-bound) token and answers `200` with
`{ "sub": ..., "client_id": ..., "scope": ... }` from the verified token, or
the RFC 6750 error the adapter produces. `GET /__resource/bearer-only` is the
same resource built without the DPoP option, at the adapter's defaults, so it
reads only the `Bearer` scheme.

## Client harness control API

The client harness wraps `DirectClient`. The runner starts its fake
authorization server first and passes its issuer in each command. Every
command is a `POST` with a JSON body and answers `200` with a JSON result or
`400` with `{ "error": "<code>", "error_description": "<message>" }`, where
`<code>` is the error the client raised, mapped to its OAuth2 error code (or
`client_error` for a local failure such as a refused private address).

| Command | Body | Result |
| --- | --- | --- |
| `/__conformance/client/configure` | `issuer`, `client_id`, optional `client_secret`, `token_endpoint_auth_method`, `redirect_uri`, `dpop` (boolean), `timeout_ms`, `allow_private_network`, `endpoints` | `{}` |
| `/__conformance/client/authorize` | `scope`, optional `extra` parameters | `{ "url": "<authorization URL>" }` with the client's `state`, PKCE challenge and nonce held by the harness |
| `/__conformance/client/callback` | `url` (the redirect the runner built) | the token response the client returns, with secrets included |
| `/__conformance/client/refresh` | optional `scope` | the new token response |
| `/__conformance/client/logout` | none | `{ cleared: boolean }` reporting whether the refresh credential is gone after clearing the session, with best-effort revocation when advertised |
| `/__conformance/client/revoke` | `token_type_hint` (`access_token` or `refresh_token`) | `{}` |
| `/__conformance/client/request` | `method`, `url`, optional `body` | `{ "status": ..., "headers": {...}, "body": ... }` of an authenticated call to a resource |
| `/__conformance/client/device_authorize` | optional `scope` | the device authorization response (RFC 8628 §3.2) |
| `/__conformance/client/device_poll` | `device_code`, optional `interval` (seconds) | the token response the poll returns, with secrets included |
| `/__conformance/client/reset` | none | `{}`; forgets configuration, tokens and cached discovery |

`endpoints` (`authorization`, `token`, `jwks`, optional `device_authorization`)
configures the client with those fixed endpoints instead of discovery:
`issuer` becomes the issuer it expects in ID tokens and authorization
responses, and `jwks` is its fixed ID token key source. Such a client fetches
no discovery document.

`timeout_ms` bounds each request the client sends; a slower answer fails the
command with `client_error`. `allow_private_network` defaults to `true`, since
a configured issuer on a private network is a supported deployment; `false`
makes the client refuse any configured or discovered endpoint on a loopback,
private, link-local or unique-local address before it sends a request. A
harness answers `400` to a `configure` it cannot honour rather than ignoring
the setting.

The client harness MUST use the same injected clock contract (`/__conformance/clock`)
so expiry handling is deterministic.

The fake authorization server publishes its signing key at the `jwks_uri` its
discovery document names, and scenarios sign the ID tokens it returns with
that key or with a key it does not publish. The client verifies every ID
token a token response carries, signature first, and a refreshed ID token
must keep the held one's `iss` and `sub`.

## BFF harness control API

The BFF harness serves the language's BFF routes at their defaults
(`spec/bff.yaml`: `/auth/login`, `/auth/callback`, `/auth/session`,
`/auth/logout`) and, when `api_upstream` is set, the proxy under
`api_prefix`. It follows the process rules above and answers `503
not_seeded` until the first `configure`. Control requests are `POST` with a
JSON body:

| Path | Body | Answer |
| --- | --- | --- |
| `/__conformance/bff/configure` | see below | `204`, or `400` `{ "error": "invalid_request", "error_description": ... }` for a field it does not know or a setting it cannot honour |
| `/__conformance/bff/reset` | none | `204`; discards the BFF with its sessions, pending sign-ins, cached discovery and in-flight refreshes, and resets the clock |
| `/__conformance/clock` | `{ "set" }` or `{ "advance" }` | as for the other harnesses; drives token expiry, refresh skew and session age |
| `GET /__conformance/info` | none | `{ "language": "<name>", "role": "bff" }` |

`configure` builds a new BFF, replacing any earlier one:

- `issuer`, `client_id` (required), `client_secret`, `scope`.
- `origin`: the BFF's public origin, default the harness's own. The
  `redirect_uri` is `<origin>/auth/callback`, and same-origin checks and
  `post_logout_redirect_uri` use it. The runner sends browser requests to the
  harness with this origin's `Host`; the BFF MUST NOT take its origin from a
  request's `Host`.
- `api_upstream` (a URL on the runner's upstream fake) and `api_prefix`
  (default `/api`): mounts the proxy at `<api_prefix>/*`, forwarding the rest
  of the path below `api_upstream`.
- `default_return_to`, `refresh_skew_seconds`, `rp_initiated_logout`.
- `cookie`: `same_site` (`Strict`, `Lax` or `None`) and `secure`.
- `csrf`: `enabled`.
- `session_store`: `memory` or `cookie` (encrypted-cookie session and sign-in
  storage under a fixed harness secret).
- `backchannel_logout`: an object that turns on the OIDC Back-Channel Logout
  receiver at the default path; `max_body_bytes` sets its body cap. The
  harness supplies the verifier, which every language writes the same way:
  fetch the keys at the issuer's discovered `jwks_uri`, verify the signature,
  then require `iss` equal to the configured issuer, `aud` naming the
  `client_id`, numeric `iat` and `exp` with `exp` not passed on the harness
  clock, an `events` object holding
  `http://schemas.openid.net/event/backchannel-logout`, and no `nonce`. It
  returns the token's `sub` and `sid` strings, and refuses anything else.
  `replay: true` gives the receiver an in-memory replay store on the
  harness clock, so a second token with a spent `jti` is refused.
- `resolve_user`: an object whose `sub` (a non-empty string) the BFF's user
  resolver answers as the whole user, `{ "sub": <sub> }`, for every sign-in,
  as an application that keys sessions by its own user id does.

A field the body leaves out MUST stay at the library's default, so scenarios
run on what an app gets without configuring it; the harness MUST NOT pick its
own value. Every request the BFF makes goes through the language's own HTTP
client. A client that refuses private-network addresses MAY reach the
configured issuer and `api_upstream` origins on loopback, and MUST keep
refusing every other private address.

## Identity harness control API

The identity harness drives the language's identity library (sign-in,
lockout, rate limits, MFA) through named operations instead of HTTP routes,
so scenarios in `identity-scenarios/` exercise library behaviour that has no
route of its own. It follows the process rules above and answers `503
not_seeded` to calls until the first `configure`. Control requests are `POST`
with a JSON body:

| Path | Body | Answer |
| --- | --- | --- |
| `/__conformance/identity/configure` | see below | `204`, or `400` `{ "error": "invalid_request", "error_description": ... }` for a field it does not know or a setting it cannot honour |
| `/__conformance/identity/reset` | none | `204`; drops every service, store, event and fault, and sets the clock back to `1000000000000` ms |
| `/__conformance/identity/faults` | `{ "<point>": <fault>, ... }` | `204`; replaces the armed faults and their hit counts mid-scenario. `400` as for `configure` |
| `GET /__conformance/identity/faults` | none | `{ "fired": { "<point>": <n>, ... } }`: how many times each armed fault applied since it was armed |
| `/__conformance/identity/call` | `{ "op", "args" }` | `200` with one answer (below); `404 unknown_op` for an op the harness does not serve; `400 invalid_request` for a missing, extra or mistyped argument; `500 harness_failure` when the harness itself cannot answer |
| `/__conformance/identity/batch` | `{ "calls": [ { "op", "args" }, ... ] }` | `200` `{ "answers": [...] }`, the calls run one after another in order |
| `/__conformance/identity/parallel` | `{ "calls": [...] }` | `200` `{ "answers": [...] }` in request order; every call starts before any is awaited, and answers carry no `events` |
| `/__conformance/clock` | `{ "set_ms" }` or `{ "advance_ms" }` | `200` `{ "now_ms" }`. Identity clocks count milliseconds, because lockout and TOTP need sub-second steps; a body without the `_ms` suffix is `400` |
| `GET /__conformance/info` | none | `{ "language": "<name>", "role": "identity", "ops": [...], "op_args": { "<op>": [...] }, "fault_points": [...], "error_codes": [...] }` |

An answer is `{ "ok": <result> }` or `{ "error": { "code", "status",
"retry_after_ms"? } }`, plus `events` (the identity and MFA events the call
emitted, in order), `waited_ms` (what the failed-sign-in floor asked the
injected sleeper for), `before_answers` (see Faults) and `now_ms`. `status`
comes from the library's own code-to-status function (TypeScript
`identityErrorStatus`, Rust `IdentityErrorCode::status`, Go
`AccountError.HTTPStatus`). A failure that is not an identity error answers
`{ "code": "unexpected" }` with nothing else, so a raw message never reaches
the runner. Only the outermost error counts: an identity error wrapped in
another error answers `unexpected`, so a library that wraps its own identity
errors shows up as a difference. None of the libraries has a Problem Details
serialiser for identity errors; if one is added, the answer moves to it.
Rust has no non-identity error at this boundary (a `plain` fault is
`IdentityError::unexpected`), so the wrapped-error rule is only observable in
TypeScript and Go.

`retry_after_ms` is whatever the library set, zero and negative values
included, so the runner's check that it is positive can fail. Go has no
absent duration, so a Go zero is absent, the same rule the ops file uses for
optional event fields.

**A scenario mistake is never an answer.** Every argument the ops file lists
is required and no other is allowed; a missing, extra or mistyped argument,
or an unknown `mfa.verify` method, is `400`, on a `before` call too. The
harness checks argument names when a fault is armed, and types when the call
runs. A case the harness cannot serialise (a new result variant, an event
that does not serialise, a `before` clock step that fails) is `500`. Neither
can be satisfied by expecting `error: { code: unexpected }`.

`conformance/identity-ops.yaml` is the operation list: each op's arguments,
its exact result fields, and the public export it calls in each language.
Event field sets are listed there too. The runner refuses a result or event
with a missing or extra field, and its own tests check that each harness's
source names every export listed for its language.

**The adapter only renames and serialises.** Each op calls the export the
ops file names, through the library's public constructors, with no defaults,
retries or error conversion beyond `unexpected`. Results and events use
snake_case fields; times are epoch milliseconds under `*_ms` names, durations
are milliseconds, and an absent time is `null`. Secrets in results (TOTP
secrets, provisioning URIs, recovery codes) are exposed, because the runner
needs them as inputs.

No library ships a user store, so each harness keeps an in-memory one, and
that store MUST pass the language's run of the shared `identity-user-store`
contract (`contracts/identity-user-store.yaml`) in CI. It matches a user by
login, or by a non-empty email, as identifier; refuses with
`identifier_taken` a login or email that equals any existing login or email,
so one identifier never reaches two accounts; compares credentials by value; and makes
`reset_credential` all-or-nothing, revoking the user's sessions. `users.get`
reads it around the fault points, so inspecting state never trips a fault,
and `users.seed` adds an account with no password credential the same way,
refusing a taken login or email with `400`; `users.import` does the same with
an imported hash as the account's legacy credential. User ids are `user-1`,
`user-2`, ... in creation order from each `configure`, across `create`,
`users.seed` and `users.import`. A scenario names a numbered id only when it cannot capture it,
and says why in `numbered_ids`.

`configure` builds every service anew. A field it leaves out stays at the
library default; the harness MUST NOT pick its own value:

- `password`: `{ iterations }`. The one exception to the defaults rule: the
  runner sends `{ iterations: 10 }` unless a scenario sets `password: null`,
  so runs stay fast. `defaults.yaml` runs without it.
- `lockout`: `{ max_attempts, lock_duration_ms, store: { ttl_ms,
  max_entries } }` turns account lockout on in the identity service. The
  `lockout.*` ops always use a default lockout over the same store, with these
  settings when given.
- `rate_limit`: `{ limit, window_ms }` for the limiter the `rate.*` ops use.
- `rate_limits`: `{ default, sign_in }`, each `{ limit, window_ms }`, passed
  to the identity service.
- `log_only`: the identity service's log-only protection mode.
- `failed_sign_in_floor_ms`.
- `resolver`: `{ returns, password, login }` sets the identity service's
  unknown-identifier resolver to one whose answer the scenario picks.
  `create` (with `password`) creates the account through the wrapped user
  store, login = the identifier and email = the identifier when it holds an
  `@`, hashed by the service's own hasher, when the submitted password equals
  `password`, and answers none otherwise; `none` answers none; `fail` fails
  (Rust answers `None`, the only failure its resolver contract allows);
  `not_checked` raises the library's password-not-checked error; `existing`
  (with `login`) answers the stored account with that login, read around the
  fault points. Rust's resolver can only answer `None` for a failure, so a
  failed `create` is `None` there too: in Rust, `none`, `fail` and a failing
  `create` run one library path.
- `legacy`: `{ id }` gives the identity service the language's PBKDF2 legacy
  verifier (Django, PHC or passlib hashes), under verifier id `id` (default
  `pbkdf2`), and reads imported hashes from the harness user store, which
  `users.import` fills.
- `mfa`: `{ recovery_code_count, totp: { algorithm, digits, period_ms },
  rate_limit, log_only }`. The MFA service is always built; this changes its
  settings.
- `mail`: `{ codes: { digits, ttl_ms, max_attempts } }` gives the identity
  service token flows over a token store the harness wraps (`token_store.*`
  fault points, on the harness clock) and delivery hooks that write to the
  outbox after the `delivery.send` fault point. `codes` (`{}` for the
  defaults) adds sign-in codes over an OTP store the harness wraps
  (`otp_store.*`) and the code delivery hook; without it the code ops fail.
- `faults`: as for the faults endpoint.

A duration or count that takes `"unbounded"` (`lock_duration_ms`, `ttl_ms`,
`max_entries`, `window_ms`) means the largest the language allows: TypeScript
`Infinity`, Rust `None` or `Duration::MAX`, Go the maximum value.

### Identity faults

A fault point is `<store>.<method>` on the stores the harness wraps, listed
under `fault_points` in `identity-ops.yaml`; `info` names the same list:
`users.<method>` for every user-store method, `lockout_store.{get, increment,
lock, release, clear}`, `rate_store.{increment, reset}`, and semantic MFA
points that each language maps onto its own store writes:
`mfa_store.confirm` (the write that activates an enrollment),
`mfa_store.rotate_recovery` (replacing recovery codes outside a confirm),
`mfa_store.advance` (recording the last used TOTP step),
`mfa_store.spend_recovery`, `mfa_store.disable` (the write that starts
removing MFA) and `mfa_store.get`, `token_store.{save, get, mark_consumed,
delete_by_subject, replace_pending}`, `otp_store.{create, find_active,
record_attempt, consume, invalidate_by_id, invalidate}`, and `delivery.send` (every delivery
hook, before it writes to the outbox).

A fault is `{ plain, error, refuse, after, times, before, optional }`. `plain: true`
throws a non-identity error; `error: <code>` throws that identity error;
`refuse: true` makes `lockout_store.lock` answer "not locked" without
failing. `after` skips that many hits first and `times` limits how many hits
the fault applies to. `before` is a list of `{ call, args }` and `{ clock }`
steps that run when the fault fires, before it fails or lets the real method
continue: that is how scenarios interleave a reset or a second attempt inside
a lockout write. While its own `before` steps run, a fault point is disarmed,
and `after` and `times` count only outer hits. Each `before` call's answer,
with its own `events`, goes into the outer answer's `before_answers`; the
outer `events` hold only the outer call's events. A `before` clock change
persists.

`configure` and `faults` answer `400` for a point the harness does not wrap,
an unknown fault field, an `error` code not under `error_codes` in the ops
file, a `before` call to an op it does not serve or with the wrong arguments,
or a
`before` clock step that is not exactly one of `set_ms` or a positive
`advance_ms`, so an armed fault can never be a silent no-op. Each entry in
`before_answers` names its `op`, and the runner checks its fields against
that op. Before faults are replaced and at the end of every scenario, the
runner reads `GET /__conformance/identity/faults` and fails the scenario if
an armed fault never applied, unless the fault says `optional: true`. A step
whose `before` call answered an error fails unless the step's
`before_answers` expectation names it.

Scenarios on `parallel` must have an `expect`, and may only use matchers over
the whole set of answers (`sorted`, `count_where`), never a position. A fault
with `before` steps may not be armed across a `parallel` step. The TypeScript
harness runs a `parallel` step as concurrent promises on one thread; Rust and
Go use real threads, and later ports should too where the language has them.

A scenario names a library default as `"${default.<name>}"`, which the
runner replaces with the value in `spec/identity.yaml` (and
`pbkdf2_iterations` from `spec/defaults.yaml`) when it loads the file, so a
default changes in one place.

The runner lints each scenario before running it: unknown scenario, step,
`expect`, fault or `before` keys fail, as do a missing argument and an
`error` code outside `error_codes`. Every single-call step of an op marked
`exact_events` (sign-up, sign-in and the MFA service ops) lists its events as
an array, so an extra or duplicated event fails; batched (`repeat`, `each`)
and `parallel` steps are exempt. Every single-call step of an op marked
`exact_outbox` lists its outbox as an array, the same way.

**Result unions.** An op with `outcomes` answers `{ status, ... }`: `status`
is one of the listed statuses, and the result carries exactly the fields
listed for it. A refusal the library returns as a result (an expired link, a
wrong account) is a status, never an error.

**The outbox.** Delivery hooks write to a harness outbox instead of sending.
An answer carries `outbox` next to `events`: what that call handed the
delivery hooks, in order, each entry `{ kind, ... }` with exactly the fields
the ops file's `outbox` section lists for its kind, serialised from what the
hook received by renaming only. The adapter never takes a token out of a
link.

**Secrets stay in the outbox.** The runner keeps every outbox `token` and
`code` and every `password` argument a scenario sends. None may appear in a
later `ok`, `error`, `events` or `before_answers`, as a whole string or, for
secrets of eight characters or more, inside one; a password may not appear
in an outbox either. Scenarios capture a token from the outbox
(`capture: { token: outbox.0.token }`).

The harness's own output is held to the same rule. When
`CONFORMANCE_HARNESS_LOG` names its log file, the runner reads it after every
scenario that passes and fails if it holds a secret of eight characters or
more. Every language's CI run sets it. The harness MUST send the library's
logger there. A harness in its own process also sends its stdout and stderr;
one inside a test process (Go, PHP, Ruby) sends what it can redirect: Go's
`log` package, PHP's error log, and Ruby's `$stdout` and `$stderr`.

**`same_answer` steps** pin that a request op answers every class of account
the same way:

```yaml
- same_answer:
    call: request_password_reset
    expect: { ok: {}, waited_ms: *held }   # shared, required, with waited_ms
    ignore: [events]                       # only events may be ignored
    cases:
      - { name: unknown, steps: [], args: { email: nobody@b.co }, outbox: [] }
      - name: known
        steps: [*sign-up]
        args: { email: a@b.co }
        outbox: [{ kind: password_reset, to: a@b.co, user_id: "${id}", token: { $type: string } }]
```

Each case runs from a fresh `configure` with the scenario's settings, runs
its own steps, then calls the op once with its own arguments. Every case
must meet the shared `expect`, deliver exactly its `outbox` (an `unknown`
case, which is required, delivers nothing), and give the same answer as the
others apart from `waited_ms`, the outbox and ignored events. There are at
least two cases. When events are ignored on an `exact_events` op, each case
lists its own `events`. A `same_answer` step is the scenario's last step.

### External sign-in upstreams

Scenarios in `identity-scenarios/external-*.yaml` configure one provider
with `configure.external` (`provider`, `issuer`, `client_id`,
`client_secret`?, `scopes`?, `max_transient_age_ms`?).

`provider: oidc` builds the library's OpenID Connect connector from
`issuer`. `provider: oauth2` builds its generic OAuth 2.0 connector with id
`oauth2`, display name `Example`, default scopes `[profile, email]`, and
`authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`? (`null`
means none), `issuer`?, `require_iss`? (the provider sends `iss`),
`uses_pkce`?, `scope_separator`? and `authorization_params`? (a map). Its profile mapper is fixed: the subject is `id` when it
is a string, or its decimal text when it is a safe integer, else empty;
`email`, `name`, `given_name`, `family_name` and `picture` are copied when
they are strings; `email_verified` is copied when it is a boolean, else it is
false. `provider: github`, `provider: discord` and `provider: google` build the
library's GitHub, Discord and Google connectors from `client_id`,
`client_secret` and `scopes`?, plus `azp`? (`conditional` or `ignore`) for
Google, with the harness clock where the connector takes one; their
endpoints are fixed, so scenarios list `upstream_hosts` (`github.com` and
`api.github.com`, `discord.com`, or `accounts.google.com`). `provider:
apple` builds the Sign in with Apple connector from `client_id` (the Services
ID), `team_id`, `key_id`, `private_key` (a PKCS#8 PEM P-256 key that signs
the client-secret JWT; the runner treats it as a secret) and `scopes`?, with
the harness clock; its upstream host is `appleid.apple.com`.

`provider: microsoft` takes `client_id`, `client_secret`, `audience` and
optional `scopes`, with the harness clock and host `login.microsoftonline.com`.
A scripted `$jwks` list accepts a key name or `{ key, issuer?, kid? }` to
publish issuer metadata or two keys with the same ID. A `$signed` token
with `omitKid: true` leaves the key ID out of the protected header.

The runner starts a
fake upstream for the issuer's host (or each host in `upstream_hosts`, which
it removes) and replaces that list with `upstream: { "<host>": "<fake URL>" }`
before it sends `configure`. The harness gives the library an HTTP transport
that rewrites a request for a listed host to its fake URL, keeping the path
and query, sets `x-forwarded-host` to the original host, follows no
redirects, and adds the host of any request for an unlisted host to the
answer's `unmapped` list instead of sending it; the runner fails a scenario
whose answer has one. Where the library chooses the redirect mode per
request (TypeScript's `fetch` `redirect` option), the transport also lists
each request whose mode would follow a redirect in `redirects_followed`, and
the runner fails that scenario too; elsewhere the redirect scenarios show it,
since the transport answers a redirect without following it. A library construction refusal (an invalid issuer) is
kept and answered by every `external.*` op as its error.

`external.*` errors are `{ "code", "message" }`: a code from
`external_error_codes` in `identity-ops.yaml` and the library's own error
message, unchanged. The runner checks the message against rule
`external-error-message` in `spec/identity.yaml`: no control character, and
no more than `provider_text_max_chars` of the provider text scenarios send
(a long run of `A`). The runner adds `upstream`, the requests the fakes
received during the call (`method`, `url`, `query`, `form`, `headers` without
transport headers), to each answer, so a step can pin exactly what the library
sent; a repeated or parallel step that makes upstream requests fails. Every
token request's `code_verifier` must match a `code_challenge` an
`external.start` sent, and it joins the secrets no answer may show, as do the
client secret and every token the fakes issued. The harness keeps a transient
only in the library's stored form and answers a handle to it.

### Passkeys

`configure.passkeys` (`rp_id`, `rp_name`, `origins`, `top_origins`?, `related_origins`?,
`user_verification`? (`preferred` or `required`), `max_passkeys_per_user`?,
`challenge_ttl_ms`?, `algorithms`? (names such as `ES256`), `rate_limit`?,
`log_only`?) builds the library's passkey service over a memory passkey store
and challenge store the harness wraps (`passkey_store.{list, find, add,
record_use, rename, remove}`, `challenge_store.{put, take}`), on the harness
clock, for that one relying party. Every `passkeys.*` op uses it; Go binds
each ceremony to one fixed harness session.

`passkeys.start_*` answer the options exactly as the library built them, in
their WebAuthn JSON form (binary members base64url), so scenarios check the
library's own options. A `passkey` (in `finish_*` and each entry of
`passkeys.list`) carries exactly the fields under `objects.passkey` in
`identity-ops.yaml`; the public key is not answered. A refusal the library
returns, or in Go a sentinel error, is `{ status: refused, reason }` with the
library's reason; any other error is an error answer.

The runner holds a software WebAuthn authenticator
(`runner/src/webauthn.ts`) that encodes CBOR, COSE keys, authenticator data
and client data itself over `node:crypto`, importing nothing from a library
under test. In call arguments, `{ $webauthn: { create: <creation options>,
key: <name>, ... } }` becomes a registration response to those options and
keeps the new credential under `key`; `{ $webauthn: { get: <request
options>, key: <name>, ... } }` becomes that credential's sign-in response;
`{ $credential_id: <name> }` becomes its credential id. Each override changes
one thing: `origin` (the first configured origin by default), `rp_id` (hashed
into the authenticator data), `flags` (`up`, `uv`, `be`, `bs`, `at`, `ed`),
`sign_count` (`0` at registration; a sign-in repeats `0` or adds one by
default), `client_data` (members to set, `null` removes one),
`client_data_json` (the exact text), `extensions_hex` and `trailing_hex`
(bytes appended to the authenticator data), `response_id`, and for `create`
`alg` (`ES256` by default, `EdDSA`, `RS256`), `credential_id`,
`attestation` (`{ fmt, att_stmt }`, `{ $bytes: <hex> }` for a byte string),
`transports` and `cose_key`, and for `get` `signature` (`altered`, or
`key:<name>` to sign with another credential) and `user_handle` (base64url
or null). The positive ceremonies it builds are held to the independent
cases in `vectors/passkey-ceremonies.json` by each language's vector test.

An op whose library a language has not built yet lists that language under
`pending` in `identity-ops.yaml`, with the reason. That harness does not serve
the op, and every scenario that calls it is skipped for that language (and
counted in the job summary) rather than run. An op cannot be both pending and
list exports for a language, and a pending scenario cannot also be excluded.

A scenario a language cannot run goes in
`conformance/identity-exclusions/<language>.yaml` as `{ id, reason,
fails_with }`, where `fails_with` is `unsupported` (a missing op or a refused
`configure`) or a substring of the failure message. An excluded scenario
still runs: it fails the suite if it passes (the exclusion is stale) or fails
some other way. The runner fails any other scenario whose op is missing or
whose `configure` is refused, and writes the excluded count to the CI job
summary.

## Versioning

This contract is versioned with the suite. A change that a harness must
implement lands in the same pull request as each language's harness update or
an entry in that language's expected-failures ledger.
