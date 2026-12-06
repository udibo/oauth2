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
| `options` | Server options that scenarios vary: `require_pkce`, lifetimes, enabled grants, DPoP, resource indicators. Unknown options are an error, never ignored. |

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
the RFC 6750 error the adapter produces.

## Client harness control API

The client harness wraps `DirectClient`. The runner starts its fake
authorization server first and passes its issuer in each command. Every
command is a `POST` with a JSON body and answers `200` with a JSON result or
`400` with `{ "error": "<code>", "error_description": "<message>" }`, where
`<code>` is the error the client raised, mapped to its OAuth2 error code (or
`client_error` for a local failure such as a refused private address).

| Command | Body | Result |
| --- | --- | --- |
| `/__conformance/client/configure` | `issuer`, `client_id`, optional `client_secret`, `token_endpoint_auth_method`, `redirect_uri`, `dpop` (boolean), `timeout_ms`, `allow_private_network` | `{}` |
| `/__conformance/client/authorize` | `scope`, optional `extra` parameters | `{ "url": "<authorization URL>" }` with the client's `state`, PKCE challenge and nonce held by the harness |
| `/__conformance/client/callback` | `url` (the redirect the runner built) | the token response the client returns, with secrets included |
| `/__conformance/client/refresh` | optional `scope` | the new token response |
| `/__conformance/client/revoke` | `token_type_hint` (`access_token` or `refresh_token`) | `{}` |
| `/__conformance/client/request` | `method`, `url`, optional `body` | `{ "status": ..., "headers": {...}, "body": ... }` of an authenticated call to a resource |
| `/__conformance/client/reset` | none | `{}`; forgets configuration, tokens and cached discovery |

`timeout_ms` bounds each request the client sends; a slower answer fails the
command with `client_error`. `allow_private_network` defaults to `true`, since
a configured issuer on a private network is a supported deployment; `false`
makes the client refuse any configured or discovered endpoint on a loopback,
private, link-local or unique-local address before it sends a request. A
harness answers `400` to a `configure` it cannot honour rather than ignoring
the setting.

The client harness MUST use the same injected clock contract (`/__conformance/clock`)
so expiry handling is deterministic.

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
  Replay (`jti`) is left to applications; the scenarios do not test it.

A field the body leaves out MUST stay at the library's default, so scenarios
run on what an app gets without configuring it; the harness MUST NOT pick its
own value. Every request the BFF makes goes through the language's own HTTP
client. A client that refuses private-network addresses MAY reach the
configured issuer and `api_upstream` origins on loopback, and MUST keep
refusing every other private address.

## Versioning

This contract is versioned with the suite. A change that a harness must
implement lands in the same pull request as each language's harness update or
an entry in that language's expected-failures ledger.
