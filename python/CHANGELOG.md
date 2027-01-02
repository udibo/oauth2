# Changelog

All notable changes to `udibo-oauth2` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

The Udibo guide adds a runnable Python example that checks whether a caller
can edit or delete a post and handles a temporary outage separately.

`oauth2_provider` and `oidc_provider` accept `token_endpoint_auth_method`, so a
sign-in connector can send its client secret in an HTTP Basic header or in the
token request body. The defaults stay as they were.

A sign-in error no longer quotes the client secret when the provider repeats
it in another encoding, past the length cap or in `error_uri`.

Permission check failures now retain the upstream status, error identifier and numeric Retry-After delay without forwarding them to callers of the protected API.

The porting guide corrects the installation extras and the keyword-only scope in BFF authentication.

The FastAPI sign-in guide includes a loopback example with a protected API and sign-out.

ML-DSA errors for ID tokens and passkeys now describe the required backend
support, including builds that use AWS-LC or BoringSSL.

With DPoP enabled, an authorization request can bind a code to a key with
`dpop_jkt` (RFC 9449 §10). Code stores must preserve the thumbprint and
redemption requires a proof from that key.

Microsoft sign-in now supports personal accounts, organizations and individual
Entra directories through `microsoft_provider`. Email stays unverified.

On 2026-12-19 the testing guide added an example of two APIs checking
JWT audiences, a shared scope and the calling application.

On 2026-12-18 the Python quickstart gained a sign-in example that runs
in one file. The Django and FastAPI guides now test a browser callback
and an API permission check.
On 2026-12-20 the sign-in guide linked the backend callback example
to application registration for developers using Udibo.

On 2026-12-19 the Django guide started checking the advertised token
URL and a second browser's session. The FastAPI guide now tests an
OpenID Connect callback. The browser example reads the session
without signing out.

On 2026-12-18 the Python guides added a two-provider sign-in exercise,
a UserInfo check and a React callback routing checklist.
On 2026-12-20 the adoption guide linked two checks for token endpoint
routing during an authorization server migration.

On 2026-12-20 the FastAPI guide added an in-memory HTTP test of the
MCP resource metadata, token audience, scope and permission.

On 2026-12-19 the social sign-in guide clarified how the server signs
the client secret for Sign in with Apple and when to save a user's name.
On 2026-12-20 the Django guide added an in-process test of the
issuer's authorization endpoint and registered callback.

On 2026-12-20 the export map fixed two broken links by formatting the
Python server classes as code.

On 2026-12-18 the PyPI metadata in the source tree gained links to the
Python guides and quickstart and classifiers for FastAPI, Django and Flask.
These fields apply to builds after 0.3.0.
On 2026-12-20 the social sign-in guide added separate offline checks
for Google, GitHub and a custom OpenID Connect provider.

On 2026-12-19 the hosting and adoption guides linked the storage
Protocols to their Python imports and grant requirements.

On 2026-12-19 the provider adoption guide added account mapping and
session checks for applications that change OpenID Connect issuers.
On 2026-12-20 the Udibo guide clarified what to check when switching
issuers and how to set the callback URL.

On 2026-12-20 the quickstart distinguished its in-memory test
transport from a deployed client and added issuer compatibility checks.

On 2026-12-18 the guides added runnable checks for a Django REST Framework
view, a FastAPI route with a scope requirement and a Flask API after
token revocation. Django REST Framework is a development dependency.
On 2026-12-20 the Flask guide added a JWT access token check with
separate issuers, two API audiences and a required scope.

On 2026-12-19 the hosting guide linked to an in-memory check for the
token endpoint advertised by discovery.

On 2026-12-18 the testing guide added an in-process worker example
using Requests. Requests is a development dependency. The FastAPI
guide now checks how the token endpoint handles a JSON body and a
form with the same client credentials and scope.
On 2026-12-20 the Requests guide distinguished a worker API call from a
UserInfo request after a person signs in.

On 2026-12-19 five examples in the quickstart and guides updated
their install commands to use 0.4.0.

## [0.14.1](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.14.1) (2027-01-01)

### Bug fixes

- keep access tokens out of failed profile errors (#1971) (ebe54860)

## [0.14.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.14.0) (2027-01-01)

### Features

- choose how sign-in connectors send the client secret in every port (#1968) (8f0f1f82)

## [0.13.1](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.13.1) (2026-12-31)

### Bug fixes

- serve cached signing keys while one request refreshes them (#1952) (5bde0621)

## [0.13.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.13.0) (2026-12-30)

### Breaking changes

- keep an empty granted scope apart from an absent one (#1937) (422c67cb)

## [0.12.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.12.0) (2026-12-29)

### Breaking changes

- check the callback issuer and token type in clients with fixed endpoints (#1922) (3191f2b0)
- keep server error messages private when expose is set (#1923) (d9c6312a)

### Bug fixes

- refresh the bundled Public Suffix List (#1920) (b40e4558)

## [0.11.1](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.11.1) (2026-12-27)

### Bug fixes

- use a fixed mixed password budget in Python (#1902) (63c23a49)

## [0.11.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.11.0) (2026-12-27)

### Features

- stage Argon2id and PBKDF2 password migration in Python (#1892) (a23b7695)

## [0.10.1](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.10.1) (2026-12-27)

### Bug fixes

- describe the confidential OpenID Connect PKCE exception (#1882) (fe32e978)

## [0.10.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.10.0) (2026-12-27)

### Breaking changes

- require PKCE or an authenticated OpenID Connect nonce for authorization codes (#1854) (1f968bd9)

## [0.9.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.9.0) (2026-12-27)

### Breaking changes

- preserve the refresh grant across narrower access requests (#1851) (34f9032f)
- require duration values and time local rate limits with a monotonic clock (#1838) (455f85fb)
- require expiry by default for signed token exchange subjects (#1855) (38088f37)
- wrap held session identifiers and generated key bytes (#1863) (741a1580)

## [0.8.3](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.8.3) (2026-12-26)

### Bug fixes

- name the required CSRF header and sign-in guide on session requests (#1802) (c3ee76c7)

## [0.8.2](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.8.2) (2026-12-26)

### Bug fixes

- align logout timing and replay retention with shared defaults (#1799) (b0520ea8)

## [0.8.1](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.8.1) (2026-12-26)

### Bug fixes

- omit previously empty metadata arrays except response_types_supported (#1786) (a75fa514)

## [0.8.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.8.0) (2026-12-26)

### Features

- offer ES256 and RS256 in development identity providers (#1762) (59ec085d)

### Bug fixes

- finish sign-out when the provider omits its revocation endpoint (#1784) (6f1a1fa4)
- return invalid_request instead of invalid_grant for refused exchange tokens (#1777) (023b5698)

## Compatibility notes

- Discovery documents previously returned empty arrays for some configured lists. They now omit empty arrays (RFC 8414 §3.2). The required `response_types_supported` list stays present even when empty for client compatibility (RFC 8414 §2).
- Token exchange now returns `invalid_request` instead of `invalid_grant` for rejected subject or actor tokens (RFC 8693 §2.2.2). Resource and audience failures still return `invalid_target`.

## [0.7.2](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.7.2) (2026-12-26)

Discord sign-in failed from October 14, 2026, when [Discord began sending the callback issuer](https://docs.discord.com/developers/change-log).
Version 0.7.2 fixes sign-in by checking `iss=https://discord.com` and using S256 PKCE.
Restart any sign-in begun before upgrading.

### Bug fixes

- retain permission check refusal metadata in Python (#1753) (8e099216)
- return invalid_grant when a replay revokes a token before its read-back (#1721) (6d48ef91)
- validate the Discord callback issuer and use S256 PKCE in all eight languages (#1718) (2e0e69fa)

## [0.7.1](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.7.1) (2026-12-26)

### Performance

- speed up Python token checks and encrypted cookies with native Base64url conversion (#1731) (d132b0f3)

## [0.7.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.7.0) (2026-12-26)

### Features

- bind authorization codes to dpop_jkt (#1670) (1ecf5365)

## [0.6.1](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.6.1) (2026-12-26)

### Bug fixes

- describe ML-DSA backend support in Python errors (#1659) (701d11bb)

## [0.6.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.6.0) (2026-12-26)

### Features

- add Microsoft sign-in (#1643) (e3bc7413)

## [0.5.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.5.0) (2026-12-24)

### Features

- opt-in introspection cache in Go, Rust, Python and Java (#1614) (912047f7)
- verify ML-DSA ID tokens in the Rust, Python, Java and Ruby clients (#1613) (977152bf)

### Bug fixes

- close the Go and Python conformance gaps (#1608) (ec6f28ce)
- refresh the Public Suffix List in every language (#1611) (440cf67e)
- refuse a request host that ends in a dot before application hooks (#1612) (619b96be)

## [0.4.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.4.0) (2026-12-19)

### Features

- accept related passkey origins and *.localhost callbacks (#1547) (be46d39f)

## [0.3.4](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.3.4) (2026-12-18)

### Bug fixes

- spend the same PBKDF2 work on legacy and current password checks (#1540) (872dd340)

## [0.3.3](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.3.3) (2026-12-18)

### Bug fixes

- hold invalid sign-in code checks to the failed sign-in floor (#1539) (f5ae4486)

## [0.3.2](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.3.2) (2026-12-18)

### Bug fixes

- record an attempt when no sign-in code is active (#1541) (3c945fbf)

## [0.3.1](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.3.1) (2026-12-18)

### Bug fixes

- bind sign-in codes to the account they were issued for (#1542) (b1dc08c6)

## [0.3.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.3.0) (2026-12-12)

If your BFF uses encrypted session cookies and you are
upgrading from before 0.3.0, drain the old workers before sending traffic
to the new pool. Keep the cookie name, key context and encryption keys
the same across the switch. Test a session renewal before resuming traffic.

### Features

- post-quantum ID tokens in cookie-session BFFs (#1098) (b473605f)

## 0.2.0 (2026-12-11)

Breaking: the loopback redirect URI rule and the DPoP-bound token refusal
below may refuse requests 0.1.0 accepted.

- Back-channel logout matches the ID token's `sub`, now kept as
  `SessionData.sub`, instead of the user `resolve_user` returned, and a
  logout token with a `sid` also ends the sessions of its `sub` that recorded
  no `sid` (#1018). New `udibo.oauth2.bff.matches_logout` holds the rule for
  custom stores.
- `BackchannelLogoutOptions(replay_store=...)` spends each logout token's
  `jti` until its `exp` and refuses a replayed token with
  `400 invalid_request` (#1019).
- `ResourceServer` without `dpop` now refuses a DPoP-bound token (one with
  `cnf.jkt`) presented as `Bearer`, as it already did with `dpop`; pass
  `accept_bound_tokens_as_bearer=True` to accept it (#1020).
- A redirect URI registered as a loopback IP literal, such as
  `http://127.0.0.1/callback`, matches only as written: the scheme, host and
  everything after the authority must be the registered text, and only the
  port may differ (1 to 65535, no leading zeros). Other spellings of the
  address, user information or a trailing dot no longer match (#1064).
- A BFF cookie value that is a lone `"` is malformed and skipped, so a later
  cookie of the same name wins (#1065).
- Importing `udibo.oauth2.fastapi`, `.django`, `.flask` or
  `.testing.contract` without its framework raises an `ImportError` that
  names the extra to install, such as `udibo-oauth2[fastapi]` (#1084).
- Every public field carries a doc comment, the main entry points have
  examples, and the API reference is hosted at
  https://udibo-oauth2.readthedocs.io/ (#1084, #1085).

## 0.1.0 (2026-12-10)

First release: the Python port of `@udibo/oauth2`, at parity with the
TypeScript, Rust and Go packages (tracking issue #692).

- Resource server: Bearer and DPoP access tokens, JWT and introspection
  readers, scope and permission checks, ASGI, FastAPI, Django and Flask
  adapters.
- Client: discovery, authorization code with PKCE, client credentials,
  refresh, DPoP, ID token verification, RP-initiated and back-channel logout.
- Authorization server: authorization code, refresh rotation, client
  credentials, device authorization, password (opt-in), token exchange, OIDC (ID tokens, UserInfo, end session),
  revocation, introspection, DPoP and signing-key rotation.
- Backend for frontend (`udibo.oauth2.bff`) and `BffClient`.
- Identity: password sign-in, email links, OTP and TOTP, passkeys, social
  providers, lockout and rate limits, and identity routes.
- Testing kit: memory services, a manual clock, and pytest contract suites
  for custom stores.
- The `udibo-oauth2` CLI.
- An agent skill, `udibo-oauth2-python`.
