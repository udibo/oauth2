# Changes

## [0.12.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.12.0) (2027-01-01)

### Features

- choose how sign-in connectors send the client secret in every port (#1968) (8f0f1f82)

## [0.11.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.11.0) (2026-12-31)

### Features

- share JwksTokenReader keys between requests through a PSR-16 cache (#1951) (57272bc3)

## [0.10.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.10.0) (2026-12-30)

### Breaking changes

- keep an empty granted scope apart from an absent one (#1937) (422c67cb)
- remove the password verifier concurrency option (#1940) (28af2e0b)

## [0.9.1](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.9.1) (2026-12-29)

### Bug fixes

- refresh the bundled Public Suffix List (#1920) (b40e4558)

## [0.9.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.9.0) (2026-12-27)

### Features

- stage Argon2id and PBKDF2 password migration in PHP (#1896) (7a853384)

## [0.8.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.8.0) (2026-12-27)

### Breaking changes

- require PKCE or an authenticated OpenID Connect nonce for authorization codes (#1854) (1f968bd9)

## [0.7.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.7.0) (2026-12-27)

### Breaking changes

- require expiry by default for signed token exchange subjects (#1855) (38088f37)
- wrap the session identifier in cached profiles (#1858) (7e2a4e00)

## [0.6.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.6.0) (2026-12-27)

### Breaking changes

- preserve the refresh grant across narrower access requests (#1844) (2caaa754)

## [0.5.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.5.0) (2026-12-27)

### Breaking changes

- keep the ID token key memo inside the client (#1831) (d36cefef)

## [0.4.3](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.4.3) (2026-12-26)

### Bug fixes

- name the required CSRF header and sign-in guide on session requests (#1802) (c3ee76c7)
- retain permission check refusal metadata across seven clients (#1767) (0f4e717c)

## [0.4.2](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.4.2) (2026-12-26)

### Bug fixes

- omit previously empty metadata arrays except response_types_supported (#1786) (a75fa514)

## [0.4.1](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.4.1) (2026-12-26)

### Bug fixes

- finish sign-out when the provider omits its revocation endpoint (#1784) (6f1a1fa4)

## [0.4.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.4.0) (2026-12-26)

Discord sign-in failed from October 14, 2026, when [Discord began sending the callback issuer](https://docs.discord.com/developers/change-log).
Version 0.4.0 fixes sign-in by checking `iss=https://discord.com` and using S256 PKCE.
Restart any sign-in begun before upgrading.

### Features

- add application-driven SQL cleanup in PHP and Go (#1769) (33c6e83a)
- offer ES256 and RS256 in development identity providers (#1762) (59ec085d)

### Bug fixes

- explain ID token issuer mismatches and future timestamps after verification (#1779) (1afdace3)
- identify GitHub REST requests in Rust and PHP without transport defaults (#1761) (1885150e)
- read a DPoP-bound token back before issuing it in Go, Ruby and PHP (#1775) (ffd1a1c9)
- redirect to provider logout even after the local session expires in Go, PHP and Ruby (#1719) (19168cd6)
- return invalid_grant when a replay revokes a token before its read-back (#1721) (6d48ef91)
- return invalid_request instead of invalid_grant for refused exchange tokens (#1777) (023b5698)
- validate the Discord callback issuer and use S256 PKCE in all eight languages (#1718) (2e0e69fa)

### Performance

- index PHP in-memory refresh tokens by digest (#1770) (99461ea1)

## Compatibility notes

- Discovery documents previously returned empty arrays for some configured lists. They now omit empty arrays (RFC 8414 §3.2). The required `response_types_supported` list stays present even when empty for client compatibility (RFC 8414 §2).
- Token exchange now returns `invalid_request` instead of `invalid_grant` for rejected subject or actor tokens (RFC 8693 §2.2.2). Resource and audience failures still return `invalid_target`.

## [0.3.1](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.3.1) (2026-12-26)

### Bug fixes

- keep PHP verification codes without a subject readable by 0.1.0 (#1698) (e13fc1a0)

## [0.3.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.3.0) (2026-12-26)

When upgrading to 0.3.0, update all token endpoint workers before
enabling new authorization request features. If the same workers handle
both endpoints, drain the older pool before routing traffic to the new one.

### Features

- add Microsoft sign-in (#1652) (b098dfc5)
- bind authorization codes to dpop_jkt (#1657) (f58005d9)
- enforce dpop_jkt in TypeScript, storage only in Ruby and PHP (#1638) (b143c034)

## [0.2.3](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.2.3) (2026-12-24)

### Bug fixes

- agree on request and key fetch timeouts (#826) (193e3f20)

## [0.2.2](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.2.2) (2026-12-24)

### Bug fixes

- refresh the Public Suffix List in every language (#1611) (440cf67e)
- refuse a request host that ends in a dot before application hooks (#1612) (619b96be)

## [0.2.1](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.2.1) (2026-12-24)

### Bug fixes

- align BFF proxy responses and session replacement across ports (#1604) (f8375896)

## [0.2.0](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.2.0) (2026-12-19)

### Features

- accept related passkey origins and *.localhost callbacks (#1547) (be46d39f)

### Bug fixes

- hold invalid sign-in code checks to the failed sign-in floor (#1539) (f5ae4486)
- record an attempt when no sign-in code is active (#1541) (3c945fbf)
- spend the same PBKDF2 work on legacy and current password checks (#1540) (872dd340)

## [0.1.1](https://github.com/udibo/oauth2/releases/tag/php%2Fv0.1.1) (2026-12-18)

When upgrading from 0.1.0, drain the old workers before switching
to the new version. Ask anyone with a pending email sign-in code
to request a new code after the switch.

### Bug fixes

- bind sign-in codes to the account they were issued for (#1542) (b1dc08c6)
- reapply the token policy to approved device codes (#1538) (6571d58f)

## 0.1.0 (2026-12-17)

- Protect local PSR-15 routes with a browser session or a bearer token and enforce required scopes.
- Convert HttpFoundation messages at a PSR-15 boundary for Laravel and Symfony applications.
- Publish 92 independent PHPUnit cases for testing a disposable Udibo application fixture.
- Test hosted Udibo sign-in, checks, organization membership and account sessions without network access using FakeTenant.
- Check permissions with the hosted Udibo service through a PSR-18 transport.
- Combine DurableAuthRequestStorageContract with either AuthRequestStorageContract
  or ScopedAuthRequestStorageContract to test the application's clearing policy.
- Add grant concurrency contracts for code exchange, device redemption and refresh rotation.
- Add PHP protocol values, PSR-15 client endpoint error handling and the conformance harness.
- Add OpenSSL JOSE signing and verification, JWT expiry checks, password hashing, TOTP and recovery codes.
- Add memory and PDO replay, rate-limit and passkey challenge stores with PHPUnit contract traits.
- Add client registration, token requests, token policy and opaque credential generation.
- Add client and user service contracts and reference memory and PDO directories.
- Add memory and PDO access and refresh token stores with atomic rotation and family revocation.
- Add single-use pending sign-in records and encrypted, session-scoped PDO storage.
- Add authorization code services and atomic exchanges with explicit outcomes.
- Add device authorization decisions, polling and single-use exchange by the presented device code.
- Add atomic account lockout stores, the reservation policy and the identity lockout harness.
- Add email code storage with atomic attempt counters and retirement of earlier deliveries.
- Add MFA stores with encrypted PDO records and atomic enrollment, replay and recovery claims.
- Add memory and PDO passkey stores with global credential uniqueness and atomic counter updates.
- Add identity session listing, counted revocation and reusable PHPUnit contracts.
- Add identity accounts, typed failures, imported password upgrades and resets atomic with session revocation.
- Add memory and PSR-16 discovery caches with optional in-flight sharing for Revolt workers.
- Add encrypted single-use link storage and serialize replacement by purpose and subject.
- Add a PSR-18 direct client with PKCE, signed ID tokens, device polling, DPoP and protected requests.
- Add PSR-15 resource authentication with signed and introspected tokens, DPoP, scope, roles and permissions.
- Add the PSR-15 authorization server, grant slots, issuer discovery, rotating signing keys, delegation, proof binding and UserInfo.
- Advertise supported claims, authentication contexts and custom prompts. Pass parsed sign-in requirements through a PSR-7 request attribute.
- Verify OpenID logout tokens, retain the provider session across refresh and notify application session observers.
- Add password registration, sign-in, rate limiting, policy validators and account lockout events.
- Add single-use links, password reset, email verification, account unlock and delivery hooks.
- Add browser-bound sign-in links and single-use email codes with a shared attempt budget.
- Add opt-in imported password verifiers and conditional upgrade on sign-in.
- Add TOTP enrollment, MFA verification, recovery-code rotation and replay reporting.
- Add PSR-15 identity routes, CAPTCHA verification and a breached-password validator.
- Register, verify, rename and remove passkeys with a bounded CBOR reader and single-use challenges.
- Add bounded bcrypt, Argon2 and scrypt migration adapters with per-verifier limits on memory-intensive checks.
- Add browser-bound external sign-in, stored transients and a generic OAuth provider with application profile mapping.
- Add GitHub and Discord sign-in, verified email selection and provider-specific avatar handling.
- Discover OpenID Connect and Google providers, verify ID tokens against rotating issuer keys and merge subject-bound UserInfo.
- Add Sign in with Apple, signed client secret renewal and optional external signing.
- Add BFF session stores for memory and PDO with conditional refresh leases, provider logout and a PHPUnit contract trait.
- Add a PSR-15 browser backend, rotating sealed cookies, a resource proxy and OpenID Connect back-channel logout.
- Generate and rotate OIDC signing keys with the Composer binary. Accept generated key objects directly in the server key ring.
- Run a local development issuer with React HTTP, scoped claims, browser login, consent, logout and authenticated test controls.
- Exercise sign-in in process, seed test sessions and check application policies with PHPUnit.
- Refuse unsupported OpenID request objects before checking outer state, and identify a rejected redirect URI on the authorization error page.
- Honor the configured automatic or interactive consent policy for the development issuer.
- Check scoped pending-login cleanup and single-code replacement policies with separate PHPUnit traits.
