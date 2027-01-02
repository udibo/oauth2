# Changelog

## [v0.32.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.32.0) (2027-01-01)

### Features

- choose how sign-in connectors send the client secret in every port (#1968) (8f0f1f82)

## [v0.31.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.31.1) (2026-12-31)

### Bug fixes

- keep verifying tokens with the keys held while the issuer's key endpoint is down (#1948) (234ca91c)

## [v0.31.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.31.0) (2026-12-30)

### Breaking changes

- keep an empty granted scope apart from an absent one (#1937) (422c67cb)

## [v0.30.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.30.1) (2026-12-30)

### Bug fixes

- use the shared Public Suffix List snapshot (#1936) (e361e7e1)

## [v0.30.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.30.0) (2026-12-30)

### Features

- let a permission check reach a loopback tenant over HTTP (#1933) (f4f9abe0)

## [v0.29.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.29.0) (2026-12-27)

### Features

- stage Argon2id and PBKDF2 password migration in Go (#1891) (87542173)

## [v0.28.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.28.0) (2026-12-27)

### Breaking changes

- require PKCE or an authenticated OpenID Connect nonce for authorization codes (#1854) (1f968bd9)

## [v0.27.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.27.0) (2026-12-27)

### Breaking changes

- classify only direct store errors as exchange refusals (#1833) (a1c85a52)
- distinguish identity defaults and isolate BFF test helpers (#1847) (434b8f81)
- preserve the refresh grant across narrower access requests (#1850) (a097ff01)
- require a device grant lifetime (#1839) (26d73d97)
- require expiry by default for signed token exchange subjects (#1855) (38088f37)
- use time.Time for browser records and retain stored milliseconds (#1861) (7f1edede)
- wrap held session identifiers (#1866) (8db51e19)

### Features

- bind delegated token exchange to one resource origin (#1840) (875a5af8)

## [v0.26.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.26.0) (2026-12-26)

### Features

- reuse ID token audience policy for Java and Go UserInfo (#1800) (118bf489)

### Bug fixes

- align logout timing and replay retention with shared defaults (#1799) (b0520ea8)
- name the required CSRF header and sign-in guide on session requests (#1802) (c3ee76c7)
- retain permission check refusal metadata across seven clients (#1767) (0f4e717c)

## [v0.25.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.25.2) (2026-12-26)

### Bug fixes

- align client token time handling with shared defaults (#1797) (c1502bc1)

## [v0.25.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.25.1) (2026-12-26)

### Bug fixes

- omit previously empty metadata arrays except response_types_supported (#1786) (a75fa514)

## [v0.25.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.25.0) (2026-12-26)

### Features

- add application-driven SQL cleanup in PHP and Go (#1769) (33c6e83a)
- offer ES256 and RS256 in development identity providers (#1762) (59ec085d)

### Bug fixes

- explain ID token issuer mismatches and future timestamps after verification (#1779) (1afdace3)
- finish sign-out when the provider omits its revocation endpoint (#1784) (6f1a1fa4)
- read a DPoP-bound token back before issuing it in Go, Ruby and PHP (#1775) (ffd1a1c9)
- redirect to provider logout even after the local session expires in Go, PHP and Ruby (#1719) (19168cd6)
- retain updated DPoP nonces across token requests (#1772) (91cf0c7a)
- return invalid_request instead of invalid_grant for refused exchange tokens (#1777) (023b5698)

### Performance

- reuse parsed Go signing keys for the lifetime of each JWKS document (#1763) (0973ae01)

## Compatibility notes

- Discovery documents previously returned empty arrays for some configured lists. They now omit empty arrays (RFC 8414 §3.2). The required `response_types_supported` list stays present even when empty for client compatibility (RFC 8414 §2).
- Token exchange now returns `invalid_request` instead of `invalid_grant` for rejected subject or actor tokens (RFC 8693 §2.2.2). Resource and audience failures still return `invalid_target`.

## [v0.24.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.24.1) (2026-12-26)

### Bug fixes

- validate the Discord callback issuer and use S256 PKCE in all eight languages (#1718) (2e0e69fa)

## [v0.24.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.24.0) (2026-12-26)

### Features

- bind dpop_jkt and name AuthorizationCode fields (before `AuthorizationCode{s, nil, false, v, "", "", "", "", "", nil, t}`, after `AuthorizationCode{GrantSubject: s, Code: v, ExpiresAt: t}`) (#1689) (10fc097a)

## [v0.23.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.23.0) (2026-12-26)

### Features

- add Microsoft sign-in (#1642) (6137a436)

## [v0.22.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.22.1) (2026-12-24)

### Bug fixes

- agree on request and key fetch timeouts (#826) (193e3f20)

## [v0.22.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.22.0) (2026-12-24)

### Features

- opt-in introspection cache in Go, Rust, Python and Java (#1614) (912047f7)

## [v0.21.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.21.1) (2026-12-24)

### Bug fixes

- close the Go and Python conformance gaps (#1608) (ec6f28ce)
- refuse a request host that ends in a dot before application hooks (#1612) (619b96be)

## [v0.21.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.21.0) (2026-12-19)

### Features

- accept related passkey origins and *.localhost callbacks (#1547) (be46d39f)

## [v0.20.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.20.0) (2026-12-18)

### Features

- expose subject-bound sign-in codes in Go, Rust and C# (#1546) (2fd16a87)

### Bug fixes

- spend the same PBKDF2 work on legacy and current password checks (#1540) (872dd340)

## [v0.19.3](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.19.3) (2026-12-18)

### Bug fixes

- hold invalid sign-in code checks to the failed sign-in floor (#1539) (f5ae4486)

## [v0.19.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.19.2) (2026-12-18)

### Bug fixes

- record an attempt when no sign-in code is active (#1541) (3c945fbf)

## [v0.19.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.19.1) (2026-12-12)

### Bug fixes

- check a refreshed ID token's subject before the proxy retries (#1099) (6f471b18)

## [v0.19.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.19.0) (2026-12-12)

If your BFF uses encrypted session cookies and you are
upgrading from before v0.19.0, drain the old workers before sending traffic
to the new pool. Keep the cookie name, key context and encryption keys
the same across the switch. Test a session renewal before resuming traffic.

### Features

- post-quantum ID tokens in cookie-session BFFs (#1098) (b473605f)

## [v0.18.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.18.2) (2026-12-11)

### Bug fixes

- bump golang.org/x/net to v0.64.0 for GO-2026-7051 (#1080) (3a938e62)

## [v0.18.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.18.1) (2026-12-10)

### Bug fixes

- pass an upstream redirect back through the BFF proxy (#1077) (1b62a8ec)

## [v0.18.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.18.0) (2026-12-10)

### Breaking changes

- a loopback redirect URI matches only as written (#1064) (805b4b0e)

## [v0.17.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.17.0) (2026-12-10)

### Breaking changes

- refuse DPoP-bound tokens presented as Bearer by default (#1075) (4811c4a2)

## [v0.16.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.16.0) (2026-12-10)

### Features

- match back-channel logout on the OP subject and refuse replayed logout tokens (#1074) (c83049f7)

## [v0.15.8](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.8) (2026-12-10)

### Bug fixes

- never match a redirect host with an invalid punycode label (#1057) (f2e8d535)

## [v0.15.7](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.7) (2026-12-10)

### Bug fixes

- keep proxied Locations same-origin and responses private (#1052) (40b9ee2a)

## [v0.15.6](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.6) (2026-12-10)

### Bug fixes

- ignore resource on grants that do not read it (#1051) (0ee7bc4a)

## [v0.15.5](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.5) (2026-12-10)

### Bug fixes

- ignore dpop_jkt at the token endpoint (#1041) (8d5222e2)

## [v0.15.4](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.4) (2026-12-10)

### Bug fixes

- ignore resource on device authorization without a resource policy (#1036) (aa41742b)

## [v0.15.3](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.3) (2026-12-10)

### Bug fixes

- evict the oldest pending sign-in from the encrypted login cookie (#1032) (cfe2951a)

## [v0.15.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.2) (2026-12-10)

### Bug fixes

- ignore resource at /authorize without resource indicators (#1014) (b02da3ef)

## [v0.15.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.1) (2026-12-09)

### Bug fixes

- refuse passkey encodings two parsers could read differently (#985) (fae1318b)

## [v0.15.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.15.0) (2026-12-09)

### Breaking changes

- passkey scenarios in the shared identity suite (#981) (c1b47ea1)

## [v0.14.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.14.0) (2026-12-09)

### Breaking changes

- passkey ceremony vectors and one relying-party origin rule across languages (#974) (c2de515a)

## [v0.13.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.13.0) (2026-12-09)

### Breaking changes

- fixed-host provider scenarios and one callback URI rule across languages (#969) (b5616501)

## [v0.12.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.12.0) (2026-12-09)

### Breaking changes

- align the generic OAuth 2.0 connector across languages (#964) (9b42430e)

## [v0.11.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.11.0) (2026-12-09)

### Breaking changes

- verify ID token signatures in token responses (#948) (3fd7a68e)

## [v0.10.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.10.1) (2026-12-09)

### Bug fixes

- align external ID token, JWKS and UserInfo checks (#934) (dd0b9f49)

## [v0.10.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.10.0) (2026-12-09)

### Breaking changes

- verify external ID token signatures and align claim checks (#923) (e5772378)

## [v0.9.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.9.2) (2026-12-09)

### Bug fixes

- sign-in code, address-lookup and credential-write failures answer like TypeScript and Rust (#906) (34ffd56a)

## [v0.9.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.9.1) (2026-12-09)

### Bug fixes

- mail failure events and lockout order match TypeScript and Rust (#903) (991f077d)

## [v0.9.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.9.0) (2026-12-09)

### Breaking changes

- answer mail flows like TypeScript and Rust (#897) (3562e753)

## [v0.8.3](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.8.3) (2026-12-09)

### Bug fixes

- an empty sign-in identifier names no account (#892) (12c3ff69)

## [v0.8.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.8.2) (2026-12-09)

### Bug fixes

- refuse a resolved locked account with only the sign_in.locked event (#886) (3aa14596)

## [v0.8.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.8.1) (2026-12-09)

### Bug fixes

- measure the failed-sign-in floor in real elapsed time (#880) (5d56f815)

## [v0.8.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.8.0) (2026-12-09)

### Breaking changes

- check that a revoke racing a rotation leaves the family revocable (#875) (f195a097)

## [v0.7.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.7.0) (2026-12-09)

### Features

- let tests inject the failed-sign-in floor's sleeper (#868) (052461b6)

## [v0.6.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.6.1) (2026-12-09)

### Bug fixes

- evict the oldest of equally locked lockout records (#866) (a1d1fea1)
- stop renewing kept ID-token keys past 24 hours (#864) (6eec4a2e)

## [v0.6.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.6.0) (2026-12-09)

### Features

- expose memory store sizes and MFA rate-limit event details (#859) (9c5f1ece)

### Bug fixes

- verify passlib PBKDF2 hashes on import (#852) (0fcd0f03)

## [v0.5.4](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.5.4) (2026-12-09)

### Bug fixes

- match TS and Rust on TOTP step, log-only limiter failures and refused relocks (#855) (095edfa3)

## [v0.5.3](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.5.3) (2026-12-08)

### Bug fixes

- keep scp out of JWT access tokens built with user claims (#848) (376bcbe8)

## [v0.5.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.5.2) (2026-12-08)

### Bug fixes

- accept current Django PBKDF2 iteration counts in imported hashes (#836) (f7642d34)

## [v0.5.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.5.1) (2026-12-08)

### Bug fixes

- harden BFF proxy paths, bound max_age=0 and limit passkey ceremonies (#806) (4fbd874d)

## [v0.5.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.5.0) (2026-12-08)

### Breaking changes

- remove the MFA wrapper that left TOTP guessing unlimited (#800) (f71693b3)

### Bug fixes

- refuse dot segments in BFF proxy paths and evict the oldest pending sign-in (#797) (7a45ac57)
- throttle mail flows by default and close the remaining round-1 review findings (#799) (07526d6c)

## [v0.4.2](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.4.2) (2026-12-07)

### Bug fixes

- refuse non-canonical base64url in signed tokens in every language (#789) (1102b0a6)

## [v0.4.1](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.4.1) (2026-12-07)

### Bug fixes

- match TypeScript on every differential answer, fuzz, docs, drop binaries (#787) (2f6b1196)

## [v0.4.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.4.0) (2026-12-07)

Retracted: it shipped committed binaries. Use v0.4.1 or later.

### Breaking changes

- hold tokens, codes and secrets in oauth2.Secret (#786) (d364fa69)

## [v0.3.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.3.0) (2026-12-07)

### Features

- optional PKCE for legacy clients, and pass the OIDF pkce-optional plans (#783) (bfa21f97)

## [v0.2.0](https://github.com/udibo/oauth2/releases/tag/go%2Fv0.2.0) (2026-12-07)

### Features

- complete passkey verification and private-network error parity (#663) (45f1710d)

### Bug fixes

- assert every spec file and vector field in Go tests (#781) (d4a3ead0)
- bring the Rust security review fixes to Go (#780) (a28c298b)

## [v0.1.0](https://github.com/udibo/oauth2/tree/go/v0.1.0) (2026-12-06)

First release of the Go port.
