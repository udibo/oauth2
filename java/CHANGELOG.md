# Changelog

Releases of the `com.udibo:udibo-oauth2*` artifacts are tagged `java/vX.Y.Z`
and share one version (import `com.udibo:udibo-oauth2-bom`). Until 1.0, a
minor release may change the API; every breaking change is listed here. The
release workflow adds each section from the Conventional Commits that change a
published file; a section written by hand in a pull request, with the version
in `gradle.properties` bumped to match, is released as written.

## [0.14.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.14.1) (2027-01-01)

### Bug fixes

- keep access tokens out of failed profile errors (#1971) (ebe54860)

## [0.14.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.14.0) (2027-01-01)

### Features

- choose how sign-in connectors send the client secret in every port (#1968) (8f0f1f82)

## [0.13.2](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.13.2) (2026-12-31)

### Bug fixes

- serve cached signing keys while one request refreshes them (#1952) (5bde0621)

## [0.13.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.13.1) (2026-12-31)

### Bug fixes

- send HTTPS requests without waiting for delayed acknowledgements (#1953) (6089ff9f)

## [0.13.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.13.0) (2026-12-30)

### Breaking changes

- keep an empty granted scope apart from an absent one (#1937) (422c67cb)

## [0.12.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.12.1) (2026-12-29)

### Bug fixes

- decline unusable imported PBKDF2 hashes instead of throwing (#1925) (b20233e4)

## [0.12.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.12.0) (2026-12-29)

### Breaking changes

- keep server error messages private when expose is set (#1923) (d9c6312a)

### Bug fixes

- refresh the bundled Public Suffix List (#1920) (b40e4558)

## [0.11.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.11.1) (2026-12-27)

### Bug fixes

- use a fixed mixed password budget in Java (#1905) (d2c9f28d)

## [0.11.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.11.0) (2026-12-27)

### Features

- stage Argon2id and PBKDF2 password migration in Java (#1895) (d8e2b9f7)

### Migrating password parameter record patterns from 0.10.1

The third component of `PasswordHashParams` changes how Java 21 record
patterns compile. [Update the pattern and the stored fields](upgrades/held-values.md#recompile-password-record-patterns)
before switching password formats.

## [0.10.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.10.1) (2026-12-27)

### Bug fixes

- describe the confidential OpenID Connect PKCE exception (#1882) (fe32e978)

## [0.10.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.10.0) (2026-12-27)

### Breaking changes

- require PKCE or an authenticated OpenID Connect nonce for authorization codes (#1854) (1f968bd9)

## [0.9.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.9.0) (2026-12-27)

### Breaking changes

- preserve the refresh grant across narrower access requests (#1862) (03d7bd2e)
- require expiry by default for signed token exchange subjects (#1855) (38088f37)
- return closeable subscriptions and require explicit device lifetimes (#1835) (b48c27ce)
- wrap held session identifiers and generated key bytes (#1864) (23f0c493)

## [0.8.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.8.1) (2026-12-26)

### Bug fixes

- name the required CSRF header and sign-in guide on session requests (#1802) (c3ee76c7)
- retain permission check refusal metadata across seven clients (#1767) (0f4e717c)

## [0.8.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.8.0) (2026-12-26)

### Features

- reuse ID token audience policy for Java and Go UserInfo (#1800) (118bf489)

### Bug fixes

- align logout timing and replay retention with shared defaults (#1799) (b0520ea8)

## [0.7.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.7.1) (2026-12-26)

### Bug fixes

- omit previously empty metadata arrays except response_types_supported (#1786) (a75fa514)

## [0.7.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.7.0) (2026-12-26)

### Features

- offer ES256 and RS256 in development identity providers (#1762) (59ec085d)

### Bug fixes

- explain ID token issuer mismatches and future timestamps after verification (#1779) (1afdace3)
- finish sign-out when the provider omits its revocation endpoint (#1784) (6f1a1fa4)
- retain updated DPoP nonces across token requests (#1772) (91cf0c7a)
- return invalid_request instead of invalid_grant for refused exchange tokens (#1777) (023b5698)

## Compatibility notes

- Discovery documents previously returned empty arrays for some configured lists. They now omit empty arrays (RFC 8414 §3.2). The required `response_types_supported` list stays present even when empty for client compatibility (RFC 8414 §2).
- Token exchange now returns `invalid_request` instead of `invalid_grant` for rejected subject or actor tokens (RFC 8693 §2.2.2). Resource and audience failures still return `invalid_target`.

## [0.6.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.6.1) (2026-12-26)

Discord sign-in failed from October 14, 2026, when [Discord began sending the callback issuer](https://docs.discord.com/developers/change-log).
Version 0.6.1 fixes sign-in by checking `iss=https://discord.com` and using S256 PKCE.
Restart any sign-in begun before upgrading.

### Bug fixes

- return invalid_grant when a replay revokes a token before its read-back (#1721) (6d48ef91)
- validate the Discord callback issuer and use S256 PKCE in all eight languages (#1718) (2e0e69fa)

## [0.6.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.6.0) (2026-12-26)

### Breaking changes

- bind Java codes to dpop_jkt and migrate AuthorizationCode and GenerateAuthorizationCodeRequest patterns to accessors (#1690) (9cde9092)

## Migrating authorization code record patterns from 0.5.0

`AuthorizationCode` and `GenerateAuthorizationCodeRequest` each gain a final
`dpopJkt` component for RFC 9449 §10. Existing constructors and builders
still work. A constructor call using the old signature creates a record
with no key binding. When copying a bound code, retain its thumbprint with
`code.toBuilder()` or set `dpopJkt` on the new builder.

Record patterns must match the new component count when you recompile.
Use accessors to avoid depending on component order. Consider
this 0.5.0 pattern on an `Object` named `value`.

```text
if (value instanceof AuthorizationCode<?, ?>(var code, var expires, var client,
    var user, var scope, var uri, var challenge, var method, var nonce,
    var auth, var resource, var actor)) {
  consume(code);
}
```

The same code can use a type pattern and an accessor.

```text
if (value instanceof AuthorizationCode<?, ?> issued) {
  consume(issued.code());
}
```

Likewise, replace a ten-component request pattern with
`value instanceof GenerateAuthorizationCodeRequest<?, ?> request` and read
the fields you need, for example `request.client()`.

## [0.5.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.5.0) (2026-12-26)

### Features

- add Microsoft sign-in (#1648) (a72d8b9b)

### Bug fixes

- explain ML-DSA provider requirements in Java errors (#1658) (afd23bc6)

## [0.4.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.4.1) (2026-12-25)

### Bug fixes

- accept issuers that end in a slash (#1629) (4a00ae76)

## [0.4.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.4.0) (2026-12-24)

### Features

- opt-in introspection cache in Go, Rust, Python and Java (#1614) (912047f7)
- verify ML-DSA ID tokens in the Rust, Python, Java and Ruby clients (#1613) (977152bf)

### Bug fixes

- refresh the Public Suffix List in every language (#1611) (440cf67e)
- refuse a request host that ends in a dot before application hooks (#1612) (619b96be)

## [0.3.2](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.3.2) (2026-12-24)

### Bug fixes

- align BFF proxy responses and session replacement across ports (#1604) (f8375896)

## [0.3.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.3.1) (2026-12-23)

### Dependencies

- clear the C# and Java advisories (#1610) (67738405)

## [0.3.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.3.0) (2026-12-19)

### Features

- accept related passkey origins and *.localhost callbacks (#1547) (be46d39f)

## [0.2.3](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.2.3) (2026-12-18)

### Bug fixes

- hold invalid sign-in code checks to the failed sign-in floor (#1539) (f5ae4486)
- spend the same PBKDF2 work on legacy and current password checks (#1540) (872dd340)

## [0.2.2](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.2.2) (2026-12-18)

### Bug fixes

- record an attempt when no sign-in code is active (#1541) (3c945fbf)

## [0.2.1](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.2.1) (2026-12-18)

### Bug fixes

- bind sign-in codes to the account they were issued for (#1542) (b1dc08c6)

## [0.2.0](https://github.com/udibo/oauth2/releases/tag/java%2Fv0.2.0) (2026-12-12)

If your BFF uses encrypted session cookies and you are
upgrading from before 0.2.0, drain the old workers before sending traffic
to the new pool. Keep the cookie name, key context and encryption keys
the same across the switch. Test a session renewal before resuming traffic.

### Features

- post-quantum ID tokens in cookie-session BFFs (#1098) (b473605f)

## 0.1.0

- First version: the resource server, client, authorization server, identity
  service, backend-for-frontend, Servlet filter, Spring Boot starter, testing
  kit and CLI, passing every shared conformance suite.
