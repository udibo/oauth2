# Changes

## 0.9.0

- feat: choose how sign-in connectors send the client secret in every port (#1968)

## 0.8.0

- refactor(csharp)!: remove unused endpoint and routing options (#1939)
- fix!: keep an empty granted scope apart from an absent one (#1937)
- refactor(csharp): remove unused code and share copied helpers (#1931)

## 0.7.1

- fix(server): refresh the bundled Public Suffix List (#1920)

## 0.7.0

- feat(identity): stage Argon2id and PBKDF2 password migration in C# (#1894)

## 0.6.1

- docs: guide Java and .NET callers through recompilation (#1880)
- fix(cli): describe the confidential OpenID Connect PKCE exception (#1882)

## 0.6.0

- build(csharp): account for two session getter changes against 0.5.0 (#1875)
- fix!: require PKCE or an authenticated OpenID Connect nonce for authorization codes (#1854)
- fix!: require expiry by default for signed token exchange subjects (#1855)
- fix(csharp)!: wrap held session identifiers (#1857)
- fix(csharp)!: preserve the refresh grant across narrower access requests (#1843)

## 0.5.0

- feat: scope C# session subscriptions with IDisposable (#1830)

## 0.4.3

- fix: retain permission check refusal metadata across seven clients (#1767)
- fix: name the required CSRF header and sign-in guide on session requests (#1802)

## 0.4.2

- fix: align logout timing and replay retention with shared defaults (#1799)

## 0.4.1

- fix: omit previously empty metadata arrays except response_types_supported (#1786)

## 0.4.0

- fix: finish sign-out when the provider omits its revocation endpoint (#1784)
- fix: return invalid_request instead of invalid_grant for refused exchange tokens (#1777)
- feat: offer ES256 and RS256 in development identity providers (#1762)
- fix: explain ID token issuer mismatches and future timestamps after verification (#1779)
- perf: skip C# token store revocation scans when no children exist (#1774)

## Compatibility notes

- Discovery documents previously returned empty arrays for some configured lists. They now omit empty arrays (RFC 8414 §3.2). The required `response_types_supported` list stays present even when empty for client compatibility (RFC 8414 §2).
- Token exchange now returns `invalid_request` instead of `invalid_grant` for rejected subject or actor tokens (RFC 8693 §2.2.2). Resource and audience failures still return `invalid_target`.

## 0.3.1

Discord sign-in failed from October 14, 2026, when [Discord began sending the callback issuer](https://docs.discord.com/developers/change-log).
Version 0.3.1 fixes sign-in by checking `iss=https://discord.com` and using S256 PKCE.
Restart any sign-in begun before upgrading.

- fix: return invalid_grant when a replay revokes a token before its read-back (#1721)
- fix: validate the Discord callback issuer and use S256 PKCE in all eight languages (#1718)

## 0.3.0

- feat(csharp): bind authorization codes to dpop_jkt (#1664)
- feat(csharp): add Microsoft sign-in (#1651)
- docs: link sign-up and stop pinning old releases (#1626)

## 0.2.3

- fix: agree on request and key fetch timeouts (#826)

## 0.2.2

- fix(server): refresh the Public Suffix List in every language (#1611)
- fix: refuse a request host that ends in a dot before application hooks (#1612)

## 0.2.1

- chore(deps): clear the C# and Java advisories (#1610)

## 0.2.0

- feat(identity): accept related passkey origins and *.localhost callbacks (#1547)
- fix(identity): spend the same PBKDF2 work on legacy and current password checks (#1540)
- feat(identity): expose subject-bound sign-in codes in Go, Rust and C# (#1546)
- fix(identity): hold invalid sign-in code checks to the failed sign-in floor (#1539)
- fix(identity): record an attempt when no sign-in code is active (#1541)
- fix(identity): bind sign-in codes to the account they were issued for (#1542)
- docs(csharp): link NuGet to tested guides (#1514)
- docs(csharp): test issuer routes and PKCE (#1493)

## 0.1.0

Initial .NET 10 packages for resource servers, clients, browser sessions,
authorization servers and identity. Includes ASP.NET Core integration, a
framework-neutral test kit and the udibo-oauth2 development tool.
