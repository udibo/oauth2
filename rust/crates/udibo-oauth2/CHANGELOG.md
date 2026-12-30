# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.15.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.14.0...udibo-oauth2-v0.15.0) - 2026-12-30

### Fixed

- [**breaking**] keep an empty granted scope apart from an absent one ([#1937](https://github.com/udibo/oauth2/pull/1937))

## [0.14.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.13.0...udibo-oauth2-v0.14.0) - 2026-12-29

### Fixed

- [**breaking**] wrap the complete device verification link ([#1924](https://github.com/udibo/oauth2/pull/1924))
- [**breaking**] keep server error messages private when expose is set ([#1923](https://github.com/udibo/oauth2/pull/1923))
- *(server)* refresh the bundled Public Suffix List ([#1920](https://github.com/udibo/oauth2/pull/1920))
- [**breaking**] check the callback issuer and token type in clients with fixed endpoints ([#1922](https://github.com/udibo/oauth2/pull/1922))

## [0.12.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.11.3...udibo-oauth2-v0.12.0) - 2026-12-27

### Added

- *(rust)* [**breaking**] support extensible BFF options with builders ([#1832](https://github.com/udibo/oauth2/pull/1832))

### Fixed

- [**breaking**] require PKCE or an authenticated OpenID Connect nonce for authorization codes ([#1854](https://github.com/udibo/oauth2/pull/1854))
- [**breaking**] require expiry by default for signed token exchange subjects ([#1855](https://github.com/udibo/oauth2/pull/1855))
- *(rust)* [**breaking**] wrap held session identifiers and generated key bytes ([#1865](https://github.com/udibo/oauth2/pull/1865))
- *(rust)* [**breaking**] preserve the refresh grant across narrower access requests ([#1845](https://github.com/udibo/oauth2/pull/1845))

## [0.11.3](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.11.2...udibo-oauth2-v0.11.3) - 2026-12-26

### Fixed

- retain permission check refusal metadata across seven clients ([#1767](https://github.com/udibo/oauth2/pull/1767))
- name the required CSRF header and sign-in guide on session requests ([#1802](https://github.com/udibo/oauth2/pull/1802))

## [0.11.2](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.11.1...udibo-oauth2-v0.11.2) - 2026-12-26

### Fixed

- align logout timing and replay retention with shared defaults ([#1799](https://github.com/udibo/oauth2/pull/1799))

## [0.11.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.11.0...udibo-oauth2-v0.11.1) - 2026-12-26

### Fixed

- omit previously empty metadata arrays except response_types_supported ([#1786](https://github.com/udibo/oauth2/pull/1786))

- Discovery documents previously returned empty arrays for some configured lists. They now omit empty arrays (RFC 8414 §3.2). The required `response_types_supported` list stays present even when empty for client compatibility (RFC 8414 §2).

## [0.11.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.10.1...udibo-oauth2-v0.11.0) - 2026-12-26

### Fixed

- finish sign-out when the provider omits its revocation endpoint ([#1784](https://github.com/udibo/oauth2/pull/1784))
- return invalid_request instead of invalid_grant for refused exchange tokens ([#1777](https://github.com/udibo/oauth2/pull/1777))

- Token exchange now returns `invalid_request` instead of `invalid_grant` for rejected subject or actor tokens (RFC 8693 §2.2.2). Resource and audience failures still return `invalid_target`.

## [0.10.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.10.0...udibo-oauth2-v0.10.1) - 2026-12-26

### Fixed

- return invalid_grant when a replay revokes a token before its read-back ([#1721](https://github.com/udibo/oauth2/pull/1721))

### Other

- verify Rust session refresh on a protected request ([#1751](https://github.com/udibo/oauth2/pull/1751))
- clarify the Rust agent skill for workers and sign-in ([#1713](https://github.com/udibo/oauth2/pull/1713))
- renew a released BFF session in all eight ports ([#1693](https://github.com/udibo/oauth2/pull/1693))
- describe the deployment order for encrypted BFF sessions ([#1695](https://github.com/udibo/oauth2/pull/1695))
- check Cargo guide pins and document a three-step route test ([#1678](https://github.com/udibo/oauth2/pull/1678))

## [0.10.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.9.0...udibo-oauth2-v0.10.0) - 2026-12-26

### Added

- *(rust)* bind authorization codes to dpop_jkt ([#1663](https://github.com/udibo/oauth2/pull/1663))

### Other

- use the published 0.9 series in Rust README examples ([#1662](https://github.com/udibo/oauth2/pull/1662))

## [0.9.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.8.1...udibo-oauth2-v0.9.0) - 2026-12-26

### Added

- *(rust)* add Microsoft sign-in ([#1641](https://github.com/udibo/oauth2/pull/1641))

### Other

- *(rust)* remove unused and repeated code ([#1635](https://github.com/udibo/oauth2/pull/1635))
- link sign-up and stop pinning old releases ([#1626](https://github.com/udibo/oauth2/pull/1626))
- stop releases that change nothing for users ([#1618](https://github.com/udibo/oauth2/pull/1618))

## [0.8.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.8.0...udibo-oauth2-v0.8.1) - 2026-12-24

### Fixed

- agree on request and key fetch timeouts ([#826](https://github.com/udibo/oauth2/pull/826))

## [0.8.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.7.0...udibo-oauth2-v0.8.0) - 2026-12-24

### Added

- opt-in introspection cache in Go, Rust, Python and Java ([#1614](https://github.com/udibo/oauth2/pull/1614))
- verify ML-DSA ID tokens in the Rust, Python, Java and Ruby clients ([#1613](https://github.com/udibo/oauth2/pull/1613))

### Fixed

- *(server)* refresh the Public Suffix List in every language ([#1611](https://github.com/udibo/oauth2/pull/1611))
- refuse a request host that ends in a dot before application hooks ([#1612](https://github.com/udibo/oauth2/pull/1612))

### Other

- *(rust)* install the released 0.7 crates from the readmes ([#1573](https://github.com/udibo/oauth2/pull/1573))

## [0.6.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.5.0...udibo-oauth2-v0.6.0) - 2026-12-12

If your BFF uses encrypted session cookies and you are
upgrading from before 0.6.0, drain the old workers before sending traffic
to the new pool. Keep the cookie name, key context and encryption keys
the same across the switch. Test a session renewal before resuming traffic.

### Added

- post-quantum ID tokens in cookie-session BFFs ([#1098](https://github.com/udibo/oauth2/pull/1098))

## [0.5.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.4.0...udibo-oauth2-v0.5.0) - 2026-12-10

### Fixed

- *(server)* [**breaking**] a loopback redirect URI matches only as written ([#1064](https://github.com/udibo/oauth2/pull/1064))

## [0.4.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.3.0...udibo-oauth2-v0.4.0) - 2026-12-10

### Fixed

- *(server)* [**breaking**] refuse DPoP-bound tokens presented as Bearer by default ([#1075](https://github.com/udibo/oauth2/pull/1075))

## [0.3.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.2.1...udibo-oauth2-v0.3.0) - 2026-12-10

### Added

- *(bff)* match back-channel logout on the OP subject and refuse replayed logout tokens ([#1074](https://github.com/udibo/oauth2/pull/1074))

## [0.2.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.2.0...udibo-oauth2-v0.2.1) - 2026-12-10

### Fixed

- *(client)* an expires_in of 0 means the token has expired ([#1053](https://github.com/udibo/oauth2/pull/1053))
- *(bff)* keep proxied Locations same-origin and responses private ([#1052](https://github.com/udibo/oauth2/pull/1052))

## [0.2.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.1.1...udibo-oauth2-v0.2.0) - 2026-12-10

### Added

- *(bff)* [**breaking**] verify back-channel logout tokens with the client's keys by default ([#954](https://github.com/udibo/oauth2/pull/954))

### Fixed

- *(client)* refuse token responses with misshapen members ([#1047](https://github.com/udibo/oauth2/pull/1047))
- *(client)* refuse an empty expected issuer ([#1048](https://github.com/udibo/oauth2/pull/1048))
- *(client)* read invalid_token only from the token's own challenge ([#1045](https://github.com/udibo/oauth2/pull/1045))
- *(url)* refuse a return_to naming the resolution host; client scenarios for fixed endpoints and device flow ([#959](https://github.com/udibo/oauth2/pull/959))
- *(client)* [**breaking**] verify ID token signatures in the Rust DirectClient and BFF ([#945](https://github.com/udibo/oauth2/pull/945))
- *(identity)* [**breaking**] verify external ID token signatures and align claim checks ([#923](https://github.com/udibo/oauth2/pull/923))
- *(testing)* [**breaking**] check that a revoke racing a rotation leaves the family revocable ([#875](https://github.com/udibo/oauth2/pull/875))
- *(jwks)* stop serving cached keys after 24 hours of failed refreshes ([#861](https://github.com/udibo/oauth2/pull/861))
- *(server)* keep scp out of JWT access tokens built with user claims ([#848](https://github.com/udibo/oauth2/pull/848))
- *(client)* keep no access token expiry for an expires_in that is not a positive number ([#840](https://github.com/udibo/oauth2/pull/840))
- harden BFF proxy paths, bound max_age=0 and limit passkey ceremonies ([#806](https://github.com/udibo/oauth2/pull/806))

### Other

- *(rust)* publish a Rust bump that never reached crates.io ([#1049](https://github.com/udibo/oauth2/pull/1049))
- *(release)* Rust crates [skip ci]

## [0.1.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.1.0...udibo-oauth2-v0.1.1) - 2026-12-08

### Fixed

- refuse dot segments in BFF proxy paths and evict the oldest pending sign-in ([#797](https://github.com/udibo/oauth2/pull/797))
