# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.16.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.16.0...udibo-oauth2-identity-v0.16.1) - 2027-01-01

### Fixed

- *(identity)* keep access tokens out of failed profile errors ([#1971](https://github.com/udibo/oauth2/pull/1971))

## [0.16.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.15.0...udibo-oauth2-identity-v0.16.0) - 2027-01-01

### Added

- choose how sign-in connectors send the client secret in every port ([#1968](https://github.com/udibo/oauth2/pull/1968))

## [0.15.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.14.0...udibo-oauth2-identity-v0.15.0) - 2026-12-30

### Other

- updated the following local packages: udibo-oauth2

## [0.14.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.13.0...udibo-oauth2-identity-v0.14.0) - 2026-12-29

### Other

- updated the following local packages: udibo-oauth2

## [0.13.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.12.1...udibo-oauth2-identity-v0.13.0) - 2026-12-27

### Added

- *(identity)* stage Argon2id and PBKDF2 password migration in Rust ([#1893](https://github.com/udibo/oauth2/pull/1893))

## [0.12.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.12.0...udibo-oauth2-identity-v0.12.1) - 2026-12-27

### Other

- updated the following local packages: udibo-oauth2

## [0.12.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.11.3...udibo-oauth2-identity-v0.12.0) - 2026-12-27

### Fixed

- *(rust)* [**breaking**] wrap held session identifiers and generated key bytes ([#1865](https://github.com/udibo/oauth2/pull/1865))

### Other

- show the released Discord presets and explain the October 14 sign-in failure ([#1829](https://github.com/udibo/oauth2/pull/1829))
- exercise current sign-in provider responses ([#1828](https://github.com/udibo/oauth2/pull/1828))

## [0.11.3](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.11.2...udibo-oauth2-identity-v0.11.3) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2

## [0.11.2](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.11.1...udibo-oauth2-identity-v0.11.2) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2

## [0.11.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.11.0...udibo-oauth2-identity-v0.11.1) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2

## [0.11.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.10.1...udibo-oauth2-identity-v0.11.0) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2

## [0.10.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.10.0...udibo-oauth2-identity-v0.10.1) - 2026-12-26

Discord sign-in failed from October 14, 2026, when [Discord began sending the callback issuer](https://docs.discord.com/developers/change-log).
Version 0.10.1 fixes sign-in by checking `iss=https://discord.com` and using S256 PKCE.
Restart any sign-in begun before upgrading.

### Fixed

- identify GitHub REST requests in Rust and PHP without transport defaults ([#1761](https://github.com/udibo/oauth2/pull/1761))
- validate the Discord callback issuer and use S256 PKCE in all eight languages ([#1718](https://github.com/udibo/oauth2/pull/1718))

### Other

- document Microsoft sign-in across ports and check account linking ([#1683](https://github.com/udibo/oauth2/pull/1683))
- check Cargo guide pins and document a three-step route test ([#1678](https://github.com/udibo/oauth2/pull/1678))

## [0.10.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.9.0...udibo-oauth2-identity-v0.10.0) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2

## [0.9.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.8.1...udibo-oauth2-identity-v0.9.0) - 2026-12-26

### Added

- *(rust)* add Microsoft sign-in ([#1641](https://github.com/udibo/oauth2/pull/1641))

### Other

- *(rust)* remove unused and repeated code ([#1635](https://github.com/udibo/oauth2/pull/1635))
- drop duplicate and junk tests in every language ([#1632](https://github.com/udibo/oauth2/pull/1632))
- link sign-up and stop pinning old releases ([#1626](https://github.com/udibo/oauth2/pull/1626))
- stop releases that change nothing for users ([#1618](https://github.com/udibo/oauth2/pull/1618))

## [0.8.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.8.0...udibo-oauth2-identity-v0.8.1) - 2026-12-24

### Other

- updated the following local packages: udibo-oauth2

## [0.8.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.7.0...udibo-oauth2-identity-v0.8.0) - 2026-12-24

### Other

- updated the following local packages: udibo-oauth2

## [0.7.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.6.3...udibo-oauth2-identity-v0.7.0) - 2026-12-19

### Added

- *(identity)* accept related passkey origins and *.localhost callbacks ([#1547](https://github.com/udibo/oauth2/pull/1547))

## [0.6.3](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.6.2...udibo-oauth2-identity-v0.6.3) - 2026-12-18

### Fixed

- *(identity)* hold invalid sign-in code checks to the failed sign-in floor ([#1539](https://github.com/udibo/oauth2/pull/1539))

## [0.6.2](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.6.1...udibo-oauth2-identity-v0.6.2) - 2026-12-18

### Fixed

- *(identity)* record an attempt when no sign-in code is active ([#1541](https://github.com/udibo/oauth2/pull/1541))

## [0.6.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.6.0...udibo-oauth2-identity-v0.6.1) - 2026-12-18

### Fixed

- *(identity)* bind sign-in codes to the account they were issued for ([#1542](https://github.com/udibo/oauth2/pull/1542))

### Other

- *(rust)* link API docs to tested guides ([#1520](https://github.com/udibo/oauth2/pull/1520))
- *(rust)* link each crate to its guide ([#1501](https://github.com/udibo/oauth2/pull/1501))

## [0.6.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.5.0...udibo-oauth2-identity-v0.6.0) - 2026-12-12

### Other

- updated the following local packages: udibo-oauth2

## [0.5.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.4.0...udibo-oauth2-identity-v0.5.0) - 2026-12-10

### Other

- updated the following local packages: udibo-oauth2

## [0.4.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.3.0...udibo-oauth2-identity-v0.4.0) - 2026-12-10

### Other

- updated the following local packages: udibo-oauth2

## [0.3.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.2.1...udibo-oauth2-identity-v0.3.0) - 2026-12-10

### Other

- updated the following local packages: udibo-oauth2

## [0.2.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.2.0...udibo-oauth2-identity-v0.2.1) - 2026-12-10

### Other

- updated the following local packages: udibo-oauth2

## [0.2.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.1.1...udibo-oauth2-identity-v0.2.0) - 2026-12-10

### Fixed

- *(client)* refuse token responses with misshapen members ([#1047](https://github.com/udibo/oauth2/pull/1047))
- *(identity)* refuse passkey encodings two parsers could read differently ([#985](https://github.com/udibo/oauth2/pull/985))
- *(identity)* [**breaking**] passkey ceremony vectors and one relying-party origin rule across languages ([#974](https://github.com/udibo/oauth2/pull/974))
- *(identity)* [**breaking**] fixed-host provider scenarios and one callback URI rule across languages ([#969](https://github.com/udibo/oauth2/pull/969))
- *(identity)* [**breaking**] align the generic OAuth 2.0 connector across languages ([#964](https://github.com/udibo/oauth2/pull/964))
- *(client)* [**breaking**] verify ID token signatures in the Rust DirectClient and BFF ([#945](https://github.com/udibo/oauth2/pull/945))
- *(identity)* align external ID token, JWKS and UserInfo checks ([#934](https://github.com/udibo/oauth2/pull/934))
- *(identity)* [**breaking**] verify external ID token signatures and align claim checks ([#923](https://github.com/udibo/oauth2/pull/923))
- *(identity)* an empty sign-in identifier names no account ([#892](https://github.com/udibo/oauth2/pull/892))
- *(identity)* verify passlib PBKDF2 hashes on import ([#852](https://github.com/udibo/oauth2/pull/852))
- *(identity)* accept current Django PBKDF2 iteration counts in imported hashes ([#836](https://github.com/udibo/oauth2/pull/836))

### Other

- *(rust)* publish a Rust bump that never reached crates.io ([#1049](https://github.com/udibo/oauth2/pull/1049))
- *(identity)* move duplicate sign-up and sign-in tests to the shared suite ([#993](https://github.com/udibo/oauth2/pull/993))
- *(identity)* move duplicate sign-in link, sign-in code and mail tests to the shared suite ([#992](https://github.com/udibo/oauth2/pull/992))
- *(identity)* move duplicate external provider tests to the shared suite ([#991](https://github.com/udibo/oauth2/pull/991))
- *(identity)* move duplicate lockout, rate-limit, MFA, passkey and OIDC tests to the shared suite ([#989](https://github.com/udibo/oauth2/pull/989))
- spec identity errors and add fail-closed identity scenarios ([#873](https://github.com/udibo/oauth2/pull/873))
- *(release)* Rust crates [skip ci]

## [0.1.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.1.0...udibo-oauth2-identity-v0.1.1) - 2026-12-08

### Fixed

- throttle mail flows by default and close the remaining round-1 review findings ([#799](https://github.com/udibo/oauth2/pull/799))
