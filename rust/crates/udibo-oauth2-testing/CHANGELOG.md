# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.16.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.16.0...udibo-oauth2-testing-v0.16.1) - 2027-01-01

### Other

- updated the following local packages: udibo-oauth2-identity, udibo-oauth2

## [0.16.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.15.0...udibo-oauth2-testing-v0.16.0) - 2027-01-01

### Other

- updated the following local packages: udibo-oauth2-identity, udibo-oauth2

## [0.15.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.14.0...udibo-oauth2-testing-v0.15.0) - 2026-12-30

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.14.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.13.0...udibo-oauth2-testing-v0.14.0) - 2026-12-29

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.13.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.12.1...udibo-oauth2-testing-v0.13.0) - 2026-12-27

### Other

- updated the following local packages: udibo-oauth2-identity, udibo-oauth2

## [0.12.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.12.0...udibo-oauth2-testing-v0.12.1) - 2026-12-27

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.12.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.11.3...udibo-oauth2-testing-v0.12.0) - 2026-12-27

### Fixed

- [**breaking**] require PKCE or an authenticated OpenID Connect nonce for authorization codes ([#1854](https://github.com/udibo/oauth2/pull/1854))
- [**breaking**] require expiry by default for signed token exchange subjects ([#1855](https://github.com/udibo/oauth2/pull/1855))
- *(rust)* [**breaking**] wrap held session identifiers and generated key bytes ([#1865](https://github.com/udibo/oauth2/pull/1865))
- *(rust)* [**breaking**] preserve the refresh grant across narrower access requests ([#1845](https://github.com/udibo/oauth2/pull/1845))

## [0.11.3](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.11.2...udibo-oauth2-testing-v0.11.3) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.11.2](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.11.1...udibo-oauth2-testing-v0.11.2) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.11.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.11.0...udibo-oauth2-testing-v0.11.1) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.11.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.10.1...udibo-oauth2-testing-v0.11.0) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.10.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.10.0...udibo-oauth2-testing-v0.10.1) - 2026-12-26

### Fixed

- return invalid_grant when a replay revokes a token before its read-back ([#1721](https://github.com/udibo/oauth2/pull/1721))

### Other

- check Cargo guide pins and document a three-step route test ([#1678](https://github.com/udibo/oauth2/pull/1678))

## [0.10.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.9.0...udibo-oauth2-testing-v0.10.0) - 2026-12-26

### Added

- *(rust)* bind authorization codes to dpop_jkt ([#1663](https://github.com/udibo/oauth2/pull/1663))

### Other

- use the published 0.9 series in Rust README examples ([#1662](https://github.com/udibo/oauth2/pull/1662))

## [0.9.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.8.1...udibo-oauth2-testing-v0.9.0) - 2026-12-26

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.8.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.8.0...udibo-oauth2-testing-v0.8.1) - 2026-12-24

### Fixed

- agree on request and key fetch timeouts ([#826](https://github.com/udibo/oauth2/pull/826))

## [0.8.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.7.0...udibo-oauth2-testing-v0.8.0) - 2026-12-24

### Fixed

- refuse a request host that ends in a dot before application hooks ([#1612](https://github.com/udibo/oauth2/pull/1612))

### Other

- *(rust)* install the released 0.7 crates from the readmes ([#1573](https://github.com/udibo/oauth2/pull/1573))

## [0.7.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.6.3...udibo-oauth2-testing-v0.7.0) - 2026-12-19

### Added

- *(identity)* accept related passkey origins and *.localhost callbacks ([#1547](https://github.com/udibo/oauth2/pull/1547))

## [0.6.3](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.6.2...udibo-oauth2-testing-v0.6.3) - 2026-12-18

### Other

- updated the following local packages: udibo-oauth2-identity, udibo-oauth2

## [0.6.2](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.6.1...udibo-oauth2-testing-v0.6.2) - 2026-12-18

### Other

- updated the following local packages: udibo-oauth2-identity, udibo-oauth2

## [0.6.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.6.0...udibo-oauth2-testing-v0.6.1) - 2026-12-18

### Other

- updated the following local packages: udibo-oauth2-identity, udibo-oauth2

## [0.6.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.5.0...udibo-oauth2-testing-v0.6.0) - 2026-12-12

### Added

- post-quantum ID tokens in cookie-session BFFs ([#1098](https://github.com/udibo/oauth2/pull/1098))

## [0.5.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.4.0...udibo-oauth2-testing-v0.5.0) - 2026-12-10

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.4.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.3.0...udibo-oauth2-testing-v0.4.0) - 2026-12-10

### Other

- updated the following local packages: udibo-oauth2, udibo-oauth2-identity

## [0.3.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.2.1...udibo-oauth2-testing-v0.3.0) - 2026-12-10

### Added

- *(bff)* match back-channel logout on the OP subject and refuse replayed logout tokens ([#1074](https://github.com/udibo/oauth2/pull/1074))

## [0.2.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.2.0...udibo-oauth2-testing-v0.2.1) - 2026-12-10

### Fixed

- *(bff)* keep proxied Locations same-origin and responses private ([#1052](https://github.com/udibo/oauth2/pull/1052))

## [0.2.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.1.1...udibo-oauth2-testing-v0.2.0) - 2026-12-10

### Added

- *(bff)* [**breaking**] verify back-channel logout tokens with the client's keys by default ([#954](https://github.com/udibo/oauth2/pull/954))

### Fixed

- *(identity)* refuse passkey encodings two parsers could read differently ([#985](https://github.com/udibo/oauth2/pull/985))
- *(identity)* [**breaking**] passkey ceremony vectors and one relying-party origin rule across languages ([#974](https://github.com/udibo/oauth2/pull/974))
- *(client)* [**breaking**] verify ID token signatures in the Rust DirectClient and BFF ([#945](https://github.com/udibo/oauth2/pull/945))
- *(identity)* [**breaking**] verify external ID token signatures and align claim checks ([#923](https://github.com/udibo/oauth2/pull/923))
- *(testing)* [**breaking**] check that a revoke racing a rotation leaves the family revocable ([#875](https://github.com/udibo/oauth2/pull/875))
- harden BFF proxy paths, bound max_age=0 and limit passkey ceremonies ([#806](https://github.com/udibo/oauth2/pull/806))

### Other

- *(rust)* publish a Rust bump that never reached crates.io ([#1049](https://github.com/udibo/oauth2/pull/1049))
- *(identity)* move duplicate lockout, rate-limit, MFA, passkey and OIDC tests to the shared suite ([#989](https://github.com/udibo/oauth2/pull/989))
- *(release)* Rust crates [skip ci]

## [0.1.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.1.0...udibo-oauth2-testing-v0.1.1) - 2026-12-08

### Fixed

- refuse dot segments in BFF proxy paths and evict the oldest pending sign-in ([#797](https://github.com/udibo/oauth2/pull/797))
