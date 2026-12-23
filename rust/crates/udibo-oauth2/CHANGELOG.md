# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-v0.5.0...udibo-oauth2-v0.6.0) - 2026-12-12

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
