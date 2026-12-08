# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-axum-v0.0.0...udibo-oauth2-axum-v0.1.0) - 2026-12-08

### Added

- *(rust)* [**breaking**] one concrete immutable Scope type ([#523](https://github.com/udibo/oauth2/pull/523))
- *(rust)* [**breaking**] hooks, policies and resolvers return ServiceError ([#514](https://github.com/udibo/oauth2/pull/514))
- *(rust)* [**breaking**] store traits return ServiceError ([#500](https://github.com/udibo/oauth2/pull/500))
- *(rust)* [**breaking**] make grant types a GrantType enum ([#498](https://github.com/udibo/oauth2/pull/498))
- *(rust)* render OAuth errors as problem details ([#479](https://github.com/udibo/oauth2/pull/479))
- *(rust)* build the crypto provider with aws-lc-rs and RustCrypto backends ([#339](https://github.com/udibo/oauth2/pull/339))

### Fixed

- *(bff)* answer POST logout with 303 and Rust BFF errors with Problem Details ([#510](https://github.com/udibo/oauth2/pull/510))

### Other

- *(rust)* depend on udibo-http-error from crates.io ([#792](https://github.com/udibo/oauth2/pull/792))
- *(rust)* runnable examples on every crate's docs.rs front page ([#643](https://github.com/udibo/oauth2/pull/643))
- *(rust)* add Rust guides and rewrite the crate READMEs ([#630](https://github.com/udibo/oauth2/pull/630))
- *(rust)* add axum routes for the identity password flows ([#476](https://github.com/udibo/oauth2/pull/476))
- *(rust)* mount the BFF on axum ([#469](https://github.com/udibo/oauth2/pull/469))
- *(rust)* add the axum resource-server layers and extractor ([#463](https://github.com/udibo/oauth2/pull/463))
- *(rust)* add the axum routes for the authorization server ([#462](https://github.com/udibo/oauth2/pull/462))
- *(rust)* set up the Cargo workspace, CI and release gates ([#329](https://github.com/udibo/oauth2/pull/329))
