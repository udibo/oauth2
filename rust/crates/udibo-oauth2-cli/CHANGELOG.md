# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-cli-v0.0.0...udibo-oauth2-cli-v0.1.0) - 2026-12-08

### Added

- *(rust)* oidc idp dev command ([#605](https://github.com/udibo/oauth2/pull/605))
- *(rust)* oidc keygen and rotate commands ([#599](https://github.com/udibo/oauth2/pull/599))
- *(rust)* build the crypto provider with aws-lc-rs and RustCrypto backends ([#339](https://github.com/udibo/oauth2/pull/339))

### Fixed

- *(idp)* redirect after logout only for a client the request names ([#779](https://github.com/udibo/oauth2/pull/779))
- *(idp)* approve prompt=consent when idp dev grants consent automatically ([#776](https://github.com/udibo/oauth2/pull/776))
- harden BFF login, dev IdP and client checks from the Rust security review ([#654](https://github.com/udibo/oauth2/pull/654))

### Other

- *(rust)* depend on udibo-http-error from crates.io ([#792](https://github.com/udibo/oauth2/pull/792))
- *(rust)* add Rust guides and rewrite the crate READMEs ([#630](https://github.com/udibo/oauth2/pull/630))
- *(rust)* add BFF auth-request storages and the cookie jar ([#454](https://github.com/udibo/oauth2/pull/454))
- *(rust)* set up the Cargo workspace, CI and release gates ([#329](https://github.com/udibo/oauth2/pull/329))
