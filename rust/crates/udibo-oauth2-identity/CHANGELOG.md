# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-identity-v0.0.0...udibo-oauth2-identity-v0.1.0) - 2026-12-08

### Added

- *(rust)* [**breaking**] store traits return ServiceError ([#500](https://github.com/udibo/oauth2/pull/500))
- *(rust)* [**breaking**] name the three states of recorded max_age and user handles ([#497](https://github.com/udibo/oauth2/pull/497))
- *(rust)* [**breaking**] drop the Like suffix from identity traits ([#496](https://github.com/udibo/oauth2/pull/496))
- *(rust)* build the crypto provider with aws-lc-rs and RustCrypto backends ([#339](https://github.com/udibo/oauth2/pull/339))

### Fixed

- refuse non-canonical base64url in signed tokens in every language ([#789](https://github.com/udibo/oauth2/pull/789))
- *(identity)* [**breaking**] hold the external sign-in PKCE verifier as a SecretString ([#660](https://github.com/udibo/oauth2/pull/660))
- harden BFF login, dev IdP and client checks from the Rust security review ([#654](https://github.com/udibo/oauth2/pull/654))
- *(identity)* throttle code guessing by default and hold request flows to the floor ([#652](https://github.com/udibo/oauth2/pull/652))
- *(identity)* [**breaking**] harden passkey ceremonies in both languages ([#639](https://github.com/udibo/oauth2/pull/639))
- *(client)* refuse ID tokens with the wrong iss, aud or an expired exp ([#515](https://github.com/udibo/oauth2/pull/515))

### Other

- *(rust)* depend on udibo-http-error from crates.io ([#792](https://github.com/udibo/oauth2/pull/792))
- write the text and number rules into spec/text.yaml ([#655](https://github.com/udibo/oauth2/pull/655))
- *(rust)* fuzz the parsers that read untrusted input ([#650](https://github.com/udibo/oauth2/pull/650))
- *(rust)* guides for login, MFA, passkeys, passwordless, external sign-in and password migration ([#646](https://github.com/udibo/oauth2/pull/646))
- *(rust)* runnable examples on every crate's docs.rs front page ([#643](https://github.com/udibo/oauth2/pull/643))
- *(rust)* add Rust guides and rewrite the crate READMEs ([#630](https://github.com/udibo/oauth2/pull/630))
- *(rust)* close the identity and passkey review gaps ([#459](https://github.com/udibo/oauth2/pull/459))
- *(rust)* add bcrypt, argon2 and scrypt legacy password verifiers ([#451](https://github.com/udibo/oauth2/pull/451))
- *(rust)* port external identity providers ([#450](https://github.com/udibo/oauth2/pull/450))
- *(rust)* port passkeys with an own WebAuthn verifier ([#449](https://github.com/udibo/oauth2/pull/449))
- *(rust)* port MFA with TOTP and recovery codes ([#448](https://github.com/udibo/oauth2/pull/448))
- *(rust)* port IdentityService with captcha, breach checks and the user store ([#447](https://github.com/udibo/oauth2/pull/447))
- *(rust)* port identity token flows, rate limits, email codes and lockout ([#444](https://github.com/udibo/oauth2/pull/444))
- *(rust)* port identity foundations to udibo-oauth2-identity ([#442](https://github.com/udibo/oauth2/pull/442))
- *(rust)* set up the Cargo workspace, CI and release gates ([#329](https://github.com/udibo/oauth2/pull/329))
