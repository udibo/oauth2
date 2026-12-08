# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.0.0...udibo-oauth2-testing-v0.1.0) - 2026-12-08

### Added

- [**breaking**] wrap tokens, codes and secrets in a Secret type ([#775](https://github.com/udibo/oauth2/pull/775))
- *(testing)* run code exchange, device code exchange and rotation contracts across independent handles ([#641](https://github.com/udibo/oauth2/pull/641))
- *(server)* carry an RFC 8693 actor from the code to the access token ([#640](https://github.com/udibo/oauth2/pull/640))
- *(server)* build the ID token before the store commits the token ([#635](https://github.com/udibo/oauth2/pull/635))
- *(rust)* add FakeTenant and the tenant contract suite ([#622](https://github.com/udibo/oauth2/pull/622))
- *(rust)* add ManualClock and MemoryAuthorizationServer test helpers ([#595](https://github.com/udibo/oauth2/pull/595))
- *(rust)* [**breaking**] one concrete immutable Scope type ([#523](https://github.com/udibo/oauth2/pull/523))
- *(rust)* [**breaking**] hooks, policies and resolvers return ServiceError ([#514](https://github.com/udibo/oauth2/pull/514))
- *(rust)* never relay an error the library's client raised ([#508](https://github.com/udibo/oauth2/pull/508))
- *(rust)* [**breaking**] store traits return ServiceError ([#500](https://github.com/udibo/oauth2/pull/500))
- *(rust)* [**breaking**] make grant types a GrantType enum ([#498](https://github.com/udibo/oauth2/pull/498))
- *(rust)* [**breaking**] name the three states of recorded max_age and user handles ([#497](https://github.com/udibo/oauth2/pull/497))
- *(rust)* [**breaking**] drop the Like suffix from identity traits ([#496](https://github.com/udibo/oauth2/pull/496))
- *(rust)* render OAuth errors as problem details ([#479](https://github.com/udibo/oauth2/pull/479))
- *(typescript)* check that a discovery follower's cancellation keeps the shared load ([#453](https://github.com/udibo/oauth2/pull/453))
- *(typescript)* add the discovery cache contract suite ([#409](https://github.com/udibo/oauth2/pull/409))
- *(rust)* add the store traits, in-memory stores and contract kit ([#362](https://github.com/udibo/oauth2/pull/362))

### Fixed

- *(server)* refuse introspection by a public client ([#653](https://github.com/udibo/oauth2/pull/653))
- *(identity)* [**breaking**] harden passkey ceremonies in both languages ([#639](https://github.com/udibo/oauth2/pull/639))
- *(bff)* default the session cookie to SameSite=Lax ([#522](https://github.com/udibo/oauth2/pull/522))
- *(bff)* answer callback errors with a fixed description ([#517](https://github.com/udibo/oauth2/pull/517))
- *(client)* refuse ID tokens with the wrong iss, aud or an expired exp ([#515](https://github.com/udibo/oauth2/pull/515))
- *(bff)* answer POST logout with 303 and Rust BFF errors with Problem Details ([#510](https://github.com/udibo/oauth2/pull/510))
- *(typescript)* check every field replacePending stores ([#445](https://github.com/udibo/oauth2/pull/445))

### Other

- *(rust)* depend on udibo-http-error from crates.io ([#792](https://github.com/udibo/oauth2/pull/792))
- *(rust)* runnable examples on every crate's docs.rs front page ([#643](https://github.com/udibo/oauth2/pull/643))
- *(rust)* add Rust guides and rewrite the crate READMEs ([#630](https://github.com/udibo/oauth2/pull/630))
- *(rust)* port FakeTenant's own tests ([#623](https://github.com/udibo/oauth2/pull/623))
- *(rust)* check export map paths and wire shared spec and vector files ([#591](https://github.com/udibo/oauth2/pull/591))
- *(rust)* mount the BFF on axum ([#469](https://github.com/udibo/oauth2/pull/469))
- *(rust)* test that a dropped BFF request keeps the rotated tokens ([#458](https://github.com/udibo/oauth2/pull/458))
- *(rust)* add the BFF core, proxy steps and protect ([#455](https://github.com/udibo/oauth2/pull/455))
- *(rust)* add BFF auth-request storages and the cookie jar ([#454](https://github.com/udibo/oauth2/pull/454))
- *(rust)* add BFF session stores and the session contract kits ([#452](https://github.com/udibo/oauth2/pull/452))
- *(rust)* port external identity providers ([#450](https://github.com/udibo/oauth2/pull/450))
- *(rust)* port passkeys with an own WebAuthn verifier ([#449](https://github.com/udibo/oauth2/pull/449))
- *(rust)* port MFA with TOTP and recovery codes ([#448](https://github.com/udibo/oauth2/pull/448))
- *(rust)* port IdentityService with captcha, breach checks and the user store ([#447](https://github.com/udibo/oauth2/pull/447))
- *(rust)* port identity token flows, rate limits, email codes and lockout ([#444](https://github.com/udibo/oauth2/pull/444))
- *(rust)* port the token exchange grant ([#441](https://github.com/udibo/oauth2/pull/441))
- *(rust)* run the auth request storage contract through independent handles ([#440](https://github.com/udibo/oauth2/pull/440))
- *(rust)* port the device authorization grant and endpoint ([#438](https://github.com/udibo/oauth2/pull/438))
- *(rust)* port the password grant ([#435](https://github.com/udibo/oauth2/pull/435))
- *(rust)* OpenID Connect RP-Initiated Logout ([#418](https://github.com/udibo/oauth2/pull/418))
- *(rust)* ID tokens at the token endpoint and UserInfo ([#417](https://github.com/udibo/oauth2/pull/417))
- *(rust)* advertise metadata per spec and serve OIDC discovery and JWKS ([#413](https://github.com/udibo/oauth2/pull/413))
- *(rust)* pin failed_other in the code exchange table test ([#411](https://github.com/udibo/oauth2/pull/411))
- *(rust)* serve the authorization endpoint ([#410](https://github.com/udibo/oauth2/pull/410))
- *(rust)* test unexpected store errors in the code grant ([#406](https://github.com/udibo/oauth2/pull/406))
- *(rust)* replay codes through the grant in the code-exchange suite ([#405](https://github.com/udibo/oauth2/pull/405))
- *(rust)* add the authorization code grant ([#403](https://github.com/udibo/oauth2/pull/403))
- *(rust)* carry the refresh token through code exchanges ([#402](https://github.com/udibo/oauth2/pull/402))
- *(rust)* answer code exchanges with CodeExchange, keyed on the presented code ([#401](https://github.com/udibo/oauth2/pull/401))
- *(rust)* port the refresh grant's token-rotation race cases ([#398](https://github.com/udibo/oauth2/pull/398))
- *(rust)* make the user id the only subject ([#396](https://github.com/udibo/oauth2/pull/396))
- *(rust)* add the refresh token grant with rotation and reuse detection ([#394](https://github.com/udibo/oauth2/pull/394))
- *(rust)* register built-in grants through typed builder slots ([#392](https://github.com/udibo/oauth2/pull/392))
- *(rust)* add the client's DPoP proofs, events and storage ([#391](https://github.com/udibo/oauth2/pull/391))
- *(rust)* accept DPoP proofs at the authorization server's token endpoint ([#389](https://github.com/udibo/oauth2/pull/389))
- *(rust)* add the client credentials grant and shared token issuing ([#386](https://github.com/udibo/oauth2/pull/386))
- *(rust)* add the shared DPoP proof verifier and replay store ([#387](https://github.com/udibo/oauth2/pull/387))
- *(rust)* add the authorization server's introspection endpoint ([#384](https://github.com/udibo/oauth2/pull/384))
- *(rust)* add the authorization server's token, revocation and metadata endpoints ([#382](https://github.com/udibo/oauth2/pull/382))
- *(rust)* add the resource server core, request resolver and token-reader suite ([#373](https://github.com/udibo/oauth2/pull/373))
- *(rust)* add the code exchange, device code exchange and token rotation contract suites ([#370](https://github.com/udibo/oauth2/pull/370))
- *(rust)* add the token store, policy and generator traits with their contract suites ([#369](https://github.com/udibo/oauth2/pull/369))
- *(typescript)* [**breaking**] tagged scope decisions, device keys and one argument type per store method ([#367](https://github.com/udibo/oauth2/pull/367))
- *(rust)* set up the Cargo workspace, CI and release gates ([#329](https://github.com/udibo/oauth2/pull/329))
