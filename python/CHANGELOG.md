# Changelog

All notable changes to `udibo-oauth2` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.1.0 (unreleased)

First release: the Python port of `@udibo/oauth2`, at parity with the
TypeScript, Rust and Go packages (tracking issue #692).

- Resource server: Bearer and DPoP access tokens, JWT and introspection
  readers, scope and permission checks, ASGI, FastAPI, Django and Flask
  adapters.
- Client: discovery, authorization code with PKCE, client credentials,
  refresh, DPoP, ID token verification, RP-initiated and back-channel logout.
- Authorization server: authorization code, refresh rotation, client
  credentials, device authorization, password (opt-in), token exchange, OIDC (ID tokens, UserInfo, end session),
  revocation, introspection, DPoP and signing-key rotation.
- Backend for frontend (`udibo.oauth2.bff`) and `BffClient`.
- Identity: password sign-in, email links, OTP and TOTP, passkeys, social
  providers, lockout and rate limits, and identity routes.
- Testing kit: memory services, a manual clock, and pytest contract suites
  for custom stores.
- The `udibo-oauth2` CLI.
- An agent skill, `udibo-oauth2-python`.
