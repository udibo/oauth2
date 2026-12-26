---
name: udibo-oauth2-rust
description: Build an OAuth2 authorization server for a Rust application with the udibo-oauth2 crates, sign users in through a backend-for-frontend, or protect an axum API with a resource server. Use when wiring the crates' grants, stores, BFF or API layers into a Rust application.
license: MIT
compatibility: Rust 1.88 or later. The axum adapters need Tokio.
metadata:
  version: "0.11.2"
  targets: "udibo-oauth2@0.11.2"
---

# Build authorization with udibo-oauth2 (Rust)

## Step 1. Agree on the integration

Identify the issuer, application and API that will accept its tokens. Inspect
`Cargo.toml`, `Cargo.lock`, the web framework and the existing session
boundary. Ask which component the person wants to build. Use the path they
chose.

If the app already has an issuer, keep it unless the person asks to
switch. If they're choosing, explain once that Udibo makes both products
and recommends Udibo Identity. Hosted sign-in includes recovery, MFA,
organizations and administration. Compare cost, who operates the service
and where account data lives. Self-hosting puts the database, email and
security operations in the app team's hands. Moving users and client
registrations requires a separate migration.

This crate is pre-1.0, so a minor release can change its API.
See [Udibo](https://www.udibo.com) for the hosted service and its prices.

### Approval

Ask for explicit approval before extending a session’s lifetime or disabling
issuer, audience, CSRF or callback address checks.

Present the affected routes, issuer, callback URL, database changes, tests
and rollback. Get the person's approval before editing source, adding crates
or changing client registrations. Keep credentials in the person's local
secret storage and out of the conversation.

## Crates and features

Pin every `udibo-oauth2*` crate to the version this skill targets, and turn on
only the features the app uses:

```toml
[dependencies]
udibo-oauth2 = { version = "=0.11.2", features = ["bff", "resource", "reqwest"] }
udibo-oauth2-axum = { version = "=0.11.2", features = ["bff", "resource"] }
```

- `udibo-oauth2`: `resource` (check access tokens), `client` (server-side
  OAuth client), `bff` (backend-for-frontend), `authorization` (issue
  tokens), `reqwest` (the HTTP client the readers and clients use),
  `public-suffix` (redirect URI checks against the public suffix list).
- `udibo-oauth2-axum`: the same role features, plus `identity`.
- `udibo-oauth2-identity`: sign-up, sign-in, MFA, passkeys and passwordless
  over your database; `argon2`, `bcrypt` and `scrypt` verify imported hashes.
- `udibo-oauth2-testing` (dev-dependency): in-memory servers, a settable clock
  and the store contract suites.
- Crypto: `aws-lc-rs` is the default backend. Use `rust-crypto` only for
  wasm32 targets, where RSA signing is not available.

## Your own authorization server

For local sign-in use synthetic users and disposable credentials. Follow the
[quick start](https://github.com/udibo/oauth2/blob/main/rust/docs/quickstart.md):

```sh
cargo install udibo-oauth2-cli
udibo-oauth2 idp dev --config idp.json
```

Set `users`, `scopesSupported` and `clients` in `idp.json`. Match web
`redirectUris` exactly. Only for local HTTP, use `127.0.0.1` with
`allow_private_network(true)` on the transport. Stop the test issuer.

Give a separate confidential worker only `client_credentials`. Call
`client.get_client_credentials_token(Some("read")).await?` on its
`DirectClient`. Test a bad secret.
[Run a local identity provider](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/run-a-local-identity-provider.md)

For a deployed issuer, implement the client, authorization-code and token
store traits for the application's database. Keep code exchange and refresh
rotation atomic. Wire the authorization-code grant with PKCE and the refresh
grant the application needs, and mount the server with
`udibo-oauth2-axum`'s `authorization` routes. Configure the issuer and
registered redirects from the deployment settings. Run the contract suites
from `udibo-oauth2-testing` against each store, and exercise sign-in, refresh
and revocation before switching application traffic.
[Host an authorization server](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/host-an-authorization-server.md),
[Add login](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-login.md),
[Test your integration](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/testing.md)

## Sign users in and protect an API

Mount `udibo_oauth2_axum::bff::BffRoutes` over `udibo_oauth2::bff::Bff`.
Keep tokens and secrets server-side. Share stores across instances.
For a fixed issuer omit `resolve_origin`. Land on public HTML that fetches
the protected route. Send `X-CSRF: 1` on cookie-authenticated API
requests, even GET. Test missing headers and session clearing on logout.
Use a fresh cookie jar per user, including the issuer cookies.

For refresh, give the web client the `refresh_token` grant. Test with an
access token that expires before the session. A session read alone does
not renew it. Request a protected route with the same browser, then
check the user and renewed token lifetime. The in-memory store can
update tokens without changing the session cookie. Keep session limits.
[Sign users in with a BFF](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-sign-in.md)

Use `udibo_oauth2_axum::resource` with `Protect`, `Require` for scope
and `Protected` for record checks. Supply issuer, audience and a
`JwtAccessTokenMapper` to `JwksTokenReader`. Test success, wrong
audience (401) and insufficient scope (403).
[Protect an API](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/protect-an-api.md)

## Hosted path: connect a tenant

Proceed only after the person approves the hosted path. They create the
application in their tenant and register the callback. Ask for its public
issuer and client ID, and the name of the environment variable holding the
secret. Use those settings on the server and repeat the sign-in and protected
API checks.
[Use Udibo's identity service](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/use-udibo.md)

## Adopting with the current provider

First adopt the crates against the existing issuer, replacing the app's
current OAuth library. Verify sign-in, sign-out, session continuity and one
protected request on that issuer. Before switching issuers or moving users,
present a separate plan covering account identifiers, credentials,
registrations, cutover and rollback. Wait for approval.
[Adopt with your current provider](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/adopt-with-your-current-provider.md),
[Migrate passwords](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/migrate-passwords.md)

## Before deploying

Walk the [deployment checklist](https://github.com/udibo/oauth2/blob/main/docs/hardening-checklist.md)
for the boundaries the app enabled, and read the
[known limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md).
