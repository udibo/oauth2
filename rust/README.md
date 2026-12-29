# Udibo OAuth2 for Rust

[![Rust CI](https://github.com/udibo/oauth2/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/udibo/oauth2/actions/workflows/rust.yml?query=branch%3Amain) [![Coverage](https://codecov.io/gh/udibo/oauth2/branch/main/graph/badge.svg?flag=rust)](https://app.codecov.io/gh/udibo/oauth2?flags%5B0%5D=rust)

OAuth 2.0 and OpenID Connect for Rust applications: protect an API with
access tokens, sign users in to a browser app through a backend-for-frontend,
or host your own authorization server, with axum adapters and test helpers.
It is the Rust port of [`@udibo/oauth2`](../typescript/README.md), with the
same protocol behavior, proven by the shared
[conformance suite](../conformance/).

The crates also connect your app to Udibo's managed identity service, which
runs sign-in for you and requires a Udibo account; see
[udibo.com](https://www.udibo.com/). Everything else, including the examples,
runs without one.

The crates are published on [crates.io](https://crates.io/crates/udibo-oauth2)
and documented on [docs.rs](https://docs.rs/udibo-oauth2). They are still 0.x:
a minor release may change the API before 1.0.

Before updating, follow the [0.x upgrade steps for Rust](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

## Choose your path

| Your application needs                      | Start here                                                                            |
| ------------------------------------------- | ------------------------------------------------------------------------------------- |
| An API that accepts access tokens           | [Protect an API](docs/guides/protect-an-api.md)                                       |
| Users signing in to a browser app           | [Sign users in with a backend-for-frontend](docs/guides/add-sign-in.md)               |
| Udibo to handle sign-in                     | [Use Udibo's identity service](docs/guides/use-udibo.md), requires a Udibo account    |
| Its own login and authorization server      | [Host an authorization server](docs/guides/host-an-authorization-server.md), then [add login](docs/guides/add-login.md) |
| MFA, passkeys, passwordless or external sign-in for that server | [MFA](docs/guides/add-mfa.md), [passkeys](docs/guides/add-passkeys.md), [passwordless](docs/guides/passwordless.md), [external sign-in](docs/guides/social-sign-in.md), [password migration](docs/guides/migrate-passwords.md) |
| Tests for any of the above                  | [Test your integration](docs/guides/testing.md)                                       |

[Quick start](docs/quickstart.md) · [Documentation index](docs/index.md) ·
[Examples](#examples) · [TypeScript to Rust map](EXPORTS.md)

## Test a Rust OAuth2 server in 20 lines

A Rust OpenID Connect provider needs an issuer URL and signing keys.
Check the metadata before mounting any routes. Start a binary project
with `cargo new issuer-check`, enter its directory and replace the
dependencies section of `Cargo.toml`.

```toml
[dependencies]
udibo-oauth2 = { version = "0.14", features = ["authorization"] }
udibo-oauth2-testing = { version = "0.14", features = ["tenant"] }
```

Save this as `src/main.rs` and run `cargo run`.

```rust
use std::sync::Arc;
use udibo_oauth2::authorization::signing_keys::{SigningKey, StaticSigningKeyProvider};
use udibo_oauth2::models::SigningAlgorithm;
use udibo_oauth2_testing::server::MemoryAuthorizationServer;
use udibo_oauth2_testing::tenant::FakeTenantTypes;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = SigningKey::generate(SigningAlgorithm::Es256)?;
    let keys = Arc::new(StaticSigningKeyProvider::new([key])?);
    let fixture = MemoryAuthorizationServer::<FakeTenantTypes>::builder()
        .issuer("https://issuer.example")
        .configure(move |server| server.signing_keys(keys).require_oidc())
        .build()?;
    let metadata = fixture.server().metadata(fixture.context())?;
    assert_eq!(metadata.issuer, "https://issuer.example");
    assert_eq!(metadata.token_endpoint.as_deref(), Some("https://issuer.example/token"));
    assert_eq!(metadata.jwks_uri.as_deref(), Some("https://issuer.example/jwks"));
    println!("Verified issuer {}", metadata.issuer);
    Ok(())
}
```

Expect `Verified issuer https://issuer.example`. This checks the URLs
the server advertises. It opens no socket and prints no key material.
`FakeTenantTypes` supplies test client and user types. Keep the generated
key and in-memory stores for tests. A deployed issuer needs persistent
storage and a plan for rotating keys.

For an HTTP check, [mount the server in Axum](docs/guides/axum.md)
and compare the token URL with the route clients reach. For sign-in,
[configure the authorization endpoint](docs/guides/host-an-authorization-server.md)
or [compare who hosts and maintains the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

## Protect an API

This axum route accepts JWT access tokens from your issuer and requires the
`profile` scope. `Claims` maps the token's claims to your client and user
types, and `Tokens` hands the server its token reader; the
[guide](docs/guides/protect-an-api.md) has the whole program, introspection,
and per-route scopes.

```rust,ignore
let reader = JwksTokenReader::new(
    "https://auth.example.com",
    ["https://api.example.com"],
    Claims,
    ReqwestHttpClient::new()?,
)?;
let server = Arc::new(ResourceServer::new(StaticResolver::new(Tokens(Arc::new(reader)))));
let app = Router::new()
    .route("/api/me", get(|Protected(token): Protected<Api>| async move {
        Json(json!({ "client": token.client().id }))
    }))
    .layer(Protect::new(server).with_scope("profile".parse()?));
```

## Crates

| Crate                                                    | Holds                                                                                          |
| -------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| [`udibo-oauth2`](crates/udibo-oauth2/)                   | Resource server, authorization server, client and backend-for-frontend, one feature per role  |
| [`udibo-oauth2-axum`](crates/udibo-oauth2-axum/)         | axum layers, extractors and routes for each role                                               |
| [`udibo-oauth2-identity`](crates/udibo-oauth2-identity/) | Sign-in for apps that host it: passwords, MFA, passkeys, sign-in links, external providers and account migration |
| [`udibo-oauth2-testing`](crates/udibo-oauth2-testing/)   | In-memory stores, an in-process authorization server, a manual clock, BFF fixtures and store contract suites |
| [`udibo-oauth2-cli`](crates/udibo-oauth2-cli/)           | The `udibo-oauth2` command: signing keys and a local identity provider                         |

`udibo-oauth2` features:

| Feature         | Adds                                                                  |
| --------------- | --------------------------------------------------------------------- |
| `resource`      | `ResourceServer`, JWKS and introspection token readers, DPoP checks   |
| `authorization` | `AuthorizationServer`, grants, signing keys, ID tokens                |
| `client`        | `DirectClient`, token storage, discovery, the permission check client |
| `bff`           | `Bff`: server-held sessions over the client; turns on `resource`      |
| `reqwest`       | `ReqwestHttpClient`, an HTTP client for the readers and the client    |
| `public-suffix` | Public Suffix List checks for wildcard redirect registration          |

### Crypto backends

| Feature               | Backend                                       | For                                                                                                                                      |
| --------------------- | --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `aws-lc-rs` (default) | [aws-lc-rs](https://github.com/aws/aws-lc-rs) | Servers. Add `fips` for its FIPS 140-3 validated module.                                                                                 |
| `rust-crypto`         | [RustCrypto](https://github.com/RustCrypto)   | `wasm32-unknown-unknown` (for example Cloudflare Workers) and other targets aws-lc-rs cannot build for. RSA keys verify but do not sign. |

```toml
# A server
udibo-oauth2 = { version = "0.14", features = ["authorization", "resource"] }

# A resource server on Cloudflare Workers
udibo-oauth2 = { version = "0.14", default-features = false, features = ["rust-crypto", "resource"] }
```

## Standards

The crates implement the same specifications as the TypeScript package, with
the same limits (see its [standards list](../typescript/README.md#standards)):
OAuth 2.0 (RFC 6749) with PKCE (RFC 7636), bearer tokens (RFC 6750),
revocation (RFC 7009), introspection (RFC 7662), server metadata (RFC 8414),
device authorization (RFC 8628), token exchange (RFC 8693), `iss` in
authorization responses (RFC 9207), JWT access tokens (RFC 9068), DPoP
(RFC 9449), and OpenID Connect Core, Discovery, RP-Initiated Logout and
Back-Channel Logout (as a receiver in the BFF).

## Examples

From `rust/` in a checkout of this repository:

```sh
cargo run -p example-app-with-own-auth
```

Open <http://localhost:8001/> and sign in as `user` or `admin`, password
`password`. Each example's README says what to try.

| Example                                                    | Demonstrates                                                            |
| ---------------------------------------------------------- | ----------------------------------------------------------------------- |
| [App with own auth](examples/app-with-own-auth/)           | App sign-in, authorization server, BFF and protected API in one process |
| [App with external auth](examples/app-with-external-auth/) | Sign-in at an external provider, token introspection, and a BFF proxy   |
| [Standalone API](examples/api-service/)                    | Bearer-token checks without a frontend                                  |

Run all three together and the external-auth app signs in at the own-auth app
and forwards calls to the API service.

## Before deploying

Read the [deployment guide](../docs/production-deployment.md),
[deployment checklist](../docs/hardening-checklist.md) and
[known limitations](../docs/known-limitations.md), which every language
shares; [all shared guides](../docs/README.md) also cover key rotation and
recovering from failed writes. Keep PKCE, state, confidential-client authentication and
the BFF's CSRF check on, replace in-memory stores with shared ones, and run the
contract suites against your stores.

## Coding agents

The `udibo-oauth2` crate ships an agent skill at
[`skills/udibo-oauth2-rust/SKILL.md`](crates/udibo-oauth2/skills/udibo-oauth2-rust/SKILL.md)
that walks a coding agent through choosing a path, adding the crates and
checking the result. [`llms.txt`](llms.txt) indexes these docs for agents.

## Support

The minimum supported Rust version is 1.88; [versions and compatibility](docs/stability.md) says how it and the API change. Every public type and function is
documented in rustdoc. Licensed under the [MIT license](../LICENSE).
