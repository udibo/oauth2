# udibo-oauth2

[Rust guides](https://www.udibo.com/docs/oauth2/rust) · [API reference](https://docs.rs/udibo-oauth2/latest/)

OAuth 2.0 and OpenID Connect for Rust: a resource server that checks access tokens, a client and backend-for-frontend that sign users in, and an authorization server that issues tokens. It has the same protocol behavior as the [`@udibo/oauth2`](https://github.com/udibo/oauth2/tree/main/typescript) TypeScript package, proven by a shared conformance suite, and works with any framework through `http` types; [`udibo-oauth2-axum`](https://crates.io/crates/udibo-oauth2-axum) adds axum adapters.

Before updating, follow the [0.x upgrade steps for Rust](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

## Test a Rust OAuth2 server in 20 lines

A Rust OpenID Connect provider needs an issuer URL and signing keys.
Check the metadata before mounting any routes. Start a binary project
with `cargo new issuer-check`, enter its directory and replace the
dependencies section of `Cargo.toml`.

```toml
[dependencies]
udibo-oauth2 = { version = "0.13", features = ["authorization"] }
udibo-oauth2-testing = { version = "0.13", features = ["tenant"] }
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

Use the [Rust guides](https://www.udibo.com/docs/oauth2/rust) to
[host an authorization server](https://www.udibo.com/docs/oauth2/rust/guides/host-an-authorization-server)
or [compare who hosts and maintains the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

## Choose features

Each role is a feature, so an app compiles only what it uses:

| Feature | Adds |
| --- | --- |
| `resource` | `ResourceServer`, JWKS and introspection token readers, DPoP checks |
| `authorization` | `AuthorizationServer`, grants, signing keys, ID tokens |
| `client` | `DirectClient`, token storage, discovery, the permission check client |
| `bff` | `Bff`: server-held sessions over the client; turns on `resource` |
| `reqwest` | `ReqwestHttpClient`, an HTTP client over reqwest and rustls |
| `public-suffix` | Public Suffix List checks for wildcard redirect registration |

Cryptography comes from `aws-lc-rs` (the default; add `fips` for its FIPS 140-3 validated module) or, with default features off, `rust-crypto`, which builds for `wasm32-unknown-unknown`.

Start with a guide: [protect an API](https://www.udibo.com/docs/oauth2/rust/guides/protect-an-api), [sign users in](https://www.udibo.com/docs/oauth2/rust/guides/add-sign-in), [use Udibo's identity service](https://www.udibo.com/docs/oauth2/rust/guides/use-udibo) or [host an authorization server](https://www.udibo.com/docs/oauth2/rust/guides/host-an-authorization-server). The [examples](https://github.com/udibo/oauth2/blob/main/rust/README.md#examples) run all three roles together.

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).
