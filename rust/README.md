# Udibo OAuth2 for Rust

The Rust port of [`@udibo/oauth2`](../typescript/README.md): OAuth 2.0 and
OpenID Connect crates with the same protocol behavior as the TypeScript package,
proven by the shared [conformance suite](../conformance/). It is in progress
and not released yet.

| Crate | Holds |
| --- | --- |
| [`udibo-oauth2`](crates/udibo-oauth2/) | Resource server, authorization server, client and backend-for-frontend, one feature per role |
| [`udibo-oauth2-identity`](crates/udibo-oauth2-identity/) | Sign-in, MFA, passkeys, external identity providers and account migration |
| [`udibo-oauth2-axum`](crates/udibo-oauth2-axum/) | axum adapters |
| [`udibo-oauth2-testing`](crates/udibo-oauth2-testing/) | Test helpers for applications |
| [`udibo-oauth2-cli`](crates/udibo-oauth2-cli/) | The `udibo-oauth2` command line |

## Crypto backends

| Feature | Backend | For |
| --- | --- | --- |
| `aws-lc-rs` (default) | [aws-lc-rs](https://github.com/aws/aws-lc-rs) | Servers. Add `fips` for its FIPS 140-3 validated module. |
| `rust-crypto` | [RustCrypto](https://github.com/RustCrypto) | `wasm32-unknown-unknown` (for example Cloudflare Workers) and other targets aws-lc-rs cannot build for. RSA keys verify but do not sign. |

```toml
# A server
udibo-oauth2 = { version = "0.1", features = ["authorization", "resource"] }

# A resource server on Cloudflare Workers
udibo-oauth2 = { version = "0.1", default-features = false, features = ["rust-crypto", "resource"] }
```

The minimum supported Rust version is 1.88. Licensed under the
[MIT license](../LICENSE).
