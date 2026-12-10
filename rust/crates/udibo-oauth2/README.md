# udibo-oauth2

OAuth 2.0 and OpenID Connect for Rust: a resource server that checks access tokens, a client and backend-for-frontend that sign users in, and an authorization server that issues tokens. It has the same protocol behavior as the [`@udibo/oauth2`](https://github.com/udibo/oauth2/tree/main/typescript) TypeScript package, proven by a shared conformance suite, and works with any framework through `http` types; [`udibo-oauth2-axum`](https://crates.io/crates/udibo-oauth2-axum) adds axum adapters.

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

Start with a guide: [protect an API](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/protect-an-api.md), [sign users in](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-sign-in.md), [use Udibo's identity service](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/use-udibo.md) or [host an authorization server](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/host-an-authorization-server.md). The [examples](https://github.com/udibo/oauth2/blob/main/rust/README.md#examples) run all three roles together.

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).
