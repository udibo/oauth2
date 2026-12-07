# udibo-oauth2-axum

[axum](https://docs.rs/axum) adapters for [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2), one feature per role:

| Feature | Adds |
| --- | --- |
| `resource` | `Protect` and `Require` layers and the `Protected` extractor for a resource server |
| `bff` | `BffRoutes`: the `/auth` routes, `protect` middleware and a streaming `proxy` to a separate API |
| `reqwest` | `ReqwestProxyClient` for the BFF proxy |
| `authorization` | `AuthorizationRoutes`: every authorization server endpoint as a router |
| `identity` | Routes for the password flows of `udibo-oauth2-identity` |

Every adapter refuses a request whose target names another host than its `Host` header before the server sees it.

Guides: [protect an API](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/protect-an-api.md), [sign users in with a backend-for-frontend](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-sign-in.md), [host an authorization server](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/host-an-authorization-server.md).

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).
