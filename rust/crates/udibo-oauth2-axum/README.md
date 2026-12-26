# udibo-oauth2-axum

[Rust guides](https://www.udibo.com/docs/oauth2/rust) · [API reference](https://docs.rs/udibo-oauth2-axum/latest/)

[axum](https://docs.rs/axum) adapters for [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2), one feature per role:

| Feature | Adds |
| --- | --- |
| `resource` | `Protect` and `Require` layers and the `Protected` extractor for a resource server |
| `bff` | `BffRoutes`: the `/auth` routes, `protect` middleware and a streaming `proxy` to a separate API |
| `reqwest` | `ReqwestProxyClient` for the BFF proxy |
| `authorization` | `AuthorizationRoutes`: every authorization server endpoint as a router |
| `identity` | Routes for the password flows of `udibo-oauth2-identity` |

Every adapter refuses a request whose target names another host than its `Host` header before the server sees it.

## Check discovery before opening a port

Start a binary project with `cargo new axum-discovery` and replace
its dependencies section.

```toml
[dependencies]
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt"] }
tower = { version = "0.5", features = ["util"] }
udibo-oauth2 = { version = "0.10", features = ["authorization"] }
udibo-oauth2-axum = { version = "0.10", features = ["authorization"] }
udibo-oauth2-testing = { version = "0.10", features = ["tenant"] }
```

Save this as `src/main.rs` and run `cargo run`. The test router
handles a metadata request in memory. Use a persistent store and
your own signing keys in production.

```rust
use std::sync::Arc;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;
use udibo_oauth2::authorization::AuthorizationServer;
use udibo_oauth2::authorization::grants::ClientCredentialsGrant;
use udibo_oauth2::services::StaticResolver;
use udibo_oauth2_axum::authorization::AuthorizationRoutes;
use udibo_oauth2_testing::MemoryContext;
use udibo_oauth2_testing::tenant::FakeTenantTypes;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let context = MemoryContext::<FakeTenantTypes>::new(Some("https://issuer.example"));
    let server = AuthorizationServer::builder(StaticResolver::new(context))
        .client_credentials(ClientCredentialsGrant::new())
        .build()?;
    let app = AuthorizationRoutes::new(Arc::new(server)).router::<()>();
    let request = Request::get("/.well-known/oauth-authorization-server")
        .header("host", "issuer.example")
        .body(Body::empty())?;
    assert_eq!(app.oneshot(request).await?.status(), StatusCode::OK);
    Ok(())
}
```

## Related guides


Guides: [protect an API](https://www.udibo.com/docs/oauth2/rust/guides/protect-an-api), [sign users in with a backend-for-frontend](https://www.udibo.com/docs/oauth2/rust/guides/add-sign-in), [host an authorization server](https://www.udibo.com/docs/oauth2/rust/guides/host-an-authorization-server).

Before mounting an issuer, [compare where to host it](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).
