# Mount an OAuth2 server in Axum

Use `AuthorizationRoutes::router()` to mount the standard endpoints
at the issuer root. When your [Axum](https://docs.rs/axum/0.8/axum/struct.Router.html)
app already owns `/token`, use `AuthorizationRoutes::endpoint()` to
register a different path and set `context.endpoints.token` to its
public URL. Registering a route alone leaves discovery pointing to
the old address.

If your app only needs to check tokens, [protect an API](protect-an-api.md).
If it signs users in with an existing provider, [use a backend for
frontend](add-sign-in.md).

For a remote MCP endpoint, the resource server publishes its own
metadata, separate from the issuer’s discovery document.
[Check an MCP request in Axum](testing.md#test-an-mcp-route-with-oauth-in-rust)
to see where each URL belongs.

## Keep discovery at the issuer root

This example reserves `/oauth/token` for a service using client
credentials. The issuer stays at `https://issuer.example`. The test
reads the [OAuth metadata](https://www.rfc-editor.org/rfc/rfc8414#section-3)
at `/.well-known/oauth-authorization-server` and follows the token URL
it finds. Tower's [oneshot](https://docs.rs/tower/0.5/tower/trait.ServiceExt.html#method.oneshot)
passes each request through the router without opening a listener.

Run `cargo new axum-issuer`, enter the project and replace the
dependencies section of `Cargo.toml`.

```toml
[dependencies]
axum = "0.8"
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt"] }
tower = { version = "0.5", features = ["util"] }
udibo-oauth2 = { version = "0.10", features = ["authorization"] }
udibo-oauth2-axum = { version = "0.10", features = ["authorization"] }
udibo-oauth2-testing = { version = "0.10", features = ["tenant"] }
```

Save this as `src/main.rs` and run `cargo run`.

```rust
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use tower::ServiceExt;
use udibo_oauth2::authorization::grants::ClientCredentialsGrant;
use udibo_oauth2::authorization::{AuthorizationServer, Endpoint};
use udibo_oauth2::services::StaticResolver;
use udibo_oauth2_axum::authorization::AuthorizationRoutes;
use udibo_oauth2_testing::MemoryContext;
use udibo_oauth2_testing::tenant::FakeTenantTypes;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut context = MemoryContext::<FakeTenantTypes>::new(Some("https://issuer.example"));
    context.endpoints.token = Some("https://issuer.example/oauth/token".into());
    let server = AuthorizationServer::builder(StaticResolver::new(context))
        .client_credentials(ClientCredentialsGrant::new())
        .build()?;
    let routes = AuthorizationRoutes::new(Arc::new(server));
    let app = Router::new()
        .route(
            Endpoint::Metadata.path(),
            routes.endpoint(Endpoint::Metadata).ok_or("missing metadata")?,
        )
        .route(
            "/oauth/token",
            routes.endpoint(Endpoint::Token).ok_or("missing token route")?,
        );

    let request = |path: &str| {
        Request::get(path)
            .header("host", "issuer.example")
            .body(Body::empty())
    };
    let response = app.clone().oneshot(request("/.well-known/oauth-authorization-server")?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 16 * 1024).await?;
    let metadata: serde_json::Value = serde_json::from_slice(&body)?;
    let token = metadata.get("token_endpoint").and_then(|v| v.as_str()).ok_or("missing URL")?;
    assert_eq!(token, "https://issuer.example/oauth/token");

    let new_route = app.clone().oneshot(request(token)?).await?;
    assert_eq!(new_route.status(), StatusCode::METHOD_NOT_ALLOWED);
    let old_route = app.oneshot(request("/token")?).await?;
    assert_eq!(old_route.status(), StatusCode::NOT_FOUND);
    println!("{token} returned {}", new_route.status());
    Ok(())
}
```

## Read the routing result

Expect `https://issuer.example/oauth/token returned 405 Method Not Allowed`.
A GET is deliberate. A client sends a POST to request a token. The
method check lets you test routing without registering a client or
sending a credential.

| Result | Check |
| --- | --- |
| Discovery returns 404 | Keep the metadata route at the issuer root when you move the token route. |
| Discovery still lists `/token` | Set the full public token URL on the context before you build the server. |
| GET on the new URL returns 404 | Match the Axum path to the path your proxy forwards. |
| GET on `/token` returns 405 | Look for a second token route, such as a merged default router. |

The sample mounts only two endpoints and uses in-memory stores.
It does not test a grant or implement a login page. To issue tokens,
[configure stores and the rest of the endpoints](host-an-authorization-server.md).
To test a client against an issuer in memory, see
[testing](testing.md#run-client-code-against-a-real-server).
