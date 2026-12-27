# Use Udibo's identity service

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

Udibo handles sign-in and issues tokens. Your Rust backend completes
the callback, maintains a session and checks access to your data.

If you switch issuers, a compatible client may reuse its callback code
with new settings. [Check the new registration](adopt-with-your-current-provider.md#before-you-change-code),
including the callback URL and scopes. Test that your API checks the new
issuer and the expected audience. Plan how to map accounts and end old
sessions. Your app may need code changes if the claims or token format
differ.

You need a Udibo account to register your application;
[create one](https://www.udibo.com/create-account) if you have none. To develop without
one, use [the local identity provider](run-a-local-identity-provider.md) or
the [`app-with-external-auth` example](../../examples/app-with-external-auth/).

## What you need

Register a confidential application in your tenant's dashboard, as described
in [Connect your first application](https://www.udibo.com/docs/identity/get-started).
Gather these values for your backend.

| Value                | Use                                                                          |
| -------------------- | ---------------------------------------------------------------------------- |
| Issuer URL           | Your tenant's issuer, `https://{tenant-id}.udibo.com`; not your app's origin |
| Client ID and secret | The registration for your backend; keep the secret on the server             |
| Callback URL         | An exact registered URL, such as `https://app.example.com/auth/callback`     |
| Token validation     | Introspection or JWKS, as configured for the application                     |

For sign-in with session renewal, check **Authorization code** and
**Refresh token** under **More settings** → **Grants**. A new server app
starts with both selected. For a saved application, choose **Edit** →
**How it signs in** → **Grants**.

After saving, copy the client ID. Open **Credentials** and choose
**Create new secret**. Store the secret on the server when it appears.
You can only see it once.

Request `openid` in your sign-in request. Add `profile` or `email` if your app
needs those claims. The **Allowed scopes** field on the registration form
is for machine clients. Requesting `offline_access` alone won't enable
the **Refresh token** grant.

Use separate registrations and secrets for development and production.

## Sign users in

Mount the backend-for-frontend from [Sign users in](add-sign-in.md).
It uses `AUTH_ISSUER` to discover the tenant's endpoints. Set
`AUTH_CALLBACK_URL` to the exact URL you registered for your application.

<!-- sample: sign-in -->
```rust,no_run
# use std::sync::Arc;
# use axum::Router;
# use udibo_oauth2::bff::{Bff, EncryptedCookieAuthRequestStorage, SessionStore};
# use udibo_oauth2::client::{DirectClient, DirectClientOptions};
# use udibo_oauth2::transport::ReqwestHttpClient;
# use udibo_oauth2_axum::bff::{BffRoutes, tokio_spawn};
# fn required(name: &str) -> Result<String, String> {
#     std::env::var(name).map_err(|_| format!("missing {name}"))
# }
# fn app(sessions: Arc<dyn SessionStore>) -> Result<Router, Box<dyn std::error::Error>> {
let client = DirectClient::new(
    DirectClientOptions::new(required("AUTH_CLIENT_ID")?, Arc::new(ReqwestHttpClient::new()?))
        .with_issuer(required("AUTH_ISSUER")?)
        .with_client_secret(required("AUTH_CLIENT_SECRET")?)
        .with_redirect_uri(required("AUTH_CALLBACK_URL")?),
)?;
let pending = EncryptedCookieAuthRequestStorage::builder(required("AUTH_REQUEST_SECRET")?)
    .build()?;
let bff = Bff::builder(Arc::new(client), sessions, Arc::new(pending))
    .spawn(tokio_spawn())
    .scope(required("AUTH_SCOPES")?)
    .default_return_to("/")
    .build()?;

let app = BffRoutes::new(bff).mount(Router::new());
# Ok(app)
# }
```

`sessions` is a persistent `SessionStore` your app provides. `BffRoutes`
mounts `/auth/login`, `/auth/callback`, `/auth/logout` and `/auth/session`.

## Protect your API

Check the tokens the tenant issues as in [Protect an API](protect-an-api.md):
`JwksTokenReader` with the tenant's issuer and your API's audience for JWT
access tokens, or `IntrospectionTokenReader` at the tenant's introspection
endpoint for opaque ones.

Udibo tokens can carry an organization and the user's roles and permissions
in it. `Require::conditions` checks them on a route, after `Protect` accepted
the token, without another call to the tenant.

## Ask about permissions the token cannot answer

A token's claims answer for the organization it was issued in, as of when it
was issued. For anything else, such as another organization, one of your own
resources, or a decision that must be current, ask the tenant's permission
check endpoint with the caller's access token:

<!-- sample: check-permissions -->
```rust
# async fn example(
#     http: &dyn udibo_oauth2::transport::HttpClient,
#     access_token: String,
# ) -> Result<(), Box<dyn std::error::Error>> {
use udibo_oauth2::client::{CheckPermissionsOptions, CheckResource, check_permissions};

let answer = check_permissions(
    http,
    &CheckPermissionsOptions::new(
        "https://tenant-id.udibo.com/api/check",
        access_token,
        ["posts:write"],
    )
    .with_resource(CheckResource::organization("org-2")),
)
.await?;
if answer.allows("posts:write") {
    // The caller may write posts in org-2.
}
# Ok(())
# }
```

The answer covers only the resource you name. An answer that does not match
the question, such as one about another resource or one that leaves out an
asked permission, is refused as an error rather than read as a denial.

## Test the integration

`FakeTenant`, in `udibo-oauth2-testing`'s `tenant` feature, answers like a
tenant in-process: discovery, sign-in, tokens, introspection, UserInfo, JWKS,
the permission check and the organization endpoints. Seed users, clients and
organizations, choose who signs in next, and run your app's tests with no
network. See [Test your integration](testing.md#test-an-app-that-signs-in-with-udibo).

Before you go live, also check by hand that:

- An expired access token is refreshed and the session continues.
- Signing out ends the session, and a revoked session cannot be restored by a
  refresh already in flight.
- A user without a permission gets `403` from the routes that need it.
