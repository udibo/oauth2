# Quick start

You need Rust 1.88 or later. The following examples run locally without
an account.

## Use the published crates

Start with the [offline API test](guides/protect-an-api.md#test-a-jwt-issuer-and-audience-offline)
to check which tokens your API accepts. Then [test sign-in with PKCE](guides/add-sign-in.md#test-server-side-pkce-in-rust)
in a separate project. A successful code exchange prints `S256 exchange complete`.
Both examples use an in-process issuer.

For an application that needs an HTTP issuer,
[install and start the development provider](guides/run-a-local-identity-provider.md#install-and-start-it).

## Run the examples

To try the full applications, start in `rust/` in a checkout of this repository:

```sh
cargo run -p example-app-with-own-auth
```

Open <http://localhost:8001/> and sign in as `user` or `admin`, password
`password`. This one process is an authorization server with its own sign-in
page, a BFF that keeps the tokens on the server, and an API that checks them.

In two more terminals, start the other two examples:

```sh
cargo run -p example-api-service
cargo run -p example-app-with-external-auth
```

The external-auth app on <http://localhost:8003/> signs users in at the
own-auth app, as it would at any OpenID provider, and its BFF forwards calls to the API service with the
user's access token. Each example's README says what to try next.

## Follow a sign-in

With the browser's network panel open, sign in to the external-auth app and
watch the requests:

1. The page posts to the app's `/auth/login`. The BFF stores the pending
   sign-in (state and PKCE verifier) and redirects to the provider's
   `/oauth2/authorize`.
2. You sign in at the provider, which redirects back to `/auth/callback` with
   a code.
3. The BFF exchanges the code at the provider's token endpoint, checks the ID
   token, stores the tokens in a session and sets an HttpOnly cookie. The
   browser never sees a token.
4. Calls to `/api/...` carry the cookie and an `x-csrf` header. The app
   checks the session's access token at the provider's introspection endpoint
   and the route's scope. Calls to `/remote-api/...` go to the API service
   instead, with the access token attached on the server, and the API service
   checks the token itself.

## Start your own app

Run a provider on your machine instead of the examples' own-auth app:

```sh
cargo run -p udibo-oauth2-cli -- idp dev
```

It listens on `http://127.0.0.1:9000` with a seeded user
`alice@example.com` (password `password`) and the client `dev-client`
(secret `dev-secret`). Then build your app from the guide that fits:

- A browser app with a Rust backend:
  [Sign users in with a backend-for-frontend](guides/add-sign-in.md).
- An API that accepts tokens: [Protect an API](guides/protect-an-api.md).
- Your own sign-in and token issuing:
  [Host an authorization server](guides/host-an-authorization-server.md) and
  [Add login over your database](guides/add-login.md).

[Run a local identity provider](guides/run-a-local-identity-provider.md)
covers the provider's config file and test API.

### Move from the local issuer to a deployed app

The [Rust server example for Udibo](guides/use-udibo.md) passes
`AUTH_ISSUER` and `AUTH_CALLBACK_URL` to `DirectClientOptions`.
Register the exact callback with the new issuer and use the client
credentials it issues. Keep the seeded account and client local.

A compatible issuer may work with a settings change. If you use
`BffRoutes` with Axum, start at `/auth/login` and test the return to
`/auth/callback`. Check the scopes on a protected request. A different
token format may change how the API verifies the token and its audience.

If users already have accounts, [plan account mapping and session handling](guides/adopt-with-your-current-provider.md)
before switching traffic. Review the [deployment guide](../../docs/production-deployment.md)
before going live.
