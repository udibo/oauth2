# Quick start

You need Java 21 or later. You can try sign-in and a protected API locally
without creating an account.

## Use the published packages

Start in an empty folder with Gradle 9 on your path.

1. Save the [API test build](guides/protect-an-api.md#test-jwt-audience-and-scope-in-spring-boot) as `build.gradle.kts`.
2. Save the Java block immediately below it as `src/main/java/ApiCheck.java`, creating the directories when you save.
3. Run `gradle run`. The API prints `401`, `401`, `403` and `200`. Only the last token has both the right audience and scope. The browser checks then print `302 403`.

In a separate project,
[try the sign-in test](guides/add-sign-in.md#test-server-side-pkce-in-java).
It exchanges a code and prints `S256 exchange complete`. Both tests supply
their own issuer.

For an app that needs a running issuer,
[start the local provider from Maven Central](guides/run-a-local-identity-provider.md#install-and-start-it).

## Run the examples

From `java/` in a checkout of this repository:

```sh
./gradlew :examples:runAppWithOwnAuth
```

Open <http://127.0.0.1:8001/> and sign in as `user` or `admin`, password
`password`. This one process is an authorization server with its own sign-in
page, a BFF that keeps the tokens on the server, and an API that checks them.

In two more terminals, start the other two examples:

```sh
AUTH_SERVER_URL=http://127.0.0.1:8001 CLIENT_ID=spa CLIENT_SECRET=spa-secret \
  ./gradlew :examples:runApiService
./gradlew :examples:runAppWithExternalAuth
```

The external-auth app on <http://127.0.0.1:8003/> signs users in at the
own-auth app, as it would at any OpenID provider, and its BFF forwards calls
to the API service with the user's access token. The variables point the API
service at the own-auth app, which it introspects tokens at. The
[examples README](../examples/README.md) says what to try in each.

Use `127.0.0.1` rather than `localhost` in the browser: the examples' clients
allow plain HTTP only to a literal loopback address.

## Follow a sign-in

With the browser's network panel open, sign in to the external-auth app and
watch the requests:

1. The page posts to the app's `/auth/login`. The BFF stores the pending
   sign-in (state and PKCE verifier) and redirects to the provider's
   `/oauth2/authorize`.
2. You sign in at the provider and approve the consent page, and the
   provider redirects back to `/auth/callback` with a code.
3. The BFF exchanges the code at the provider's token endpoint, stores the
   tokens in a session and sets an HttpOnly cookie. The browser never sees a
   token.
4. Calls to `/api/...` carry the cookie and an `x-csrf` header. The app
   checks the session's access token at the provider's introspection endpoint
   and the route's scope. Calls to `/remote-api/...` go to the API service
   instead, with the access token attached on the server, and the API service
   checks the token itself.

## Start your own app

Run a provider on your machine instead of the examples' own-auth app:

```sh
./gradlew :cli:installDist
cli/build/install/udibo-oauth2/bin/udibo-oauth2 idp dev
```

It listens on `http://127.0.0.1:9000` with a seeded user
`alice@example.com` (password `password`) and the client `dev-client`
(secret `dev-secret`). Then build your app from the guide that fits:

- A browser app with a Java backend:
  [Sign users in with a backend-for-frontend](guides/add-sign-in.md).
- An API that accepts tokens: [Protect an API](guides/protect-an-api.md).
- Your own sign-in and token issuing:
  [Host an authorization server](guides/host-an-authorization-server.md) and
  [Add login over your database](guides/add-login.md).

[Run a local identity provider](guides/run-a-local-identity-provider.md)
covers the provider's config file and test API.

### Move from the local issuer to a deployed app

The [Java server example for Udibo](guides/use-udibo.md) configures
`DirectClient` with `AUTH_ISSUER` and the BFF with `AUTH_CALLBACK_URL`.
Register a web client with that exact callback at the new issuer.
Keep the development client and its secret local.

For a compatible issuer, the settings may be enough. Test the requested
scopes through the servlet callback. Verify that your API checks the
expected issuer and audience. A different response from the token
introspection endpoint may require changes to your reader.

If users already have accounts, [plan account mapping and session handling](guides/adopt-with-your-current-provider.md)
before switching traffic. Review the [deployment guide](../../docs/production-deployment.md)
before going live.
