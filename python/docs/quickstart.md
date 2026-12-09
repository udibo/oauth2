# Quick start

See sign-in, a protected API and a backend-for-frontend working on your
machine in a few minutes, with no account anywhere. You need
[uv](https://docs.astral.sh/uv/) and a checkout of this repository.

## Run the examples

From `python/`:

```sh
uv sync
uv run python examples/app-with-own-auth/app_with_own_auth.py
```

Open <http://127.0.0.1:8001/> and sign in as `user` or `admin`, password
`password`. This one process is an authorization server with its own sign-in
page, a BFF that keeps the tokens on the server, and an API that checks them.

In three more terminals, start the development identity provider and the
other two examples:

```sh
uv run udibo-oauth2 idp dev --config examples/idp.json
uv run python examples/api-service/api_service.py
uv run python examples/app-with-external-auth/app_with_external_auth.py
```

Open <http://127.0.0.1:3000/> and sign in as `alice@example.com`, password
`password`. The external-auth app signs users in at the development identity
provider, as it would at any OpenID provider, and its BFF forwards calls to
the API service with the user's access token. Each example's README says what
to try next.

## Follow a sign-in

With the browser's network panel open, sign in to the external-auth app and
watch the requests:

1. The page links to the app's `/auth/login`. The BFF stores the pending
   sign-in (state and PKCE verifier) and redirects to the provider's
   `/authorize`.
2. You sign in at the provider, which redirects back to `/auth/callback` with
   a code.
3. The BFF exchanges the code at the provider's token endpoint, checks the ID
   token, stores the tokens in a session and sets an HttpOnly cookie. The
   browser never sees a token.
4. Calls to `/api/...` carry the cookie and an `X-CSRF` header. The app
   checks the session's access token at the provider's introspection endpoint
   and the route's scope. Calls to `/remote-api/...` go to the API service
   instead, with the access token attached on the server, and the API service
   checks the token itself.

## Start your own app

The package is not on PyPI yet; once it is, add it to your project with
`uv add "udibo-oauth2[fastapi]"`. Until then, work inside this checkout.

Run a provider on your machine to develop against:

```sh
uv run udibo-oauth2 idp dev
```

It listens on `http://127.0.0.1:9000` with a seeded user
`alice@example.com` (password `password`) and the client `dev-client`
(secret `dev-secret`). Then build your app from the guide that fits:

- A browser app with a Python backend:
  [Sign users in with a backend-for-frontend](guides/add-sign-in.md).
- An API that accepts tokens: [Protect an API](guides/protect-an-api.md).
- Your own sign-in and token issuing:
  [Host an authorization server](guides/host-an-authorization-server.md) and
  [Add login over your database](guides/add-login.md).

[Run a local identity provider](guides/run-a-local-identity-provider.md)
covers the provider's config file and test API. When you deploy, point the
same code at Udibo ([Use Udibo's identity service](guides/use-udibo.md)) or
another provider, and read the [deployment guide](../../docs/production-deployment.md).
