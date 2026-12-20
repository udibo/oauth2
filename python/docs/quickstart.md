# OAuth 2.0 quickstart

Try an OAuth 2.0 authorization code flow in Python 3.11 or later.
The first example runs in one process with the package from PyPI.
To use a browser and inspect real HTTP requests, [run the repository
examples](#run-the-examples).

## Test a Python sign-in and a permission check

Install the package in a fresh virtual environment.

```sh
python -m pip install "udibo-oauth2==0.3.0"
```

Save this as `sign_in.py` and run `python sign_in.py`. The test
issuer handles requests in memory. It supplies a test user, Ada, who
can read notes. The application asks which actions Ada can perform.

```python
import asyncio
from urllib.parse import urlsplit

from udibo.oauth2.client import (
    DirectClient,
    MemoryAuthRequestStorage,
    MemoryRefreshTokenStorage,
    check_permissions,
)
from udibo.oauth2.http import Request
from udibo.oauth2.testing import FakeTenantClient, FakeTenantUser, create_fake_tenant


async def main() -> None:
    tenant = await create_fake_tenant(issuer="https://login.example")
    callback = "https://app.example/callback"
    await tenant.add_client(FakeTenantClient(id="web", redirect_uris=(callback,)))
    await tenant.add_user(FakeTenantUser(id="42", username="ada", permissions=("notes:read",)))
    tenant.sign_in_as("42")

    async with DirectClient(
        issuer=tenant.issuer,
        transport=tenant.transport,
        client_id="web",
        redirect_uri=callback,
        auth_request_storage=MemoryAuthRequestStorage(),
        refresh_token_storage=MemoryRefreshTokenStorage(),
    ) as client:
        start = await client.login(scope="openid")
        redirect = await tenant.handle(Request(method="GET", url=start.url))
        location = redirect.header("location")
        assert location is not None
        returned = urlsplit(location)
        assert returned._replace(query="").geturl() == callback
        result = await client.handle_authorization_callback(returned.query)
        assert result.tokens.id_token is not None
        answer = await check_permissions(
            tenant.issuer + "/api/check",
            result.tokens.access_token,
            ["notes:read", "notes:write"],
            transport=tenant.transport,
        )
        assert answer.subject == "42"
        assert answer.results == {"notes:read": True, "notes:write": False}
        print("Read granted. Write refused.")


asyncio.run(main())
```

Expect `Read granted. Write refused.`. The client starts a sign-in with
[PKCE](guides/add-sign-in.md#test-server-side-pkce-in-python) and exchanges
the code for tokens. The `openid` scope requests an ID token for sign-in.
The access token goes to the permission endpoint. The test issuer
provides `/api/check` for this purpose. Other providers can use different
endpoints or claims to communicate permissions.

Use a [Django callback](guides/django.md#test-sign-in-through-django) to
return a browser to a page. To check a JWT access token at the API,
[require a scope and a permission in FastAPI](guides/fastapi.md#require-a-scope-and-a-permission-in-fastapi).

The temporary stores belong to one sign-in. A deployed application
needs to bind pending requests to the initiating browser and keep token
storage separate for each session.

## Run the examples

Install [uv](https://docs.astral.sh/uv/) and check out this repository.
From its `python/` directory, run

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

Add the package to your project with `uv add "udibo-oauth2[fastapi]"` (or
`pip install "udibo-oauth2[fastapi]"`).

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
covers the provider's config file and test API.

### Move from the local issuer to a deployed app

The `sign_in.py` test runs against an in-memory tenant. The client
and the permission check use `tenant.transport`. The test sends the
authorization request directly to `tenant.handle`. For a deployed app,
use an HTTPS transport and register the exact callback with the provider.
The [Python server example for Udibo](guides/use-udibo.md)
reads `AUTH_ISSUER` and `AUTH_CALLBACK_URL` from the environment.

Use the provider's registered client and test the scopes you request.
Verify the audience on your API. A provider may use different claims or
a different permission API, so the checks in `sign_in.py` may need to
change as well.

If users already have accounts, [plan account mapping and session handling](guides/adopt-with-your-current-provider.md)
before switching traffic. Review the [deployment guide](../../docs/production-deployment.md)
before going live.
