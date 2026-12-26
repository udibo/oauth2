# Sign users in with a backend-for-frontend

A backend-for-frontend (BFF) signs browser users in at an OpenID provider and
keeps their tokens on the server. The browser holds only an HttpOnly session
cookie; your backend turns it into the session's access token for each API
call. This guide mounts the BFF in front of a FastAPI app, protects routes with
it, and forwards calls to a separate API.

The provider can be Udibo, your own authorization server
([Host an authorization server](host-an-authorization-server.md)), or any
provider that speaks OAuth 2.0 and OpenID Connect.

## What you need

Register your backend at the provider as a confidential client:

| Value                | Use                                                                                 |
| -------------------- | ----------------------------------------------------------------------------------- |
| Issuer URL           | The provider's issuer; the BFF reads its endpoints from the issuer's metadata       |
| Client ID and secret | The backend's registration; the secret never reaches the browser                    |
| Callback URL         | An exact registered URL on your app's origin, such as `https://app.example.com/auth/callback` |
| Scopes               | What sign-in asks for, such as `openid profile` plus your API's scopes              |

```sh
pip install "udibo-oauth2[fastapi]"
```

## Try FastAPI on loopback

This standalone example uses in-memory sessions for one process. In an
empty directory with a fresh Python 3.11+ virtual environment, run
`python -m pip install "udibo-oauth2[fastapi]" uvicorn`. Save the following
as `idp.json`. The default provider clients use `/callback`. This app
registers the BFF route `/auth/callback` instead and requests a JWT with
the API's audience and scope.

```json
{
  "port": 9000,
  "issuer": "http://127.0.0.1:9000",
  "consent": "auto",
  "scopesSupported": [
    "openid",
    "profile",
    "email",
    "orders:read"
  ],
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": [
        "http://127.0.0.1:3100/auth/callback"
      ],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    }
  ],
  "users": [
    {
      "id": "user-alice",
      "username": "alice@example.com",
      "password": "password",
      "claims": {
        "name": "Alice Example",
        "email": "alice@example.com"
      }
    }
  ]
}
```

Run `udibo-oauth2 idp dev --config idp.json`. Keep it running and save
this as `main.py` in the same directory. Only the token reader for this
fixed local issuer needs private network access. Without that transport
the browser can sign in but the API can return 503 when it fetches the
issuer's keys. Keep the default transport and secure cookies in production.

```python no_run
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse

from udibo.oauth2 import Client, User
from udibo.oauth2.bff import (
    Bff,
    BffCookieOptions,
    MemoryAuthRequestStorageFactory,
    MemorySessionStore,
)
from udibo.oauth2.client import DirectClient
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.server import (
    AuthenticatedContext,
    JwksTokenReader,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.transport import AiohttpTransport

issuer = "http://127.0.0.1:9000"
transport = AiohttpTransport(allow_private_network=True)
tokens = JwksTokenReader[Client, User](
    issuer=issuer,
    transport=transport,
    audience="https://api.example.com",
    get_client=lambda c: Client(id=str(c.get("client_id"))),
    get_user=lambda c: User(id=str(c.get("sub"))),
)
resource_server = ResourceServer(
    services=ResourceServerServices(token_service=tokens), realm="Example API"
)
client = DirectClient(
    issuer=issuer,
    client_id="web-app",
    client_secret="dev-secret",
    redirect_uri="http://127.0.0.1:3100/auth/callback",
    scope="openid profile orders:read",
)
bff = Bff(
    client=client,
    session_store=MemorySessionStore(),
    auth_request_storage=MemoryAuthRequestStorageFactory(),
    resource_server=resource_server,
    cookie=BffCookieOptions(secure=False),
)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    try:
        yield
    finally:
        await transport.aclose()
        await client.aclose()


site = FastAPI(lifespan=lifespan)
app = bff.asgi(site)
api = FastAPI()
install_error_handler(api)
Reader = Annotated[
    AuthenticatedContext[Client, User], Depends(protect(resource_server, "orders:read"))
]


@api.get("/orders")
async def orders(auth: Reader) -> dict[str, str]:
    return {"user": auth.user.id if auth.user else ""}


site.mount("/api", bff.protect(api))


@site.get("/")
async def home() -> HTMLResponse:
    return HTMLResponse("""<form action="/auth/login" method="post"><button>Sign in</button></form>
<button id="orders">Orders</button> <button id="logout">Sign out</button>
<output></output>
<script>
  const headers = {"X-CSRF": "1"};
  document.querySelector("#orders").onclick = async () => {
    const r = await fetch("/api/orders", {headers});
    document.querySelector("output").textContent = r.status + " " + await r.text();
  };
  document.querySelector("#logout").onclick = async () => {
    const r = await fetch("/auth/logout", {method: "POST", headers});
    if (r.ok) location.replace("/");
  };
</script>
""")
```

Keep both terminals open while you test. In a second terminal with the same environment active, run
`python -m uvicorn main:app --host 127.0.0.1 --port 3100 --no-access-log`. Serve `app`
so the BFF handles the callback before FastAPI routes the request.
Open <http://127.0.0.1:3100/> and choose **Sign in**. Use
`alice@example.com` and `password`. **Orders** should show 200 and
`user-alice`. Choose **Sign out**, then **Orders** again and expect 401.
This ends the app session. The provider can still remember the user.
Use the demo credentials and HTTP settings only on loopback.

## How sign-in flows

1. The browser posts to `/auth/login`. The BFF stores the pending sign-in
   (state and PKCE verifier) and redirects to the provider.
2. The user signs in there, and the provider redirects back to
   `/auth/callback` with a code.
3. The BFF exchanges the code, with PKCE and its client secret, checks the ID
   token, stores the tokens in a session, and sets the session cookie.
4. Later requests carry the cookie. `Bff.protect` resolves it to the access
   token, refreshing it near expiry, and checks it like any bearer token.

If a Python script reaches a sign-in page instead of JSON, check who
needs access. For a user, keep the sign-in and consent steps in the
browser. For a job that runs on its own behalf, try the
[worker example with Requests](testing.md#python-requests-example-with-oauth-20-client-credentials).

## Connect a React frontend to the Python callback

For a React app and Python backend on one origin, register the Python
callback, such as `https://app.example.com/auth/callback`. Route that
path to the BFF before the fallback that serves the React app.

1. Submit the [sign-in form](#call-it-from-the-browser) as a page
   navigation. Python generates the challenge and keeps the verifier.
2. Let the provider redirect the browser directly to Python. If the
   callback renders the React app, fix the route. Copying the code into
   a second API request loses the BFF's normal callback handling.
3. After the BFF finishes sign-in, load the UI and read `/auth/session`
   with `X-CSRF: 1`. Check `isAuthenticated` before rendering the user.
   Keep the client secret and tokens out of React state, URLs and web
   storage. For Django, [test two browsers](django.md#can-react-use-the-django-sign-in-session).

For more than one provider, first
[check the two registrations](adopt-with-your-current-provider.md#use-two-openid-connect-providers-in-python).
For a redirect loop, [test the callback](testing.md#test-a-server-side-callback)
before changing frontend state management.

## Test server-side PKCE in Python

`udibo-oauth2` implements the OAuth 2.0 authorization code flow with S256
PKCE. `DirectClient.login` saves a verifier in the pending request and
sends its [challenge](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2)
in the authorization URL. `handle_authorization_callback` consumes the
request and supplies the verifier to the token endpoint.

You can test those steps before configuring FastAPI. This example uses
a public client and an [in-process issuer](testing.md#test-an-app-that-signs-in-with-udibo).
A confidential backend also authenticates the client. Install the testing
extra in a Python 3.11+ environment.

```sh
python -m pip install "udibo-oauth2[testing]"
```

Save this as `check_pkce.py` and run `python check_pkce.py`.

```python
import asyncio
from urllib.parse import parse_qs, urlsplit

from udibo.oauth2.client import (
    DirectClient,
    MemoryAuthRequestStorage,
    MemoryRefreshTokenStorage,
)
from udibo.oauth2.http import Request
from udibo.oauth2.testing import FakeTenantClient, FakeTenantUser, create_fake_tenant


async def main() -> None:
    callback = "https://app.example/callback"
    tenant = await create_fake_tenant(issuer="https://issuer.example")
    await tenant.add_client(FakeTenantClient(id="web", redirect_uris=(callback,)))
    await tenant.add_user(FakeTenantUser(id="42", username="ada"))
    tenant.sign_in_as("42")
    pending = MemoryAuthRequestStorage()
    client = DirectClient(
        issuer=tenant.issuer,
        client_id="web",
        redirect_uri=callback,
        transport=tenant.transport,
        auth_request_storage=pending,
        refresh_token_storage=MemoryRefreshTokenStorage(),
    )

    login = await client.login(scope="openid")
    query = parse_qs(urlsplit(login.url).query, keep_blank_values=True)
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["code_challenge"][0]) == 43
    assert "code_verifier" not in query
    assert await pending.get(login.state) is not None

    redirect = await tenant.handle(Request(method="GET", url=login.url))
    location = redirect.header("location")
    assert location is not None
    returned = urlsplit(location)
    assert returned._replace(query="").geturl() == callback
    result = await client.handle_authorization_callback(returned.query)
    assert result.tokens.id_token is not None
    assert await pending.get(login.state) is None
    profile = await client.get_user_info()
    assert profile["sub"] == "42"
    print("S256 exchange complete")


asyncio.run(main())
```

Expect `S256 exchange complete`. The test checks that the verifier stays
out of the URL and that the pending record disappears after sign-in.
The callback method accepts the original query string or ordered pairs.
Pass the query from the registered callback route, preserving duplicates.
Keep the full URL and the token response out of logs.

The final `get_user_info()` makes an authorized GET to this issuer's
UserInfo endpoint using the access token. With an ID token present,
the client checks that the returned subject matches it. To call your
own notes API, request its scopes and use the
[separate service example](#when-the-api-is-a-separate-service).

If you also use Requests, [compare the user and worker GETs](testing.md#can-i-establish-an-oauth-session-with-python-requests).
The sign-in here does not set an authorization header on a separate
`requests.Session`.

Give each browser its own pending requests. This test uses memory for a
single process. A real app needs a refresh token store that survives
restarts, even when sign-in and the next request reach different workers.

## Mount the BFF

If Udibo handles sign-in, [register the backend as a confidential
client](use-udibo.md#what-you-need). Set `redirect_uri` to the full URL
of your app's `/auth/callback` route. The public client test above uses
`/callback`.

`Bff` takes a `DirectClient`, a session store and a store for pending
sign-ins. `bff.asgi(app)` serves `/auth/login`, `/auth/callback`,
`/auth/logout` and `/auth/session`, and passes every other request to `app`.

The encrypted cookie stores keep sessions and pending sign-ins in the browser,
sealed with your secret, so any number of instances can serve the app with no
shared storage. `key_context` binds the keys to this app; the client id is a
good value. Use `MemorySessionStore` for one process, or implement
`SessionStore` over your database when sessions must be revocable server-side.

Start `main.py` with the first Python block in [Protect an API](protect-an-api.md) through the definition of `resource_server`. Append this code after setting the four environment variables read below.

<!-- prelude
from udibo.oauth2.server import ResourceServer
from udibo.oauth2 import Client, User
from typing import cast
resource_server = cast("ResourceServer[Client, User]", None)
-->
```python no_run
import os

from fastapi import FastAPI

from udibo.oauth2.client import DirectClient
from udibo.oauth2.bff import (
    Bff,
    EncryptedCookieAuthRequestStorage,
    EncryptedCookieSessionStore,
)

client_id = os.environ["OAUTH_CLIENT_ID"]
cookie_secret = os.environ["COOKIE_SECRET"]  # 32 or more random bytes, kept secret
client = DirectClient(
    issuer=os.environ["OAUTH_ISSUER"],
    client_id=client_id,
    client_secret=os.environ["OAUTH_CLIENT_SECRET"],
    redirect_uri="https://app.example.com/auth/callback",
    scope="openid profile notes:read",
)
bff = Bff(
    client=client,
    session_store=EncryptedCookieSessionStore(secret=cookie_secret, key_context=client_id),
    auth_request_storage=EncryptedCookieAuthRequestStorage(
        secret=cookie_secret, key_context=client_id
    ),
    resource_server=resource_server,  # see "Protect your routes"
)

site = FastAPI()
app = bff.asgi(site)  # serve this, e.g. `uvicorn main:app`
```

Close the client at shutdown with `await client.aclose()`, for example in the
FastAPI lifespan. To check the redirect and session cookie locally,
[run the FastAPI callback test](fastapi.md#test-an-openid-connect-callback-in-fastapi).

## Protect your routes

`bff.protect(app, scope=...)` wraps an ASGI app so every request needs a live
session, or its own bearer token, whose access token your resource server
accepts (see [Protect an API](protect-an-api.md)). It refreshes the access
token when it is close to expiry and adds the new cookie to the answer. Mount
the protected app under the path it guards; the FastAPI `protect` dependency
then reads the context the BFF left without checking the token again.

Append these routes to `main.py` after `site` and `bff` are defined.

<!-- prelude
from fastapi import FastAPI
from udibo.oauth2.bff import Bff
from udibo.oauth2.server import ResourceServer
from udibo.oauth2 import Client, User
from typing import cast
bff = cast("Bff", None)
resource_server = cast("ResourceServer[Client, User]", None)
site = FastAPI()
-->
```python no_run
from typing import Annotated

from fastapi import Depends, FastAPI

from udibo.oauth2 import Client, User
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.server import AuthenticatedContext

api = FastAPI()
install_error_handler(api)
Reader = Annotated[
    AuthenticatedContext[Client, User], Depends(protect(resource_server, "notes:read"))
]


@api.get("/notes")
async def notes(auth: Reader) -> dict[str, str]:
    return {"user": auth.user.id if auth.user else ""}


site.mount("/api", bff.protect(api))
```

`bff.require_scope(app, scope)` adds a scope to part of a protected app. With
Django, use `bff_urls(bff)` and the `bff_protect(bff)` view decorator from
`udibo.oauth2.django`; with Flask, `bff_blueprint(bff)` and `bff_protect(bff)`
from `udibo.oauth2.flask`. Without a framework, `await bff.handle(request)`
answers the BFF's own routes and `await bff.authenticate(request)` checks any
other request.

## Call it from the browser

On the same origin, read the session with a GET after the callback.
A request to `/auth/session` that carries a session cookie must include
the BFF's CSRF header by default. A cross-origin page needs a CORS
preflight to send the custom header. The sign-in form needs no such
header.

```html
<form action="/auth/login" method="post"><button>Sign in</button></form>
<output id="session">Checking sign-in…</output>
<script type="module">
  const status = document.getElementById("session");
  try {
    const response = await fetch("/auth/session", { headers: { "X-CSRF": "1" } });
    if (!response.ok) throw new Error("Session check failed");
    const { isAuthenticated } = await response.json();
    if (typeof isAuthenticated !== "boolean") throw new Error("Invalid session");
    status.textContent = isAuthenticated ? "Signed in" : "Signed out";
  } catch {
    status.textContent = "Could not check sign-in";
  }
</script>
```

A signed-out visitor gets `{ "isAuthenticated": false, "user": null }`.
A failed request leaves the session state unknown. Use the same header
when you call `/api/notes` and when the user chooses to
[sign out](#sign-out). Check authorization on the server for every
protected operation.

## When the API is a separate service

When the API runs elsewhere, forward to it instead of checking tokens
in-process. `bff.proxy(target, strip_prefix=...)` returns an ASGI app that
reads the session, attaches the access token server-side, and sends the answer
back. When the API answers `401 invalid_token` to a request without a body, it
refreshes and retries once. The target is fixed when you build the proxy, so
the browser cannot choose where the token goes.

For a separate upstream, append this mount to `main.py` after the BFF setup.

<!-- prelude
from fastapi import FastAPI
from udibo.oauth2.bff import Bff
from typing import cast
bff = cast("Bff", None)
site = FastAPI()
-->
```python no_run
from udibo.oauth2.transport import AiohttpTransport

remote = bff.proxy(
    "https://api.internal.example.com/api",
    strip_prefix="/remote-api",
    # The default transport refuses private addresses; allow them for an
    # API on your own network.
    transport=AiohttpTransport(allow_private_network=True),
)
site.mount("/remote-api", remote)  # and `await remote.aclose()` at shutdown
```

Only a short list of request headers goes upstream, and the cookie, the CSRF
header and any `Authorization` the browser sent never do. Django and Flask
mount it with `bff_proxy(remote)`.

## Sign out

`POST /auth/logout` ends the BFF session and revokes its refresh token at the
provider (best effort). To end the provider's session too, so the next
sign-in shows its form, pass `rp_initiated_logout=True`; the BFF then
redirects to the provider's end-session endpoint. Providers that send
back-channel logout tokens can reach it when you pass
`backchannel_logout=BackchannelLogoutOptions()` with a session store that
implements `destroy_by_logout`.

A Python service that calls a BFF on a user's behalf, such as an end-to-end
test, uses `BffClient` from `udibo.oauth2.client`: it keeps the session cookie
and sends the CSRF header for you.

## Run it locally

The [`app-with-external-auth` example](../../examples/app-with-external-auth/README.md)
is this guide as a runnable app. It signs in at the development identity
provider on port 9000 by default, and forwards `/remote-api/*` to the
[`api-service` example](../../examples/api-service/README.md).

Browsers drop `Secure` cookies on plain `http://localhost` in some setups, so
for local development pass `cookie=BffCookieOptions(secure=False)` and keep
the default everywhere else. To develop against a provider without running
one, use [the local identity provider](run-a-local-identity-provider.md).
