# Add an OAuth2 server endpoint to Django

Use `endpoint_view` to mount the OAuth token endpoint at a specific Django
URL. This lets an existing project keep its URL layout and [CSRF protection](https://docs.djangoproject.com/en/5.2/ref/csrf/)
for ordinary forms. A service calling the token endpoint authenticates
with its client registration.

For the receiving API, [check bearer scopes on a Django REST Framework
view](django-rest-framework.md). If another provider signs users in,
[test the callback in Django](#test-sign-in-through-django). For a React
frontend, [check which browser has a session](#can-react-use-the-django-sign-in-session).

## Test a token request with CSRF checks enabled

A client starting with the issuer URL needs to find the token endpoint.
Serve the OAuth metadata at `/.well-known/oauth-authorization-server`
and the token view at `/oauth2/token`. The test reads the advertised
URL, checks it against the expected issuer and path, then posts to it.

Install the Django integration in a Python 3.11+ environment.

```sh
python -m pip install "udibo-oauth2[django,testing]"
```

Save this standalone check as `check_django.py` and run
`python check_django.py`. It configures its own Django settings and URLconf.
Keep those settings out of an existing project.

```python
import base64
import json
from secrets import token_urlsafe

import django
from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.test import Client as Browser
from django.urls import path

from udibo.oauth2 import Client
from udibo.oauth2.django import endpoint_view
from udibo.oauth2.endpoints import Endpoint
from udibo.oauth2.sync import default_runner
from udibo.oauth2.testing import (
    MemoryAuthorizationServerClientSeed,
    create_memory_authorization_server,
)

settings.configure(
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["testserver"],
    SECRET_KEY=token_urlsafe(32),
    MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
)
django.setup()


def profile(request: HttpRequest) -> HttpResponse:
    return HttpResponse("Saved")


secret = token_urlsafe(32)
worker = Client(id="reports", grants=("client_credentials",))
runner = default_runner()
fixture = runner.run(
    create_memory_authorization_server(
        issuer="https://testserver",
        clients=[MemoryAuthorizationServerClientSeed(client=worker, secret=secret)],
    )
)
urlpatterns = [
    path("profile/", profile),
    path(
        ".well-known/oauth-authorization-server", endpoint_view(fixture.server, Endpoint.METADATA)
    ),
    path("oauth2/token", endpoint_view(fixture.server, Endpoint.TOKEN)),
]
browser = Browser(enforce_csrf_checks=True)
try:
    form = browser.post("/profile/", secure=True)
    assert form.status_code == 403
    metadata = browser.get("/.well-known/oauth-authorization-server", secure=True)
    assert metadata.status_code == 200
    document = json.loads(metadata.content)
    assert document["issuer"] == "https://testserver"
    endpoint = document["token_endpoint"]
    assert endpoint == "https://testserver/oauth2/token"
    basic = base64.b64encode(f"reports:{secret}".encode()).decode()
    token = browser.post(
        endpoint,
        "grant_type=client_credentials",
        secure=True,
        content_type="application/x-www-form-urlencoded",
        headers={"Authorization": "Basic " + basic},
    )
    assert token.status_code == 200
    assert json.loads(token.content)["token_type"] == "Bearer"
    print(form.status_code, token.status_code)
finally:
    runner.close()
```

Expect `403 200`. Django refuses the profile form without a CSRF token.
The advertised token URL matches the Django route. The worker sends
its client credentials over HTTP Basic and receives a bearer token.
All three requests stay inside the test process.

## Fit the route into an existing project

Use the `path` entry in your URLconf with a server backed by shared stores.
Keep Django's CSRF middleware and the normal checks on your login and
consent forms. Avoid adding a trailing slash to just one side of the
exchange. The URL advertised in metadata must match the POST route exactly.

This test covers OAuth metadata and a worker token. To issue ID tokens
for user sign-in, [turn on OpenID Connect](host-an-authorization-server.md#turn-on-openid-connect)
and check `/.well-known/openid-configuration` separately.

For the complete endpoint set, use `authorization_server_urls` with your
own sign-in callback. [Host an authorization server](host-an-authorization-server.md)
covers the callback, client records and grants. Run the [store contracts](testing.md)
before replacing the in-memory services. Close the shared runner only
when the process has finished using it.

## Implement an OAuth authorization endpoint in Django

When Django is the issuer, mount `Endpoint.AUTHORIZATION` at the path
clients find in your issuer metadata. Supply an `authenticate_user`
callback to identify the person signing in.

Save this separate program as `check_authorize.py` and run
`python check_authorize.py` in the environment above. The test simulates
an existing sign-in for a single user. Never use the fixed identity in
a deployed view.

```python
from secrets import token_urlsafe
from urllib.parse import parse_qs, urlsplit

import django
from django.conf import settings
from django.test import Client as Browser
from django.urls import path

from udibo.oauth2 import Client, User, pkce
from udibo.oauth2.django import endpoint_view
from udibo.oauth2.endpoints import Endpoint
from udibo.oauth2.http import Request
from udibo.oauth2.server import AuthenticatedUser, AuthorizeAuthenticationRequest
from udibo.oauth2.sync import default_runner
from udibo.oauth2.testing import (
    MemoryAuthorizationServerClientSeed,
    MemoryAuthorizationServerUserSeed,
    create_memory_authorization_server,
)

settings.configure(
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["testserver"],
    SECRET_KEY=token_urlsafe(32),
    MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
)
django.setup()

callback = "https://app.example/callback"
app = Client(id="web", grants=("authorization_code",), redirect_uris=(callback,))
user = User(id="1", username="ada")


async def signed_in_fixture(
    request: Request, flow: AuthorizeAuthenticationRequest[Client], /
) -> AuthenticatedUser[User]:
    assert flow.client.id == app.id
    return AuthenticatedUser(user=user)  # Test fixture only.


runner = default_runner()
fixture = runner.run(
    create_memory_authorization_server(
        issuer="https://testserver",
        clients=[MemoryAuthorizationServerClientSeed(client=app)],
        users=[MemoryAuthorizationServerUserSeed(user=user, password=token_urlsafe(32))],
    )
)
authorize = endpoint_view(
    fixture.server, Endpoint.AUTHORIZATION, authenticate_user=signed_in_fixture
)
metadata = endpoint_view(fixture.server, Endpoint.METADATA)
urlpatterns = [
    path(".well-known/oauth-authorization-server", metadata),
    path("oauth2/authorize", authorize),
]
browser = Browser(enforce_csrf_checks=True)
try:
    discovery = browser.get("/.well-known/oauth-authorization-server", secure=True)
    assert discovery.status_code == 200
    url = discovery.json()["authorization_endpoint"]
    assert url == "https://testserver/oauth2/authorize"
    state = pkce.generate_state()
    verifier = pkce.generate_code_verifier()
    result = browser.get(
        urlsplit(url).path,
        {
            "client_id": app.id,
            "redirect_uri": callback,
            "response_type": "code",
            "state": state,
            "code_challenge_method": "S256",
            "code_challenge": pkce.s256_challenge(verifier),
        },
        secure=True,
    )
    assert result.status_code == 302
    returned = urlsplit(result["Location"])
    assert returned._replace(query="").geturl() == callback
    query = parse_qs(returned.query)
    assert query["state"] == [state] and query["code"][0]
    print(discovery.status_code, result.status_code, returned.path)
finally:
    runner.close()
```

Expect `200 302 /callback`. The Django test client reads the authorization
URL from metadata and sends it a request with an S256 PKCE challenge.
The issuer redirects to the registered callback with a code and the
original state. The example stops before following the redirect or
exchanging the code. It mounts only the two routes it tests.

In an application, [check the user's session and consent](host-an-authorization-server.md#sign-users-in-for-authorize)
before issuing a code. Keep CSRF protection on the login and consent
forms.

## Test sign-in through Django

Use `bff_urls` to let a Django application act as an OpenID Connect
client. The backend for frontend (BFF) starts authorization, receives
the callback and keeps tokens on the server. A browser gets a session
cookie.

Using the Django packages above, save this separate program as
`redirect.py` and run `python redirect.py`. The Django test client
keeps cookies between requests. Only the request to the test provider
bypasses Django. It goes directly to the in-memory issuer.

```python
import asyncio
import json
from secrets import token_urlsafe
from urllib.parse import urlsplit

import django
from django.conf import settings
from django.test import AsyncClient
from django.urls import URLPattern

from udibo.oauth2.bff import Bff, MemoryAuthRequestStorageFactory, MemorySessionStore
from udibo.oauth2.client import DirectClient
from udibo.oauth2.django import bff_urls
from udibo.oauth2.http import Request
from udibo.oauth2.testing import FakeTenantClient, FakeTenantUser, create_fake_tenant

settings.configure(
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["testserver"],
    SECRET_KEY=token_urlsafe(32),
)
django.setup()
urlpatterns: list[URLPattern] = []


async def main() -> None:
    tenant = await create_fake_tenant(issuer="https://login.example")
    callback = "https://testserver/auth/callback"
    secret = token_urlsafe(32)
    await tenant.add_client(FakeTenantClient(id="web", redirect_uris=(callback,), secret=secret))
    await tenant.add_user(FakeTenantUser(id="42", username="ada"))
    tenant.sign_in_as("42")
    async with DirectClient(
        issuer=tenant.issuer,
        client_id="web",
        client_secret=secret,
        redirect_uri=callback,
        transport=tenant.transport,
    ) as client:
        bff = Bff(
            client=client,
            auth_request_storage=MemoryAuthRequestStorageFactory(),
            session_store=MemorySessionStore(),
            scope="openid",
        )
        urlpatterns.extend(bff_urls(bff))
        browser = AsyncClient()
        login = await browser.get("/auth/login?return_to=/notes", secure=True)
        assert login.status_code == 302
        redirect = await tenant.handle(Request(method="GET", url=login["Location"]))
        location = redirect.header("location")
        assert location is not None
        returned = urlsplit(location)
        assert returned._replace(query="").geturl() == callback
        response = await browser.get(location, secure=True)
        assert response.status_code == 302 and response["Location"] == "/notes"
        denied = await browser.get("/auth/session", secure=True)
        assert denied.status_code == 403
        headers = {"X-CSRF": "1"}
        current = await browser.get("/auth/session", secure=True, headers=headers)
        assert current.status_code == 200
        account = json.loads(current.content)
        assert account["isAuthenticated"] is True and account["user"]["sub"] == "42"
        other = await AsyncClient().get("/auth/session", secure=True, headers=headers)
        assert other.status_code == 200
        assert json.loads(other.content) == {"isAuthenticated": False, "user": None}
        print(response["Location"], denied.status_code, current.status_code)


asyncio.run(main())
```

Expect `/notes 403 200`. The callback redirects to the requested
application page. The test checks the destination without following
the redirect. Once the session cookie exists, a read of
`/auth/session` without the BFF's CSRF header gets 403. With the
header, the response identifies the signed-in user. A separate browser
sends the same header and gets 200 with `isAuthenticated: false`. The
header alone cannot identify a user.

## Can React use the Django sign-in session?

Yes, when Django hosts the BFF and the React app shares its origin.
Route `/auth/callback` to Django. After the redirect to your app,
[read the session](add-sign-in.md#call-it-from-the-browser) with
`GET /auth/session`. The browser sends the session cookie. Use
`isAuthenticated` to choose what to display. A 200 response can
describe a signed-out visitor.

The TypeScript [React client](../../../typescript/docs/guides/react.md#provide-the-client-once)
uses `BffClient` for this setup. By default, `getSession()` sends
`X-CSRF: 1` on the session request. The test above uses that same
header in Django. It does not run React or exercise browser cookie
settings.

This test verifies a BFF session. It does not authenticate Django's
`request.user` or grant access to any API route. Keep Django's CSRF
middleware for your forms. In a multi-worker deployment,
[share the session and pending request stores](add-sign-in.md#mount-the-bff)
so the callback can land on another worker.
