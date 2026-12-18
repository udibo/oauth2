# Add an OAuth2 server endpoint to Django

Use `endpoint_view` to mount the OAuth token endpoint at a specific Django
URL. This lets an existing project keep its URL layout and [CSRF protection](https://docs.djangoproject.com/en/5.2/ref/csrf/)
for ordinary forms. A service calling the token endpoint authenticates
with its client registration.

For the receiving API, [check bearer scopes on a Django REST Framework
view](django-rest-framework.md).

## Test a token request with CSRF checks enabled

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
    path("oauth2/token", endpoint_view(fixture.server, Endpoint.TOKEN)),
]
browser = Browser(enforce_csrf_checks=True)
try:
    form = browser.post("/profile/", secure=True)
    assert form.status_code == 403
    basic = base64.b64encode(f"reports:{secret}".encode()).decode()
    token = browser.post(
        "/oauth2/token",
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
The OAuth view handles the protocol request separately. The worker sends
its client credentials over HTTP Basic and receives a bearer token. The
example sends neither request over the network.

## Fit the route into an existing project

Use the `path` entry in your URLconf with a server backed by shared stores.
Keep Django's CSRF middleware and the normal checks on your login and
consent forms. Avoid adding a trailing slash to just one side of the
exchange. The URL advertised in metadata must match the POST route exactly.

For the complete endpoint set, use `authorization_server_urls` with your
own sign-in callback. [Host an authorization server](host-an-authorization-server.md)
covers the callback, client records and grants. Run the [store contracts](testing.md)
before replacing the in-memory services. Close the shared runner only
when the process has finished using it.
