# Require an OAuth2 scope on a Django REST Framework view

Wrap `Reports.as_view()` with `protect(server, "reports:read")` in your
Django URLconf. The OAuth2 resource server checks the bearer token and
scope before Django REST Framework (DRF) dispatches the request to
`Reports.get`. A missing token gets a 401. A token for exporting reports
gets a 403 if it lacks read access.

This pattern suits a machine client calling a read-only API. To issue
tokens from Django, see [the token endpoint example](django.md).

## Test a protected APIView

Install the Django adapter and DRF in a Python 3.11+ environment.

```sh
python -m pip install "udibo-oauth2[django]" djangorestframework
```

Save the following as `check_reports.py` and run `python check_reports.py`.
It creates its own Django settings, URLconf and test token reader. The
two temporary bearer tokens have different scopes. Neither leaves the
process.

```python
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe

import django
from django.conf import settings
from django.test import Client as Browser
from django.urls import path

from udibo.oauth2 import Client, Scope, User
from udibo.oauth2.django import protect
from udibo.oauth2.models import Token
from udibo.oauth2.secret import Secret
from udibo.oauth2.server import ResourceServer, ResourceServerServices
from udibo.oauth2.sync import default_runner

settings.configure(
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["testserver"],
    SECRET_KEY=token_urlsafe(32),
    REST_FRAMEWORK={"UNAUTHENTICATED_USER": None},
)
django.setup()

from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

read = token_urlsafe(32)
export = token_urlsafe(32)


class Tokens:
    async def get_token(self, access_token: str, /) -> Token[Client, User] | None:
        if access_token not in (read, export):
            return None
        return Token(
            access_token=Secret(access_token),
            client=Client(id="worker"),
            scope=Scope("reports:read" if access_token == read else "reports:export"),
            access_token_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )


class Reports(APIView):
    authentication_classes = ()

    def get(self, request: Request) -> Response:
        return Response({"reports": 3})


server = ResourceServer(services=ResourceServerServices(token_service=Tokens()))
reports = protect(server, "reports:read")(Reports.as_view())
urlpatterns = [path("reports/", reports)]
http = Browser()
try:
    missing = http.get("/reports/", secure=True)
    assert missing.status_code == 401
    assert "Bearer" in missing["WWW-Authenticate"]
    denied = http.get("/reports/", secure=True, headers={"Authorization": f"Bearer {export}"})
    assert denied.status_code == 403
    assert "insufficient_scope" in denied["WWW-Authenticate"]
    allowed = http.get("/reports/", secure=True, headers={"Authorization": f"Bearer {read}"})
    assert allowed.status_code == 200
    assert allowed.json() == {"reports": 3}
    print(missing.status_code, denied.status_code, allowed.status_code)
finally:
    default_runner().close()
```

Expect `401 403 200`. Read the [bearer challenge](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1)
on the first two replies. The first asks for a token. The second reports
`insufficient_scope`, so renewing a token with the same export scope would
still fail. Only the read token reaches the reports endpoint.

## Connect your existing project

- Keep your own Django settings. Replace `Tokens` with a reader that
  [validates access tokens for your issuer and API](protect-an-api.md).
  Close the shared runner at process shutdown.
- [Wrap the view in the URLconf](https://docs.djangoproject.com/en/5.2/topics/class-based-views/intro/#decorating-in-urlconf)
  at every route that serves the protected data. Mounting the same view
  elsewhere without its wrapper would skip this check.
- This [APIView](https://www.django-rest-framework.org/api-guide/views/#class-based-views)
  sets `authentication_classes = ()` because the outer guard authenticates
  its machine caller. The guard does not assign a Django user to
  `request.user`. Keep your normal authentication and permission classes
  on views that rely on a person's session, and keep CSRF checks on
  cookie-authenticated requests.
