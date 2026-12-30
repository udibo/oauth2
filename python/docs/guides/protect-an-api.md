# Protect an API

A resource server accepts access tokens and answers only the requests they
allow. This guide builds a FastAPI API that checks tokens from your issuer,
requires a scope per route, and reads who called. The same server protects
any ASGI app, Django or Flask, and works without a framework through
`ResourceServer.authenticate`.

You need the issuer's URL and the audience your API's tokens carry. With
Udibo, the issuer is your tenant's issuer and the audience is the API's
identifier; with your own authorization server, they are what you configured
there.

```sh
pip install "udibo-oauth2[fastapi]"
```

## Check JWT access tokens

`JwksTokenReader` verifies JWT access tokens (RFC 9068) against the issuer's
published keys. `get_client` and `get_user` turn the verified claims into your
own client and user; a client-credentials token names no user. The reader
fetches the issuer's metadata and keys over an `AiohttpTransport`, which
refuses private network addresses unless you allow them.

`protect(resource_server, scope)` is a FastAPI dependency: it answers a request
with no token, or an unknown or expired one, with `401` and a
`WWW-Authenticate` challenge (RFC 6750), and a token without the scope with
`403 insufficient_scope`. `install_error_handler` sends those answers as the
resource server built them.

Save the following as `app.py`.

```python no_run
from typing import Annotated

from fastapi import Depends, FastAPI

from udibo.oauth2 import Client, User
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.server import (
    AuthenticatedContext,
    JwksTokenReader,
    JwtAccessTokenClaims,
    ResourceServer,
    ResourceServerServices,
)


def client_of(claims: JwtAccessTokenClaims) -> Client:
    return Client(id=str(claims.get("client_id")))


def user_of(claims: JwtAccessTokenClaims) -> User | None:
    # A client-credentials token names the client as its subject.
    subject = claims.get("sub")
    return None if subject == claims.get("client_id") else User(id=str(subject))


tokens = JwksTokenReader(
    issuer="https://auth.example.com",
    audience="https://api.example.com",
    get_client=client_of,
    get_user=user_of,
)
resource_server = ResourceServer(
    services=ResourceServerServices(token_service=tokens), realm="Example API"
)

app = FastAPI()
install_error_handler(app)
Profile = Annotated[
    AuthenticatedContext[Client, User], Depends(protect(resource_server, "profile"))
]


@app.get("/api/me")
async def me(auth: Profile) -> dict[str, str | None]:
    return {
        "client": auth.client.id,
        "user": auth.user.id if auth.user else None,
        "scope": None if auth.scope is None else str(auth.scope),
    }
```

Install Uvicorn with `pip install uvicorn` and run `uvicorn app:app`.

## Check opaque tokens by introspection

When the issuer hands out opaque access tokens, or you want revocation to
take effect at once, ask the issuer about each token (RFC 7662) with
`IntrospectionTokenReader`. Your API authenticates to the introspection
endpoint as a client of its own. Swap it in for the JWKS reader above; the
rest stays the same.

In `app.py`, set `INTROSPECTION_SECRET` in the environment and use this in place of the token reader setup.

<!-- prelude
from os import environ as _environ
_environ.setdefault("INTROSPECTION_SECRET", "example-secret")
-->
```python
import os

from udibo.oauth2 import Client, User
from udibo.oauth2.models import IntrospectionResponse
from udibo.oauth2.server import IntrospectionTokenReader


def client_of(answer: IntrospectionResponse) -> Client:
    client_id = answer.get("client_id")
    if not client_id:
        raise ValueError("the introspection answer names no client")
    return Client(id=client_id)


def user_of(answer: IntrospectionResponse) -> User | None:
    subject = answer.get("sub")
    return User(id=subject) if subject else None


tokens = IntrospectionTokenReader(
    introspection_endpoint="https://auth.example.com/oauth2/introspect",
    client_id="my-api",
    client_secret=os.environ["INTROSPECTION_SECRET"],
    get_client=client_of,
    get_user=user_of,
)
```

The reader asks on every request, so a revoked token stops working at once. If
the issuer's load matters, `cache_ttl=timedelta(seconds=30)` reuses an active answer for up to the
time you set, at most five minutes and never past the token's `exp`. For that
long, a token that was revoked, or whose user lost a permission, still works.

`CombinedTokenReader(jwt=..., introspection=...)`
accepts both: it sends a token shaped like a JWT whose header `typ` it expects
to the JWT reader, and every other token to introspection. A JWT the JWT
reader refuses is refused, not introspected.

## Require more on some routes

`protect` checks a scope. `require` checks a `RequireConditions`: a scope, and
roles, permissions or an organization from the token's authorization claims.
Every condition given must hold.

Append this to the end of `app.py`, then add `app.include_router(router)` to register both routes.

<!-- prelude
from typing import cast
from udibo.oauth2 import Client, User
from udibo.oauth2.server import ResourceServer
resource_server = cast("ResourceServer[Client, User]", None)
-->
```python no_run
from typing import Annotated

from fastapi import APIRouter, Depends

from udibo.oauth2 import Client, RequireConditions, User
from udibo.oauth2.fastapi import protect, require
from udibo.oauth2.scope import Scope
from udibo.oauth2.server import AuthenticatedContext

router = APIRouter()
Reader = Annotated[AuthenticatedContext[Client, User], Depends(protect(resource_server))]
Writer = Annotated[
    AuthenticatedContext[Client, User],
    Depends(
        require(
            resource_server,
            RequireConditions(scope=Scope("items:write"), permission=("items.create",)),
        )
    ),
]


@router.get("/items")
async def list_items(auth: Reader) -> list[str]:
    return ["first"]


@router.post("/items")
async def create_item(auth: Writer) -> str:
    return "created"
```

A token's scope says what the user let the client do; it does not say the
user owns a given record. Check ownership in your handler.

## Without FastAPI

`resource_server.asgi_middleware(app, scope=...)` protects every request to
any ASGI app (Starlette, Litestar, Quart), and leaves the accepted token in
the ASGI scope under `udibo.oauth2.server.ASGI_CONTEXT_KEY`. Django has `udibo.oauth2.django.protect` and
`require` as view decorators, and Flask `udibo.oauth2.flask.protect` and
`require`; each leaves the accepted token for its module's `get_context`.
Try [a scoped Django REST Framework view](django-rest-framework.md).
In Flask, [check JWTs from a separate issuer](flask.md#check-jwt-access-tokens-from-a-separate-issuer-in-flask)
or [test a shared token store before and after revocation](flask.md#test-access-again-after-revocation).

`ResourceServer` itself works on `udibo.oauth2.http.Request` and `Response`,
so any framework can use it. `authenticate` reads the token from the
`Authorization` header or a form body and checks an optional scope;
`handle_auth_error` turns a refusal into its `401` or `403` answer with the
challenge.

```python
from udibo.oauth2 import Client, User
from udibo.oauth2.http import Request, Response
from udibo.oauth2.scope import Scope
from udibo.oauth2.server import ResourceServer


async def handle(server: ResourceServer[Client, User], request: Request) -> Response:
    try:
        auth = await server.authenticate(request, Scope("profile"))
    except Exception as error:  # noqa: BLE001 - every refusal has its own answer
        return server.handle_auth_error(error)
    return Response(status=200, body=f"hello {auth.client.id}".encode())
```

## Verify JWT access tokens in Starlette

Wrap a [Starlette sub-application](https://github.com/Kludex/starlette/blob/main/docs/routing.md)
with the resource server before mounting it. Requests under `/api` must
pass token validation and hold `reports:read` before the handler runs.
Routes on the parent application outside that mount need their own policy.

With Python 3.12 or later, run `pip install udibo-oauth2 starlette httpx`.
Save this as `reports.py` and run `python reports.py`. A test tenant issues
signed JWT access tokens. Its transport answers the reader's discovery
and key requests. A separate HTTPX transport calls the API in process.

```python
import asyncio

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from udibo.oauth2 import Client, User
from udibo.oauth2.models import AccessTokenFormat
from udibo.oauth2.scope import Scope
from udibo.oauth2.server import (
    ASGI_CONTEXT_KEY,
    JwksTokenReader,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.testing import (
    FakeTenantClient,
    FakeTenantTokenRequest,
    FakeTenantUser,
    create_fake_tenant,
)


async def reports(request: Request) -> JSONResponse:
    context = request.scope[ASGI_CONTEXT_KEY]
    return JSONResponse({"client": context.client.id})


async def check() -> None:
    audience = "https://reports.example"
    tenant = await create_fake_tenant(issuer="https://issuer.example")
    await tenant.add_user(FakeTenantUser(id="42", username="ada"))
    for name, api in (("web", audience), ("billing", "https://billing.example")):
        await tenant.add_client(
            FakeTenantClient(id=name, access_token_format=AccessTokenFormat.JWT, audience=api)
        )
    reader = JwksTokenReader[Client, User](
        issuer=tenant.issuer,
        audience=audience,
        get_client=lambda claims: Client(id=str(claims.get("client_id"))),
        transport=tenant.transport,
    )
    server = ResourceServer(services=ResourceServerServices(token_service=reader))
    routes = Starlette(routes=[Route("/reports", reports)])
    private = server.asgi_middleware(routes, scope=Scope("reports:read"))
    app = Starlette(routes=[Mount("/api", app=private)])

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=audience) as http:

        async def read(name: str, scope: str) -> httpx.Response:
            token = await tenant.issue_access_token(
                FakeTenantTokenRequest(client_id=name, user_id="42", scope=scope)
            )
            return await http.get("/api/reports", headers={"Authorization": f"Bearer {token}"})

        other = await read("billing", "reports:read")
        assert other.status_code == 401
        assert "invalid_token" in other.headers["www-authenticate"]
        denied = await read("web", "reports:export")
        assert denied.status_code == 403
        assert "insufficient_scope" in denied.headers["www-authenticate"]
        answer = await read("web", "reports:read")
        assert answer.status_code == 200 and answer.json() == {"client": "web"}
        print(other.status_code, denied.status_code, answer.status_code)


asyncio.run(check())
```

The program prints `401 403 200`. The first token includes the required scope
but names the billing API as its audience. The second names this API but
allows only export. Only the third reaches `reports`, which reads the verified
client from the ASGI scope.

For a live API, configure the trusted issuer and audience independently of
the incoming token. Remove the fixture transport to let the reader contact
the issuer over HTTPS. See [JWT verification](#check-jwt-access-tokens)
for the client and user mapping callbacks.

For two APIs with the same scope name, [test each token against both
audiences](testing.md#can-two-apis-use-the-same-scope). Check which app
may call the route after validating the token.

## Test it

Build the server over a `TokenReader` of your own in tests, so no issuer is
needed, and call the app in process. This test runs as written:

```python
import asyncio
from datetime import UTC, datetime, timedelta
from typing import Annotated

import httpx
from fastapi import Depends, FastAPI

from udibo.oauth2 import Client, User
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.models import Token
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret
from udibo.oauth2.server import AuthenticatedContext, ResourceServer, ResourceServerServices


class Tokens:
    """Accepts one token, as a test double for the real reader."""

    async def get_token(self, access_token: str, /) -> Token[Client, User] | None:
        if access_token != "good-token":
            return None
        return Token(
            access_token=Secret(access_token),
            client=Client(id="app"),
            user=User(id="alice"),
            scope=Scope("profile"),
            access_token_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )


server = ResourceServer(services=ResourceServerServices(token_service=Tokens()))
app = FastAPI()
install_error_handler(app)
Profile = Annotated[AuthenticatedContext[Client, User], Depends(protect(server, "profile"))]


@app.get("/api/me")
async def me(auth: Profile) -> dict[str, str]:
    return {"user": auth.user.id if auth.user else ""}


async def check() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
        assert (await http.get("/api/me")).status_code == 401
        refused = await http.get("/api/me", headers={"authorization": "Bearer bad"})
        assert refused.status_code == 401
        answer = await http.get("/api/me", headers={"authorization": "Bearer good-token"})
        assert answer.json() == {"user": "alice"}


asyncio.run(check())
```

[Test your integration](testing.md) covers an in-process authorization server
when you want real tokens. The [Python Requests example](testing.md#python-requests-example-with-oauth-20-client-credentials)
uses the same session for two GETs. It checks which request carries a bearer
token and what happens when the API requires a different scope.

## When the API is a separate service

A browser app should not hold access tokens. Its backend-for-frontend keeps
them and either checks them in process with the routes above or forwards calls
to a separate API with the session's token attached. See
[Sign users in](add-sign-in.md).

## Also see

- DPoP-bound tokens (RFC 9449): `ResourceServer(dpop=DpopOptions(...), origin=...)`.
  Without `dpop` a bound token sent as `Bearer` is refused;
  `accept_bound_tokens_as_bearer=True` turns that off for an API that cannot
  check proofs yet.
- Answering errors as Problem Details (RFC 9457): `ResourceServer(error_format="problem-details")`.
