# Run an OAuth2 server in FastAPI

[Mount the authorization server](https://fastapi.tiangolo.com/advanced/sub-applications/)
at `/oauth2` and serve discovery at the
issuer's root. A client starting with `https://issuer.example` must be able
to find the token URL before it knows about your mount. A working
`POST /oauth2/token` alone will miss a broken discovery route.

Use this setup when your FastAPI app issues access tokens. If it only checks
tokens another service issues, [protect the API](protect-an-api.md) or
[try the permission example](#require-a-scope-and-a-permission-in-fastapi).
If another provider signs users in, [test an OpenID Connect callback
in FastAPI](#test-an-openid-connect-callback-in-fastapi).

## Check the route a client will take

Install the FastAPI integration and [HTTPX](https://www.python-httpx.org/advanced/transports/#asgi-transport)
in a Python 3.11+ environment.

```sh
python -m pip install "udibo-oauth2[fastapi,testing]" httpx
```

Save this as `check_fastapi.py` and run `python check_fastapi.py`. The
worker and the issuer share a temporary secret. HTTPX sends requests directly
to the ASGI app, so the example needs no listener or network access.
The API and issuer share a token store. The worker first checks that the
token endpoint rejects a JSON body. It then sends two form requests with
different scopes and tries both tokens on the same FastAPI route.

```python
import asyncio
from secrets import token_urlsafe
from typing import Annotated

import httpx
from fastapi import Depends, FastAPI
from starlette.routing import Route

from udibo.oauth2 import Client, User
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.http import Request
from udibo.oauth2.server import (
    AuthenticatedContext,
    AuthorizeAuthenticationRequest,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.testing import (
    MemoryAuthorizationServerClientSeed,
    MemoryAuthorizationServerGrants,
    create_memory_authorization_server,
)


async def deny_login(request: Request, auth: AuthorizeAuthenticationRequest[Client]) -> None:
    return None


async def main() -> None:
    issuer = "https://issuer.example"
    secret = token_urlsafe(32)
    worker = Client(id="reports", grants=("client_credentials",))
    fixture = await create_memory_authorization_server(
        issuer=issuer,
        scopes_supported=["reports:read", "reports:export"],
        grants=MemoryAuthorizationServerGrants(
            authorization_code=False, refresh_token=False, device_code=False
        ),
        clients=[MemoryAuthorizationServerClientSeed(client=worker, secret=secret)],
    )
    oauth = fixture.server.asgi_app(authenticate_user=deny_login)
    app = FastAPI()
    app.mount("/oauth2", oauth)
    discovery = "/.well-known/oauth-authorization-server"
    app.router.routes.append(Route(discovery, oauth))

    api = ResourceServer(
        services=ResourceServerServices(token_service=fixture.services.token_service)
    )
    install_error_handler(app)

    @app.get("/reports")
    async def reports(
        auth: Annotated[AuthenticatedContext[Client, User], Depends(protect(api, "reports:read"))],
    ) -> dict[str, str]:
        return {"client": auth.client.id}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=issuer) as client:
        metadata = await client.get(discovery)
        metadata.raise_for_status()
        document = metadata.json()
        assert document["issuer"] == issuer
        endpoint = document["token_endpoint"]
        assert endpoint == issuer + "/oauth2/token"

        malformed = await client.post(
            endpoint,
            auth=("reports", secret),
            json={"grant_type": "client_credentials", "scope": "reports:read"},
        )
        assert malformed.status_code == 400
        assert malformed.json()["error"] == "invalid_request"
        assert "access_token" not in malformed.json()

        async def fetch(scope: str) -> httpx.Response:
            token = await client.post(
                endpoint,
                auth=("reports", secret),
                data={"grant_type": "client_credentials", "scope": scope},
            )
            token.raise_for_status()
            assert token.json()["token_type"] == "Bearer"
            headers = {"Authorization": "Bearer " + token.json()["access_token"]}
            return await client.get("/reports", headers=headers)

        denied = await fetch("reports:export")
        assert denied.status_code == 403
        assert "insufficient_scope" in denied.headers["www-authenticate"]
        allowed = await fetch("reports:read")
        assert allowed.status_code == 200 and allowed.json() == {"client": "reports"}
        print(endpoint, denied.status_code, allowed.status_code)


asyncio.run(main())
```

Expect `https://issuer.example/oauth2/token 403 200`. The worker runs
without a person, so the callback denies interactive login.

## Match the token request in your HTTP client

### Why does the token endpoint reject JSON?

The first POST sends JSON. This server returns `400 invalid_request`
without issuing a token. The client credentials grant uses UTF-8 form
fields ([RFC 6749 §4.4.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4.2)).
To repeat the read request in HTTPX, change `json=` to `data=` for these
fields. Let the client encode the body and set the matching content
type. Changing the header alone leaves the body in JSON.

Use the POST URL from discovery. For this worker, HTTPX sends
`auth=("reports", secret)` as HTTP Basic and encodes `data={...}` as
a form. In another client, select Basic authentication and send
`grant_type=client_credentials` and the requested `scope` as
`application/x-www-form-urlencoded` fields. For `GET /reports`, send
only `Authorization: Bearer <access_token>` for authentication. Keep
the worker's secret at the token endpoint.

## Distinguish a denied request from a broken token endpoint

Both form requests succeed at the token endpoint. FastAPI's `Depends`
calls `protect` before the handler runs. With just `reports:export`, the
first API request gets
[403 and an insufficient scope challenge](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1).
The token with `reports:read` reaches the handler, which returns
the authenticated client ID. Keep the error handler
installed so callers receive the challenge.

The test shares the issuer's in-memory store with the API. For a separate
service, [verify a JWT or introspect an opaque token](protect-an-api.md)
instead. Restrict each client's allowed scopes when you configure the
issuer.

## Diagnose a 404 before changing the client

- If discovery returns 404, check that the exact well-known route reaches
  the OAuth app. Mounting at `/oauth2` alone puts it under the wrong prefix.
- If discovery succeeds but the token request returns 404, compare the
  advertised URL with the public mount. The test fixture advertises paths
  under `/oauth2`. When you build your own server, give it matching
  endpoint URLs. FastAPI does not rewrite discovery metadata for you.
- If another route answers either request, check registration order.
  Put the OAuth routes ahead of an application-wide catch-all.

For an app with people signing in, use the [full FastAPI example](../../examples/README.md).
Before deployment, [build the server with your own stores](host-an-authorization-server.md),
choose the grants you need and set the issuer from trusted configuration.

## Test an OpenID Connect callback in FastAPI

When another issuer signs people in, your FastAPI app acts as an OpenID
Connect client. The backend for frontend (BFF) handles the redirect and
keeps tokens on the server. The browser carries a session cookie.

With the FastAPI packages above, save this as `signin.py` and run
`python signin.py`. One HTTPX client keeps the cookies across the
redirects. A test issuer approves the sign-in in memory. No browser,
listener or external account is needed.

```python
import asyncio
from secrets import token_urlsafe
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI

from udibo.oauth2.bff import Bff, MemoryAuthRequestStorageFactory, MemorySessionStore
from udibo.oauth2.client import DirectClient
from udibo.oauth2.http import Request
from udibo.oauth2.testing import FakeTenantClient, FakeTenantUser, create_fake_tenant


async def main() -> None:
    site = FastAPI()

    @site.get("/")
    async def home() -> dict[str, str]:
        return {"page": "home"}

    origin = "https://app.example"
    callback = origin + "/auth/callback"
    tenant = await create_fake_tenant(issuer="https://login.example")
    secret = token_urlsafe(32)
    await tenant.add_client(FakeTenantClient(id="web", secret=secret, redirect_uris=(callback,)))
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
            scope="openid",
            session_store=MemorySessionStore(),
            auth_request_storage=MemoryAuthRequestStorageFactory(),
        )
        transport = httpx.ASGITransport(app=bff.asgi(site))
        async with httpx.AsyncClient(transport=transport, base_url=origin) as browser:
            login = await browser.get("/auth/login")
            assert login.status_code == 302
            approval = await tenant.handle(Request(method="GET", url=login.headers["location"]))
            location = approval.header("location")
            assert location is not None
            assert urlsplit(location)._replace(query="").geturl() == callback
            result = await browser.get(location)
            assert result.status_code == 302 and result.headers["location"] == "/"
            page = await browser.get("/")
            assert page.json() == {"page": "home"}
            session = await browser.get("/auth/session", headers={"X-CSRF": "1"})
            session.raise_for_status()
            account = session.json()
            assert account["isAuthenticated"] is True and account["user"]["sub"] == "42"
            print(login.status_code, result.status_code, session.status_code)


asyncio.run(main())
```

Expect `302 302 200` from the login, callback and session routes. Login
redirects to the issuer. After approval, the callback redirects to the
FastAPI home page. The session should identify the expected user. Anyone can
open the home page in this test. [Protect private API routes](protect-an-api.md)
separately.

If the issuer redirects to a 404, check that you served the result of
`bff.asgi(site)` and registered the exact callback URL. Keep the
`X-CSRF` header on the session request. Before deploying, [configure
the BFF for your app](add-sign-in.md#mount-the-bff) and check real
cookie settings in a browser.

## Require a scope and a permission in FastAPI

Use `require` when the API needs both an OAuth scope and an application
permission. In this example the scope `reports` lets the client request
reports. The account also needs `reports:read`.

Install the FastAPI packages above. Save this separate program as
`permissions.py` and run `python permissions.py`. The in-memory issuer
creates signed JWT access tokens for two users. The API verifies tokens
for its own audience using the configured issuer's public keys.

```python
import asyncio
from typing import Annotated

import httpx
from fastapi import Depends, FastAPI

from udibo.oauth2 import Client, RequireConditions, Scope, User
from udibo.oauth2.fastapi import install_error_handler, require
from udibo.oauth2.models import AccessTokenFormat
from udibo.oauth2.server import (
    AuthenticatedContext,
    JwksTokenReader,
    JwtAccessTokenClaims,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.testing import (
    FakeTenantClient,
    FakeTenantTokenRequest,
    FakeTenantUser,
    create_fake_tenant,
)


def client_for(claims: JwtAccessTokenClaims) -> Client:
    client_id = claims.get("client_id")
    if not client_id:
        raise ValueError("Expected a client ID")
    return Client(id=client_id)


async def main() -> None:
    audience = "https://reports.example"
    tenant = await create_fake_tenant(issuer="https://login.example")
    await tenant.add_client(
        FakeTenantClient(id="web", access_token_format=AccessTokenFormat.JWT, audience=audience)
    )
    await tenant.add_user(FakeTenantUser(id="1", username="eli"))
    await tenant.add_user(FakeTenantUser(id="2", username="jo", permissions=("reports:read",)))
    reader = JwksTokenReader[Client, User](
        issuer=tenant.issuer,
        audience=audience,
        transport=tenant.transport,
        get_client=client_for,
    )
    server = ResourceServer(services=ResourceServerServices(token_service=reader))
    rule = RequireConditions(scope=Scope("reports"), permission=("reports:read",))
    app = FastAPI()
    install_error_handler(app)

    @app.get("/reports")
    async def reports(
        auth: Annotated[AuthenticatedContext[Client, User], Depends(require(server, rule))],
    ) -> dict[str, str]:
        return {"client": auth.client.id}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=audience) as http:

        async def read(user: str, scope: str) -> httpx.Response:
            token = await tenant.issue_access_token(
                FakeTenantTokenRequest(client_id="web", user_id=user, scope=scope)
            )
            return await http.get("/reports", headers={"Authorization": f"Bearer {token}"})

        missing_permission = await read("1", "reports")
        missing_scope = await read("2", "profile")
        allowed = await read("2", "reports")
        assert missing_permission.status_code == 403
        assert missing_scope.status_code == 403
        assert "insufficient_scope" in missing_scope.headers["www-authenticate"]
        assert allowed.status_code == 200 and allowed.json() == {"client": "web"}
        print(missing_permission.status_code, missing_scope.status_code, allowed.status_code)


asyncio.run(main())
```

Expect `403 403 200`. Eli's token has the scope and lacks the permission.
Jo's first token has the permission and lacks the scope. Only Jo's
second token has both.

The fixture sets the claims explicitly. A different issuer may represent
permissions differently. Check the claims your API actually verifies.
A signed access token preserves the permissions it carried when issued.
If you need a fresh decision, [ask the provider](../quickstart.md#test-a-python-sign-in-and-a-permission-check)
when the user acts.

## Check MCP authentication in FastAPI

When FastAPI protects an HTTP endpoint at `https://notes.example/mcp`,
check the full URL as the token audience. A token for
`https://notes.example` alone should fail. Publish
[protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728)
that names the same resource. Tell the client where to find it in the
`WWW-Authenticate` challenge.

With the FastAPI packages above, save this as `check_mcp.py` and run
`python check_mcp.py`. HTTPX calls the app in memory. For this test, send
`Content-Type: application/json` exactly. The route accepts the access
token through the Authorization header and rejects form submissions.
The handler records one authorized request and returns 204 in place of
an MCP implementation.

```python
import asyncio
from collections.abc import Awaitable, Callable
from typing import Annotated

import httpx
from fastapi import Depends, FastAPI, Request, Response

from udibo.oauth2 import Client, RequireConditions, Scope, User
from udibo.oauth2.fastapi import install_error_handler, require
from udibo.oauth2.models import AccessTokenFormat
from udibo.oauth2.server import (
    AuthenticatedContext,
    JwksTokenReader,
    JwtAccessTokenClaims,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.testing import (
    FakeTenantClient,
    FakeTenantTokenRequest,
    FakeTenantUser,
    create_fake_tenant,
)


def client_for(claims: JwtAccessTokenClaims) -> Client:
    client_id = claims.get("client_id")
    if not client_id:
        raise ValueError("Expected a client ID")
    return Client(id=client_id)


async def main() -> None:
    origin = "https://notes.example"
    resource = origin + "/mcp"
    metadata = "/.well-known/oauth-protected-resource/mcp"
    tenant = await create_fake_tenant(issuer="https://login.example")
    for client, audience in [("notes", resource), ("other", origin)]:
        await tenant.add_client(
            FakeTenantClient(
                id=client,
                access_token_format=AccessTokenFormat.JWT,
                audience=audience,
            )
        )
    await tenant.add_user(FakeTenantUser(id="1", username="eli"))
    await tenant.add_user(FakeTenantUser(id="2", username="jo", permissions=("notes:read",)))
    reader = JwksTokenReader[Client, User](
        issuer=tenant.issuer,
        audience=resource,
        transport=tenant.transport,
        get_client=client_for,
    )
    server = ResourceServer(services=ResourceServerServices(token_service=reader))
    rule = RequireConditions(scope=Scope("notes"), permission=("notes:read",))
    app = FastAPI()
    install_error_handler(app)
    seen: list[str] = []

    @app.get(metadata)
    async def document() -> dict[str, str | list[str]]:
        return {
            "resource": resource,
            "authorization_servers": [tenant.issuer],
            "scopes_supported": ["notes"],
            "bearer_methods_supported": ["header"],
        }

    @app.middleware("http")
    async def challenge(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.url.path != "/mcp":
            return await call_next(request)
        if request.headers.get("content-type") != "application/json":
            return Response(status_code=415)
        response = await call_next(request)
        if response.status_code in (401, 403):
            original = response.headers.get("www-authenticate", "")
            if original.startswith("Bearer "):
                response.headers["WWW-Authenticate"] = (
                    original + f', resource_metadata="{origin}{metadata}"'
                )
        return response

    @app.post("/mcp", status_code=204)
    async def accept(
        auth: Annotated[AuthenticatedContext[Client, User], Depends(require(server, rule))],
    ) -> Response:
        seen.append(auth.client.id)
        return Response(status_code=204)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=origin) as http:
        first = await http.post("/mcp", json={})
        assert first.status_code == 401
        header = first.headers["www-authenticate"]
        assert header.startswith("Bearer ")
        assert (
            'resource_metadata="https://notes.example/.well-known/oauth-protected-resource/mcp"'
            in header
        )
        reply = await http.get("/.well-known/oauth-protected-resource/mcp")
        assert reply.status_code == 200
        assert reply.json() == {
            "resource": "https://notes.example/mcp",
            "authorization_servers": ["https://login.example"],
            "scopes_supported": ["notes"],
            "bearer_methods_supported": ["header"],
        }

        async def read(client: str, user: str, scope: str) -> httpx.Response:
            token = await tenant.issue_access_token(
                FakeTenantTokenRequest(client_id=client, user_id=user, scope=scope)
            )
            return await http.post("/mcp", json={}, headers={"Authorization": f"Bearer {token}"})

        origin_only = await read("other", "2", "notes")
        missing_permission = await read("notes", "1", "notes")
        missing_scope = await read("notes", "2", "profile")
        assert origin_only.status_code == 401
        assert "invalid_token" in origin_only.headers["www-authenticate"]
        assert missing_permission.status_code == 403
        assert missing_scope.status_code == 403
        assert "insufficient_scope" in missing_scope.headers["www-authenticate"]
        assert (await http.post("/mcp", data={"message": "wrong format"})).status_code == 415
        assert not seen
        allowed = await read("notes", "2", "notes")
        assert allowed.status_code == 204
        assert seen == ["notes"]
        replies = (first, reply, origin_only, missing_permission, missing_scope, allowed)
        print(*(r.status_code for r in replies))


asyncio.run(main())
```

Expect `401 200 401 403 403 204`.

| Check | Expected result |
| --- | --- |
| No token, then a GET at the advertised metadata URL | 401 with the challenge, then 200 with the resource and issuer |
| Valid token for the origin alone | 401 with `invalid_token` |
| Correct audience and scope, missing `notes:read` | 403 |
| Correct audience and permission, missing the `notes` scope | 403 with `insufficient_scope` |
| Full URL, scope and permission | 204 and exactly one handler call |

The app adds `resource_metadata` to the Bearer challenge. The FastAPI
dependency checks the token, scope and permission. The `notes` scope and
`notes:read` permission belong to this example.

In a real deployment, validate the request origin, handle the MCP
protocol and check access to each tool and record. For a separate
[Python SDK exercise](https://www.udibo.com/docs/identity/mcp-sdk-python#how-the-python-mcp-client-tests-a-refused-call),
call a write tool as a reader and check that the data stays unchanged.
