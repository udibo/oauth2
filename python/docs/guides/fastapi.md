# Run an OAuth2 server in FastAPI

[Mount the authorization server](https://fastapi.tiangolo.com/advanced/sub-applications/)
at `/oauth2` and serve discovery at the
issuer's root. A client starting with `https://issuer.example` must be able
to find the token URL before it knows about your mount. A working
`POST /oauth2/token` alone will miss a broken discovery route.

Use this setup when your FastAPI app issues access tokens. If it only checks
tokens another service issues, [protect the API](protect-an-api.md) instead.

## Check the route a client will take

Install the FastAPI integration and [HTTPX](https://www.python-httpx.org/advanced/transports/#asgi-transport)
in a Python 3.11+ environment.

```sh
python -m pip install "udibo-oauth2[fastapi,testing]" httpx
```

Save this as `check_fastapi.py` and run `python check_fastapi.py`. The
worker and the issuer share a temporary secret. HTTPX sends requests directly
to the ASGI app, so the example needs no listener or network access.
The API and issuer share a token store. The worker asks for two different
scopes and tries both tokens on the same FastAPI route.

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

Use the POST URL from discovery. For this worker, HTTPX sends
`auth=("reports", secret)` as HTTP Basic and encodes `data={...}` as
a form. In another client, select Basic authentication and send
`grant_type=client_credentials` and the requested `scope` as
`application/x-www-form-urlencoded` fields. For `GET /reports`, send
only `Authorization: Bearer <access_token>` for authentication. Keep
the worker's secret at the token endpoint.

## Distinguish a denied request from a broken token endpoint

Both token requests succeed. FastAPI's `Depends` calls `protect` before
the handler runs. With just `reports:export`, the first request gets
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
