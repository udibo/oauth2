# udibo-oauth2

OAuth 2.0 and OpenID Connect for Python 3.11 and later: protect your API as a
resource server, sign users in as a client, and run your own authorization
server when you need one.

This is the Python port of [`@udibo/oauth2`](https://jsr.io/@udibo/oauth2).
Like the TypeScript, Rust and Go packages, it is
held to the shared [spec](https://github.com/udibo/oauth2/tree/main/spec) and
[conformance suite](https://github.com/udibo/oauth2/tree/main/conformance), so
the protocol behaves the same in every language.

The distribution is [`udibo-oauth2`](https://pypi.org/project/udibo-oauth2/)
on PyPI; import it as `from udibo import oauth2`.

```sh
pip install udibo-oauth2
```

Extras add framework adapters and optional services: `fastapi`, `django`,
`flask`, `identity` (Argon2 password hashing) and `testing` (the pytest
contract kit), for example `pip install "udibo-oauth2[fastapi]"`. Each
release lists what it contains in the
[changelog](https://github.com/udibo/oauth2/blob/main/python/CHANGELOG.md).

Before updating, follow the [0.x upgrade steps for Python](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

## Try a Python OAuth2 server in 20 lines

Save this as `issuer.py` and run `python issuer.py`. It checks the metadata
that a client reads to find the token endpoint. The in-memory authorization
server handles the request directly, so the check needs no listener,
account or network access.

```python
import asyncio
import json

from udibo.oauth2.http import Request
from udibo.oauth2.testing import create_memory_authorization_server


async def main() -> None:
    issuer = "https://issuer.example"
    oauth = await create_memory_authorization_server(issuer=issuer)
    url = issuer + "/.well-known/oauth-authorization-server"
    response = await oauth.server.handle_metadata_request(Request(method="GET", url=url))
    assert response.status == 200
    metadata = json.loads(response.body)
    assert metadata["issuer"] == issuer
    assert metadata["token_endpoint"] == issuer + "/oauth2/token"
    print(metadata["token_endpoint"])


asyncio.run(main())
```

Expect `https://issuer.example/oauth2/token`. The test fixture advertises a
URL. Your application must also serve that route. Choose the example that
checks what a client will see in your framework.

| What to check | Guide |
| --- | --- |
| Discovery and token requests on a mounted ASGI app | [FastAPI](https://github.com/udibo/oauth2/blob/main/python/docs/guides/fastapi.md) |
| A token view alongside CSRF-protected forms | [Django](https://github.com/udibo/oauth2/blob/main/python/docs/guides/django.md) |
| A protected APIView and a scope challenge | [Django REST Framework](https://github.com/udibo/oauth2/blob/main/python/docs/guides/django-rest-framework.md) |
| Introspection before and after revocation | [Flask](https://github.com/udibo/oauth2/blob/main/python/docs/guides/flask.md) |

To run an OpenID Connect provider in Python, configure signing keys for
ID tokens and choose persistent storage. See
[Host an authorization server](https://github.com/udibo/oauth2/blob/main/python/docs/guides/host-an-authorization-server.md).

The [Python quickstart](https://www.udibo.com/docs/oauth2/python/quickstart)
runs a sign-in flow and a protected API locally. If you have yet to choose
where to store user accounts, [compare who operates the authorization
server](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

## Protect an API

A resource server checks the access token on each request. Verify JWT access
tokens against your authorization server's published keys, and require a
scope per route with FastAPI dependencies (install the `fastapi` extra):

<!-- prelude
from udibo.oauth2 import Client, User
from udibo.oauth2.server import JwtAccessTokenClaims
async def load_client(client_id: object) -> Client: ...
async def list_notes(client: Client, user: User | None) -> list[str]: ...
-->
```python no_run
from typing import Annotated

from fastapi import Depends, FastAPI

from udibo.oauth2 import Client, User
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.server import (
    AuthenticatedContext,
    JwksTokenReader,
    ResourceServer,
    ResourceServerServices,
)

tokens = JwksTokenReader(
    issuer="https://auth.example.com",
    audience="https://api.example.com",
    get_client=lambda claims: load_client(claims.get("client_id")),
)
resource_server = ResourceServer(services=ResourceServerServices(token_service=tokens))

app = FastAPI()
install_error_handler(app)
Reader = Annotated[
    AuthenticatedContext[Client, User], Depends(protect(resource_server, "notes:read"))
]


@app.get("/notes")
async def notes(auth: Reader) -> list[str]:
    return await list_notes(auth.client, auth.user)
```

A request without a token is answered 401 with an RFC 6750 challenge, one
with too little scope 403 naming the scope it needs. Opaque tokens are
checked with `IntrospectionTokenReader`, and `CombinedTokenReader` accepts
both. Without FastAPI, `resource_server.asgi_middleware(app)` protects any
ASGI app. Pass `dpop=DpopOptions(...)` and an `origin` to accept
DPoP-bound tokens (RFC 9449).

## Call an API as a client

`DirectClient` talks to the authorization server itself. A service calling
another service gets a token with client credentials and sends requests with
it. A client-credentials token has no refresh token, so call
`get_client_credentials_token()` again when it expires:

<!-- prelude
def secret_from_vault() -> str: ...
-->
```python no_run
from udibo.oauth2.client import DirectClient
from udibo.oauth2.http import Request, Response


async def read_notes() -> Response:
    async with DirectClient(
        client_id="reports",
        client_secret=secret_from_vault(),
        issuer="https://auth.example.com",
    ) as client:
        await client.get_client_credentials_token(scope="notes:read")
        return await client.fetch(Request(method="GET", url="https://api.example.com/notes"))
```

If your worker uses Requests, [test the bearer header](https://github.com/udibo/oauth2/blob/main/python/docs/guides/testing.md#python-requests-example-with-oauth-20-client-credentials)
on two calls through the same session. The example checks that the second
call requires its own authorization and that read access excludes writes.

To sign a user in, give the client a `redirect_uri` and stores that outlive
one request: `login()` returns the authorize URL (with PKCE and `state`), and
`handle_authorization_callback(query_string)` checks the response's `iss`,
redeems the code and stores the tokens. `refresh_token_storage` must keep the
refresh token somewhere durable; the memory stores are for tests and a single
process. Pass `dpop=True` to bind tokens to a key (RFC 9449), and
`allow_private_network=False` when the issuer can come from untrusted input.

## Sign users in from a browser app

A browser app with a Python backend should keep its tokens on the server.
`udibo.oauth2.bff.Bff` is a backend-for-frontend: it serves `/auth/login`,
`/auth/callback`, `/auth/logout` and `/auth/session`, holds the tokens in a
session behind an HttpOnly cookie, refreshes them, and checks each API
request with your resource server (`bff.protect(app)`) or forwards it to a
separate API (`bff.proxy(url)`). See
[Sign users in with a backend-for-frontend](https://github.com/udibo/oauth2/blob/main/python/docs/guides/add-sign-in.md).

## Run your own authorization server

`udibo.oauth2.server.AuthorizationServer` issues tokens from your app, over
services you implement on your own database: the authorization code, refresh,
client credentials, device and token exchange grants, OpenID Connect,
introspection and revocation. `udibo.oauth2.identity` adds the sign-in behind
it: passwords, MFA, passkeys, passwordless and external providers. See
[Host an authorization server](https://github.com/udibo/oauth2/blob/main/python/docs/guides/host-an-authorization-server.md).

## Or let Udibo run sign-in

For hosted sign-in, configure `DirectClient` with the tenant issuer,
registered client credentials, callback URL and scopes. Verify the API
audience and token format separately. When changing issuers, plan for
account mapping and existing sessions. Those steps may require application
changes. See [Use Udibo's identity service](https://github.com/udibo/oauth2/blob/main/python/docs/guides/use-udibo.md).

## Documentation

The [quick start](https://github.com/udibo/oauth2/blob/main/python/docs/quickstart.md)
runs sign-in, a BFF and a protected API on your machine in a few minutes,
from the [examples](https://github.com/udibo/oauth2/tree/main/python/examples).
The [guides](https://github.com/udibo/oauth2/blob/main/python/docs/index.md) cover each of these paths, testing with the
in-memory server and the fake Udibo tenant, and a local identity provider
for development (`udibo-oauth2 idp dev`). Every Python example in them is
type-checked in CI. Coding agents can start from
[`llms.txt`](https://github.com/udibo/oauth2/blob/main/python/llms.txt).

## Versions

The package is 0.x: a minor release may change the API before the joint 1.0
of every port. It supports Python 3.11 and later. See
[Versions and compatibility](https://github.com/udibo/oauth2/blob/main/python/docs/stability.md).

## License

[MIT](https://github.com/udibo/oauth2/blob/main/LICENSE)
