# udibo-oauth2

OAuth 2.0 and OpenID Connect for Python 3.11 and later: protect your API as a
resource server, sign users in as a client, and run your own authorization
server when you need one.

This is the Python port of [`@udibo/oauth2`](https://jsr.io/@udibo/oauth2). It
is under construction: the work is tracked in
[udibo/oauth2#692](https://github.com/udibo/oauth2/issues/692), and every
release lists what it contains. Like the TypeScript, Rust and Go packages, it is
held to the shared [spec](https://github.com/udibo/oauth2/tree/main/spec) and
[conformance suite](https://github.com/udibo/oauth2/tree/main/conformance), so
the protocol behaves the same in every language.

The distribution is `udibo-oauth2`; import it as `from udibo import oauth2`.
It is not on PyPI yet.

## Protect an API

A resource server checks the access token on each request. Verify JWT access
tokens against your authorization server's published keys, and require a
scope per route with FastAPI dependencies (install the `fastapi` extra):

```python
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
    get_client=lambda claims: load_client(claims["client_id"]),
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

## Versions

The package is 0.x: a minor release may change the API before the joint 1.0
of every port. It supports every CPython release that still receives fixes.

## License

[MIT](https://github.com/udibo/oauth2/blob/main/LICENSE)
