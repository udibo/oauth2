# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false
"""FastAPI dependencies for the resource server.

No ``from __future__ import annotations``: FastAPI reads the routes' annotations,
which name ``rs`` from the enclosing function. Starlette's test client is
not fully typed, hence the pyright settings above.
"""

from typing import Annotated, Any

import pytest
from fastapi import Depends, FastAPI, Form
from fastapi.testclient import TestClient

from tests.test_resource_server import NOW, server, token
from udibo.oauth2 import Client, RequireConditions, Scope, User
from udibo.oauth2.fastapi import OAuth2HTTPException, install_error_handler, protect, require
from udibo.oauth2.server import AuthenticatedContext
from udibo.oauth2.testing import ManualClock

Context = AuthenticatedContext[Client, User]


def make_app(*, handler: bool = True, middleware: bool = False) -> TestClient:
    rs = server(
        token(claims={"roles": ["editor"]}),
        token("reader", scope=Scope("read")),
        clock=ManualClock(NOW),
    )
    app = FastAPI()
    if handler:
        install_error_handler(app)

    @app.get("/me")
    async def me(auth: Annotated[Context, Depends(protect(rs))]) -> dict[str, Any]:
        return {"client": auth.client.id, "scope": str(auth.scope)}

    @app.get("/write")
    async def write(auth: Annotated[Context, Depends(protect(rs, "write"))]) -> str:
        return "ok"

    @app.get("/edit")
    async def edit(
        auth: Annotated[Context, Depends(require(rs, RequireConditions(role=("editor",))))],
    ) -> str:
        return "ok"

    @app.post("/form")
    async def form(
        auth: Annotated[Context, Depends(protect(rs))], note: Annotated[str, Form()]
    ) -> str:
        return note

    asgi: Any = rs.asgi_middleware(app) if middleware else app
    return TestClient(asgi, base_url="https://api.example.com")


def test_protect_answers_with_the_resource_server_response() -> None:
    client = make_app()
    missing = client.get("/me")
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == 'Bearer realm="Service"'
    assert missing.json() == {
        "error": "access_denied",
        "error_description": "authentication required",
    }
    invalid = client.get("/me", headers={"authorization": "Bearer nope"})
    assert invalid.status_code == 401
    assert 'error="invalid_token"' in invalid.headers["www-authenticate"]
    ok = client.get("/me", headers={"authorization": "Bearer token-1"})
    assert ok.json() == {"client": "client-1", "scope": "read write"}


def test_protect_requires_the_scope() -> None:
    client = make_app()
    assert client.get("/write", headers={"authorization": "Bearer token-1"}).status_code == 200
    refused = client.get("/write", headers={"authorization": "Bearer reader"})
    assert refused.status_code == 403
    assert 'scope="write"' in refused.headers["www-authenticate"]
    assert refused.json()["error"] == "insufficient_scope"


def test_require_checks_conditions() -> None:
    client = make_app()
    assert client.get("/edit", headers={"authorization": "Bearer token-1"}).status_code == 200
    refused = client.get("/edit", headers={"authorization": "Bearer reader"})
    assert refused.status_code == 403
    assert refused.json()["error_description"] == "requires role: editor"
    with pytest.raises(TypeError):
        require(server(), {"role": ["x"]})  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


def test_a_form_token_leaves_the_body_readable() -> None:
    client = make_app()
    answer = client.post("/form", data={"access_token": "token-1", "note": "hello"})
    assert answer.status_code == 200
    assert answer.json() == "hello"
    big = client.post("/form", data={"access_token": "token-1", "note": "x" * 20_000})
    assert big.status_code == 401


def test_without_the_handler_fastapi_still_answers_the_status_and_challenge() -> None:
    client = make_app(handler=False)
    missing = client.get("/me")
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == 'Bearer realm="Service"'


def test_reuses_the_asgi_middleware_context() -> None:
    client = make_app(middleware=True)
    assert client.get("/me").status_code == 401
    assert client.get("/me", headers={"authorization": "Bearer token-1"}).status_code == 200
    refused = client.get("/write", headers={"authorization": "Bearer reader"})
    assert refused.status_code == 403
    assert 'scope="write"' in refused.headers["www-authenticate"]


def test_refuses_a_malformed_request() -> None:
    client = make_app()
    answer = client.get("/me", headers={"authorization": "Bearer token-1", "host": "bad host"})
    assert answer.status_code == 400


def test_exception_carries_the_response() -> None:
    error = OAuth2HTTPException(server().handle_auth_error(ValueError("x")))
    assert error.status_code == 500
    assert error.response.status == 500
