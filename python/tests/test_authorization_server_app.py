"""``AuthorizationServer.asgi_app``: routing, methods, body limits and lifespan."""

from __future__ import annotations

import json
from typing import Any

import pytest

from udibo.oauth2 import Client, User
from udibo.oauth2.asgi import Message
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthorizeAuthenticationRequest,
    EndSessionResult,
    StaticSigningKeyProvider,
    generate_signing_key,
)

from ._server_fixtures import basic_auth_header, create_test_server

CLIENT = Client(id="client-1", grants=("client_credentials",), redirect_uris=())


class Exchange:
    """One ASGI call: the request it receives and the messages it sends."""

    def __init__(self, chunks: list[bytes] | None = None) -> None:
        parts = chunks or [b""]
        self.incoming: list[Message] = [
            {"type": "http.request", "body": chunk, "more_body": index < len(parts) - 1}
            for index, chunk in enumerate(parts)
        ]
        self.sent: list[Message] = []

    async def receive(self) -> Message:
        return self.incoming.pop(0)

    async def send(self, message: Message) -> None:
        self.sent.append(message)

    @property
    def status(self) -> int:
        return int(self.sent[0]["status"])

    @property
    def headers(self) -> dict[str, str]:
        return {name.decode(): value.decode() for name, value in self.sent[0]["headers"]}

    @property
    def body(self) -> bytes:
        return bytes(self.sent[1]["body"])

    def json(self) -> Any:
        return json.loads(self.body)


async def no_user(_request: Request, _authentication: AuthorizeAuthenticationRequest[Any]) -> None:
    return None


async def app_with_client(**options: Any) -> Any:
    test = create_test_server(**options)
    await test.services.user_service.add(User(id="user-1", username="user"), "password")
    await test.services.client_service.add(CLIENT, "secret", "user-1")
    return test.server.asgi_app(authenticate_user=no_user)


def http_scope(
    method: str, path: str, headers: dict[str, str] | None = None, root_path: str = ""
) -> dict[str, Any]:
    return {
        "type": "http",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": root_path,
        "server": ("auth.example.com", 443),
        "headers": [
            (b"host", b"auth.example.com"),
            *((name.encode(), value.encode()) for name, value in (headers or {}).items()),
        ],
    }


async def call(app: Any, scope: dict[str, Any], chunks: list[bytes] | None = None) -> Exchange:
    exchange = Exchange(chunks)
    await app(scope, exchange.receive, exchange.send)
    return exchange


TOKEN_HEADERS = {
    "content-type": "application/x-www-form-urlencoded",
    **basic_auth_header("client-1", "secret"),
}


async def test_routes_the_token_endpoint() -> None:
    app = await app_with_client()
    exchange = await call(
        app, http_scope("POST", "/token", TOKEN_HEADERS), [b"grant_type=client_credentials"]
    )
    assert exchange.status == 200
    assert exchange.json()["token_type"] == "Bearer"


async def test_root_path_needs_a_segment_boundary() -> None:
    app = await app_with_client()
    exchange = await call(app, http_scope("GET", "/authorize", root_path="/auth"))
    assert exchange.status != 404
    exchange = await call(app, http_scope("GET", "/auth"), [])
    assert exchange.status == 404


async def test_refuses_throw_on_error() -> None:
    test = create_test_server(throw_on_error=True)
    with pytest.raises(ValueError, match="throw_on_error"):
        test.server.asgi_app(authenticate_user=no_user)


async def test_strips_the_root_path() -> None:
    app = await app_with_client()
    exchange = await call(
        app,
        http_scope("POST", "/oauth/token", TOKEN_HEADERS, root_path="/oauth"),
        [b"grant_type=client_credentials"],
    )
    assert exchange.status == 200


async def test_serves_metadata_on_get_and_head() -> None:
    app = await app_with_client()
    get = await call(app, http_scope("GET", "/.well-known/oauth-authorization-server"))
    assert get.status == 200
    assert get.json()["issuer"] == "https://auth.example.com"
    head = await call(app, http_scope("HEAD", "/.well-known/oauth-authorization-server"))
    assert head.status == 200
    assert head.body == b""
    assert head.headers["content-type"] == get.headers["content-type"]


async def test_answers_405_with_allow() -> None:
    app = await app_with_client()
    token = await call(app, http_scope("GET", "/token"))
    assert token.status == 405
    assert token.headers["allow"] == "POST"
    metadata = await call(app, http_scope("POST", "/.well-known/oauth-authorization-server"))
    assert metadata.status == 405
    assert metadata.headers["allow"] == "GET, HEAD"


async def test_unknown_paths_are_plain_404() -> None:
    app = await app_with_client()
    exchange = await call(app, http_scope("GET", "/nowhere"))
    assert exchange.status == 404
    assert exchange.headers["content-type"].startswith("text/plain")


async def test_oidc_endpoints_answer_not_found_until_enabled() -> None:
    app = await app_with_client()
    for path in ("/jwks", "/.well-known/openid-configuration"):
        exchange = await call(app, http_scope("GET", path))
        assert exchange.status == 404
        assert exchange.json()["error"] == "not_found"


async def test_routes_jwks_userinfo_and_end_session_once_enabled() -> None:
    key = generate_signing_key()
    ended: list[object] = []

    def end_session(context: object) -> EndSessionResult:
        ended.append(context)
        return EndSessionResult(fallback="/bye")

    app = await app_with_client(
        signing_keys=StaticSigningKeyProvider([key]), end_session=end_session
    )
    jwks = await call(app, http_scope("GET", "/jwks"))
    assert jwks.status == 200
    assert jwks.json() == {"keys": [dict(key.public_jwk)]}
    configuration = await call(app, http_scope("GET", "/.well-known/openid-configuration"))
    assert configuration.json()["end_session_endpoint"] == "https://auth.example.com/end_session"
    userinfo = await call(app, http_scope("POST", "/userinfo"))
    assert userinfo.status == 401
    assert userinfo.headers["www-authenticate"].startswith("Bearer ")
    logout = await call(app, http_scope("GET", "/end_session"))
    assert logout.status == 302
    assert logout.headers["location"] == "/bye"
    assert len(ended) == 1
    assert (await call(app, http_scope("PUT", "/userinfo"))).headers["allow"] == "GET, POST, HEAD"


async def test_end_session_answers_404_without_the_callback() -> None:
    app = await app_with_client()
    assert (await call(app, http_scope("GET", "/end_session"))).status == 404


async def test_a_body_past_the_limit_is_an_oauth2_413() -> None:
    app = await app_with_client(max_body_bytes=16)
    exchange = await call(app, http_scope("POST", "/token", TOKEN_HEADERS), [b"x" * 10, b"y" * 10])
    assert exchange.status == 413
    assert exchange.json() == {
        "error": "invalid_request",
        "error_description": "request body exceeds 16 bytes",
    }
    assert exchange.headers["cache-control"] == "no-store"


async def test_a_malformed_request_is_an_oauth2_400() -> None:
    app = await app_with_client()
    scope = http_scope("POST", "/token", TOKEN_HEADERS)
    scope["headers"] = [*scope["headers"], (b"host", b"other.example")]
    exchange = await call(app, scope, [b"grant_type=client_credentials"])
    assert exchange.status == 400
    assert exchange.json()["error"] == "invalid_request"
    assert exchange.headers["cache-control"] == "no-store"


async def test_the_authorization_endpoint_uses_the_callbacks() -> None:
    app = await app_with_client()
    scope = http_scope("GET", "/authorize")
    scope["query_string"] = b"response_type=code&client_id=unknown"
    exchange = await call(app, scope)
    assert exchange.status in {400, 401}


async def test_lifespan_and_other_scopes() -> None:
    app = await app_with_client()
    exchange = Exchange()
    exchange.incoming = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]
    await app({"type": "lifespan"}, exchange.receive, exchange.send)
    assert [message["type"] for message in exchange.sent] == [
        "lifespan.startup.complete",
        "lifespan.shutdown.complete",
    ]
    socket = Exchange()
    with pytest.raises(ValueError, match="websocket"):
        await app({"type": "websocket"}, socket.receive, socket.send)


async def test_handlers_answer_oidc_not_found_directly() -> None:
    test = create_test_server()
    request = Request(method="GET", url="https://auth.example.com/jwks", headers=(), body=b"")
    for answer in (
        await test.server.handle_jwks_request(request),
        await test.server.handle_oidc_metadata_request(request),
    ):
        assert isinstance(answer, Response)
        assert answer.status == 404


async def test_authenticate_user_sees_the_asgi_scope() -> None:
    seen: list[object] = []

    async def remember(
        request: Request, _authentication: AuthorizeAuthenticationRequest[Any]
    ) -> None:
        seen.append(request.extensions["asgi.scope"]["session"])

    test = create_test_server()
    await test.services.client_service.add(
        Client(id="web", grants=("authorization_code",), redirect_uris=("https://rp.example/cb",))
    )
    app = test.server.asgi_app(authenticate_user=remember)
    scope = http_scope("GET", "/authorize")
    scope["query_string"] = (
        b"response_type=code&client_id=web&state=s&code_challenge="
        + b"a" * 43
        + (b"&code_challenge_method=S256")
    )
    scope["session"] = {"user": "user-1"}
    await call(app, scope)
    assert seen == [{"user": "user-1"}]
