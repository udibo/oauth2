"""The plain ASGI adapter."""

from __future__ import annotations

from typing import Any

import pytest

from udibo.oauth2.asgi import (
    AsgiApp,
    AsgiMiddleware,
    MalformedRequestError,
    Message,
    RequestBodyTooLargeError,
    Scope,
    request_from_asgi,
)
from udibo.oauth2.http import Request, Response


def _scope(**overrides: Any) -> Scope:
    scope: Scope = {
        "type": "http",
        "method": "POST",
        "scheme": "https",
        "path": "/token",
        "raw_path": b"/token",
        "query_string": b"a=1",
        "headers": [(b"host", b"login.example.com"), (b"cookie", b"a=1"), (b"cookie", b"b=2")],
        "server": ("10.0.0.1", 8443),
    }
    scope.update(overrides)
    return scope


class _Wire:
    def __init__(self, *chunks: bytes) -> None:
        self.incoming: list[Message] = [
            {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
            for index, chunk in enumerate(chunks or (b"",))
        ]
        self.sent: list[Message] = []

    async def receive(self) -> Message:
        if self.incoming:
            return self.incoming.pop(0)
        return {"type": "http.disconnect"}

    async def send(self, message: Message) -> None:
        self.sent.append(message)


async def test_reads_the_request_with_its_whole_body() -> None:
    wire = _Wire(b"grant_type=", b"client_credentials")
    request = await request_from_asgi(_scope(), wire.receive)
    assert request.method == "POST"
    assert request.url == "https://login.example.com/token?a=1"
    assert request.header_values("cookie") == ("a=1", "b=2")
    assert request.body == b"grant_type=client_credentials"


@pytest.mark.parametrize(
    ("overrides", "url"),
    [
        ({"headers": [], "server": ("10.0.0.1", 8443)}, "https://10.0.0.1:8443/token?a=1"),
        ({"headers": [], "server": ("api.example", 443)}, "https://api.example/token?a=1"),
        ({"headers": [], "server": None}, "https://localhost/token?a=1"),
        (
            {"raw_path": None, "root_path": "/auth", "path": "/token", "query_string": b""},
            "https://login.example.com/auth/token",
        ),
        (
            {"raw_path": None, "path": "/a/b%2F?#c d\u00e9", "query_string": b""},
            "https://login.example.com/a/b%252F%3F%23c%20d%C3%A9",
        ),
        (
            {"raw_path": None, "path": "/a|b^[c]{d}", "query_string": b""},
            "https://login.example.com/a|b^[c]%7Bd%7D",
        ),
    ],
)
async def test_rebuilds_the_url(overrides: dict[str, Any], url: str) -> None:
    request = await request_from_asgi(_scope(**overrides), _Wire().receive)
    assert request.url == url


async def test_refuses_a_body_past_the_limit() -> None:
    with pytest.raises(RequestBodyTooLargeError) as raised:
        await request_from_asgi(_scope(), _Wire(b"x" * 6, b"y" * 6).receive, max_body_bytes=10)
    assert raised.value.limit == 10


async def test_refuses_a_scope_that_is_not_http() -> None:
    with pytest.raises(ValueError, match="http scope"):
        await request_from_asgi({"type": "websocket"}, _Wire().receive)


async def _echo(request: Request) -> Response:
    return Response(
        status=201,
        headers=(("set-cookie", "a=1"), ("set-cookie", "b=2"), ("x-url", request.url)),
        body=request.body,
    )


async def test_app_answers_with_the_handler() -> None:
    wire = _Wire(b"hi")
    await AsgiApp(_echo)(_scope(), wire.receive, wire.send)
    start, body = wire.sent
    assert start["status"] == 201
    assert start["headers"] == [
        (b"set-cookie", b"a=1"),
        (b"set-cookie", b"b=2"),
        (b"x-url", b"https://login.example.com/token?a=1"),
    ]
    assert body == {"type": "http.response.body", "body": b"hi", "more_body": False}


async def test_app_answers_413_past_the_body_limit() -> None:
    wire = _Wire(b"x" * 20)
    await AsgiApp(_echo, max_body_bytes=10)(_scope(), wire.receive, wire.send)
    assert wire.sent[0]["status"] == 413


async def test_app_stops_when_the_client_disconnects() -> None:
    wire = _Wire()
    wire.incoming = []
    await AsgiApp(_echo)(_scope(), wire.receive, wire.send)
    assert wire.sent == []


async def test_app_acknowledges_lifespan() -> None:
    wire = _Wire()
    wire.incoming = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]
    await AsgiApp(_echo)({"type": "lifespan"}, wire.receive, wire.send)
    assert [message["type"] for message in wire.sent] == [
        "lifespan.startup.complete",
        "lifespan.shutdown.complete",
    ]


async def test_app_refuses_websockets() -> None:
    wire = _Wire()
    with pytest.raises(ValueError, match="websocket"):
        await AsgiApp(_echo)({"type": "websocket"}, wire.receive, wire.send)


class _Downstream:
    def __init__(self) -> None:
        self.bodies: list[bytes] = []
        self.calls = 0

    async def __call__(self, scope: Scope, receive: Any, send: Any) -> None:
        self.calls += 1
        if scope["type"] == "http":
            self.bodies.append((await receive()).get("body", b""))
            assert (await receive())["type"] == "http.disconnect"
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"downstream"})


async def _only_token(request: Request) -> Response | None:
    return Response(status=200, body=b"mine") if request.body == b"take" else None


def _middleware(downstream: _Downstream) -> AsgiMiddleware:
    return AsgiMiddleware(downstream, _only_token, claims=lambda path: path.startswith("/token"))


async def test_middleware_answers_what_it_claims() -> None:
    downstream, wire = _Downstream(), _Wire(b"take")
    await _middleware(downstream)(_scope(), wire.receive, wire.send)
    assert wire.sent[1]["body"] == b"mine"
    assert downstream.calls == 0


async def test_middleware_replays_the_body_when_the_handler_passes() -> None:
    downstream, wire = _Downstream(), _Wire(b"le", b"ave")
    await _middleware(downstream)(_scope(), wire.receive, wire.send)
    assert downstream.bodies == [b"leave"]
    assert wire.sent[1]["body"] == b"downstream"


async def test_middleware_passes_other_paths_unread() -> None:
    downstream, wire = _Downstream(), _Wire(b"take")
    await _middleware(downstream)(
        _scope(path="/other", raw_path=b"/other"), wire.receive, wire.send
    )
    assert downstream.bodies == [b"take"]


async def test_middleware_passes_other_scope_types() -> None:
    downstream, wire = _Downstream(), _Wire()
    await _middleware(downstream)({"type": "lifespan"}, wire.receive, wire.send)
    assert downstream.calls == 1


async def test_middleware_answers_413_past_the_body_limit() -> None:
    downstream, wire = _Downstream(), _Wire(b"x" * 20)
    middleware = AsgiMiddleware(downstream, _only_token, claims=lambda _: True, max_body_bytes=10)
    await middleware(_scope(), wire.receive, wire.send)
    assert wire.sent[0]["status"] == 413
    assert downstream.calls == 0


async def test_middleware_stops_when_the_client_disconnects() -> None:
    downstream, wire = _Downstream(), _Wire()
    wire.incoming = []
    await _middleware(downstream)(_scope(), wire.receive, wire.send)
    assert wire.sent == []
    assert downstream.calls == 0


@pytest.mark.parametrize(
    "overrides",
    [
        {"headers": [(b"host", b"evil.com/x?")]},
        {"headers": [(b"host", b"a@evil.com")]},
        {"headers": [(b"host", b"good.com\\@evil")]},
        {"headers": [(b"host", b"good.com evil")]},
        {"headers": [(b"host", b"good.com#x")]},
        {"headers": [(b"host", b"good.com.")]},
        {"headers": [(b"host", b"good.com.:8443")]},
        {"headers": [(b"host", b"good.com%2E")]},
        {"headers": [(b"host", b"a.example"), (b"host", b"b.example")]},
        {"raw_path": b"*"},
        {"raw_path": b"http://evil/x"},
        {"scheme": "ws"},
        {"method": "GE T"},
        {"headers": [(b"host", b"login.example.com"), (b"x", b"a\x00b")]},
    ],
)
async def test_refuses_a_malformed_request(overrides: dict[str, Any]) -> None:
    with pytest.raises(MalformedRequestError):
        await request_from_asgi(_scope(**overrides), _Wire().receive)


async def test_app_answers_400_to_a_malformed_request() -> None:
    wire = _Wire()
    await AsgiApp(_echo)(_scope(headers=[(b"host", b"evil.com/x?")]), wire.receive, wire.send)
    assert wire.sent[0]["status"] == 400


async def test_middleware_answers_400_to_a_malformed_claimed_request() -> None:
    downstream, wire = _Downstream(), _Wire()
    await _middleware(downstream)(_scope(headers=[(b"host", b"a@evil")]), wire.receive, wire.send)
    assert wire.sent[0]["status"] == 400
    assert downstream.calls == 0


async def test_claims_sees_the_raw_path_the_handler_sees() -> None:
    seen: list[str] = []
    downstream, wire = _Downstream(), _Wire(b"take")

    def claims(path: str) -> bool:
        seen.append(path)
        return True

    middleware = AsgiMiddleware(downstream, _only_token, claims=claims)
    await middleware(
        _scope(path="/oauth/token", raw_path=b"/oauth%2Ftoken"), wire.receive, wire.send
    )
    assert seen == ["/oauth%2Ftoken"]


async def test_an_unexpected_message_ends_the_body() -> None:
    wire = _Wire()
    wire.incoming = [{"type": "http.response.start"}]
    await AsgiApp(_echo)(_scope(), wire.receive, wire.send)
    assert wire.sent == []


async def test_app_round_trips_repeated_request_headers() -> None:
    wire = _Wire()
    seen: list[tuple[str, ...]] = []

    async def handler(request: Request) -> Response:
        seen.append(request.header_values("cookie"))
        return Response(status=204)

    await AsgiApp(handler)(_scope(), wire.receive, wire.send)
    assert seen == [("a=1", "b=2")]


def _with_length(*values: bytes) -> Scope:
    headers = [(b"host", b"login.example.com")]
    headers += [(b"content-length", value) for value in values]
    return _scope(headers=headers)


@pytest.mark.parametrize(
    "values",
    [
        (b"11",),
        (b"9" * 5000,),
        (b"0" * 5000 + b"11",),
        (b"5", b"11"),
        (b"100",),
    ],
)
async def test_refuses_a_declared_length_past_the_limit_before_reading(
    values: tuple[bytes, ...],
) -> None:
    wire = _Wire(b"x")
    await AsgiApp(_echo, max_body_bytes=10)(_with_length(*values), wire.receive, wire.send)
    assert wire.sent[0]["status"] == 413
    assert len(wire.incoming) == 1  # nothing was read


@pytest.mark.parametrize(
    "values", [(b"10",), (b"0" * 5000 + b"9",), (b"x11",), (b"-11",), (b" 11",)]
)
async def test_reads_a_body_whose_declared_length_is_within_or_unreadable(
    values: tuple[bytes, ...],
) -> None:
    wire = _Wire(b"hi")
    await AsgiApp(_echo, max_body_bytes=10)(_with_length(*values), wire.receive, wire.send)
    assert wire.sent[0]["status"] == 201


async def test_answers_a_body_past_the_limit_with_the_given_response() -> None:
    too_large = Response(status=413, body=b"custom")
    for limit_scope in (_with_length(b"99"), _scope()):
        wire = _Wire(b"x" * 20)
        await AsgiApp(_echo, max_body_bytes=10, too_large=too_large)(
            limit_scope, wire.receive, wire.send
        )
        assert wire.sent[1]["body"] == b"custom"
        downstream, wire = _Downstream(), _Wire(b"x" * 20)
        middleware = AsgiMiddleware(
            downstream, _only_token, claims=lambda _: True, max_body_bytes=10, too_large=too_large
        )
        await middleware(limit_scope, wire.receive, wire.send)
        assert wire.sent[1]["body"] == b"custom"
        assert downstream.calls == 0


async def test_middleware_passes_an_unclaimed_path_whatever_its_declared_length() -> None:
    downstream, wire = _Downstream(), _Wire(b"take")
    scope = _with_length(b"9" * 5000)
    scope.update(path="/other", raw_path=b"/other")
    await AsgiMiddleware(
        downstream, _only_token, claims=lambda p: p == "/token", max_body_bytes=10
    )(scope, wire.receive, wire.send)
    assert downstream.bodies == [b"take"]


async def test_refuses_a_decoded_path_that_is_not_utf8() -> None:
    with pytest.raises(MalformedRequestError, match="UTF-8"):
        await request_from_asgi(_scope(raw_path=None, path="/a\ud800"), _Wire().receive)
