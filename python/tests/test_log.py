"""Ported from ``typescript/src/adapters/hono/log.test.ts``.

Python's loggers wrap ASGI and WSGI applications rather than a Hono app, so
the in-process cases call the wrapped application from inside a handler, as
``httpx.ASGITransport`` or a WSGI test client does.
"""

from __future__ import annotations

import asyncio
import logging
import re
import uuid
from collections.abc import Callable, Iterable, Iterator
from typing import Any
from urllib.parse import quote

import pytest

from udibo.oauth2.asgi import ASGIApp, Message, Receive, Scope, Send
from udibo.oauth2.log import RequestLogger, WsgiRequestLogger, redacted_request_target


class TestRedactedRequestTarget:
    def test_returns_the_pathname_untouched_when_there_is_no_query(self) -> None:
        assert redacted_request_target("https://app.example.com/reset-password") == (
            "/reset-password"
        )

    def test_keeps_the_parameter_name_and_replaces_its_value(self) -> None:
        secret = str(uuid.uuid4())
        assert redacted_request_target(f"https://app.example.com/verify-email?token={secret}") == (
            "/verify-email?token=[redacted]"
        )

    def test_redacts_every_parameter(self) -> None:
        assert redacted_request_target(
            f"https://app.example.com/signin-link?token={uuid.uuid4()}&redirect=/profile"
        ) == ("/signin-link?token=[redacted]&redirect=[redacted]")

    def test_redacts_a_value_nested_inside_another_parameters_value(self) -> None:
        secret = str(uuid.uuid4())
        nested = quote(f"/administrator-invite?token={secret}", safe="")
        target = redacted_request_target(f"https://app.example.com/sign-in?redirect={nested}")
        assert secret not in target
        assert target == "/sign-in?redirect=[redacted]"

    def test_keeps_one_entry_per_repeat(self) -> None:
        assert redacted_request_target(
            "https://app.example.com/identity/t/audit?eventType=auth&eventType=admin"
        ) == ("/identity/t/audit?eventType=[redacted]&eventType=[redacted]")

    def test_redacts_a_valueless_parameter(self) -> None:
        assert redacted_request_target("https://app.example.com/users?includeDeleted") == (
            "/users?includeDeleted=[redacted]"
        )

    def test_encodes_a_parameter_name_so_it_cannot_forge_a_second_line(self) -> None:
        target = redacted_request_target("https://app.example.com/?%0A%3C--%20GET%20%2Fadmin=1")
        assert "\n" not in target
        assert target == "/?%0A%3C--%20GET%20%2Fadmin=[redacted]"

    def test_encodes_names_as_encode_uri_component_does(self) -> None:
        target = redacted_request_target("https://app.example.com/?a+b!'()*~é&%E2%9C%93=1")
        assert target == "/?a%20b!'()*~%C3%A9=[redacted]&%E2%9C%93=[redacted]"

    def test_drops_the_origin_and_fragment(self) -> None:
        assert redacted_request_target("https://tenant.example.com/profile?tab=security#x") == (
            "/profile?tab=[redacted]"
        )

    @pytest.mark.parametrize("url", ["/relative", "", "not a url", "https://"])
    def test_refuses_a_url_that_is_not_absolute(self, url: str) -> None:
        with pytest.raises(ValueError, match="not a valid absolute URL"):
            redacted_request_target(url)


# ---------------------------------------------------------------- ASGI

Route = Callable[[Scope, Receive, Send], Any]


def http_scope(target: str, method: str = "GET") -> Scope:
    path, _, query = target.partition("?")
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "root_path": "",
        "headers": [(b"host", b"app.example.com")],
    }


async def respond(send: Send, status: int = 200, body: bytes = b"ok") -> None:
    await send({"type": "http.response.start", "status": status, "headers": []})
    await send({"type": "http.response.body", "body": body})


class Router:
    """A tiny ASGI router whose handlers can call the logged app in process."""

    def __init__(self) -> None:
        self.routes: dict[str, Route] = {}
        self.app: ASGIApp = self

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.routes[scope["path"]](scope, receive, send)

    async def call(self, target: str, method: str = "GET") -> list[Message]:
        """Send a request through the logged app, as an in-process client would."""
        sent: list[Message] = []

        async def receive() -> Message:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: Message) -> None:
            sent.append(message)

        await self.app(http_scope(target, method), receive, send)
        return sent


def logged(router: Router) -> list[str]:
    lines: list[str] = []
    router.app = RequestLogger(router, emit=lines.append)
    return lines


def ok(status: int = 200) -> Route:
    async def handler(_scope: Scope, _receive: Receive, send: Send) -> None:
        await respond(send, status)

    return handler


HANDSHAKES: list[tuple[list[Message], int]] = [
    ([{"type": "websocket.accept"}, {"type": "websocket.close"}], 101),
    ([{"type": "websocket.close", "code": 1008}], 403),
    ([{"type": "websocket.http.response.start", "status": 401, "headers": []}], 401),
    ([], 500),
]


class TestRequestLogger:
    async def test_logs_one_line_per_request_without_the_reset_token(self) -> None:
        secret = str(uuid.uuid4())
        router = Router()
        router.routes["/reset-password"] = ok()
        lines = logged(router)
        sent = await router.call(f"/reset-password?token={secret}")
        assert sent[0]["status"] == 200
        assert secret not in "\n".join(lines)
        assert len(lines) == 1
        assert re.fullmatch(r"--> GET /reset-password\?token=\[redacted\] 200 \d+ms", lines[0])

    async def test_logs_the_response_status(self) -> None:
        router = Router()
        router.routes["/verify-email"] = ok(302)
        lines = logged(router)
        await router.call(f"/verify-email?token={uuid.uuid4()}")
        assert re.fullmatch(r"--> GET /verify-email\?token=\[redacted\] 302 \d+ms", lines[0])

    async def test_names_the_method(self) -> None:
        router = Router()
        router.routes["/reset-password"] = ok()
        lines = logged(router)
        await router.call("/reset-password", "POST")
        assert re.fullmatch(r"--> POST /reset-password 200 \d+ms", lines[0])

    async def test_defaults_to_the_udibo_oauth2_log_logger(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        secret = str(uuid.uuid4())
        router = Router()
        router.routes["/reset-password"] = ok()
        router.app = RequestLogger(router)
        with caplog.at_level(logging.INFO, logger="udibo.oauth2.log"):
            await router.call(f"/reset-password?token={secret}")
        assert [record.name for record in caplog.records] == ["udibo.oauth2.log"]
        assert re.match(r"--> GET /reset-password\?token=\[redacted\] ", caplog.messages[0])
        assert secret not in caplog.text

    async def test_folds_in_process_requests_into_the_outer_line(self) -> None:
        router = Router()
        router.routes["/api/shell"] = ok()
        router.routes["/api/missing"] = ok(404)

        async def page(_scope: Scope, _receive: Receive, send: Send) -> None:
            await router.call("/api/shell")
            await router.call("/api/missing")
            await respond(send)

        router.routes["/page"] = page
        lines = logged(router)
        await router.call("/page")
        assert len(lines) == 1
        assert re.fullmatch(
            r"--> GET /page 200 \d+ms \[GET /api/shell 200 \d+ms, GET /api/missing 404 \d+ms\]",
            lines[0],
        )

    async def test_redacts_every_folded_request(self) -> None:
        secret = str(uuid.uuid4())
        router = Router()
        router.routes["/api/verify"] = ok()

        async def confirm(_scope: Scope, _receive: Receive, send: Send) -> None:
            await router.call(f"/api/verify?token={secret}&token=again")
            await respond(send)

        router.routes["/confirm"] = confirm
        lines = logged(router)
        await router.call(f"/confirm?token={secret}")
        assert secret not in "\n".join(lines)
        assert re.fullmatch(
            r"--> GET /confirm\?token=\[redacted\] 200 \d+ms "
            r"\[GET /api/verify\?token=\[redacted\]&token=\[redacted\] 200 \d+ms\]",
            lines[0],
        )

    async def test_gives_a_request_outliving_the_outer_one_its_own_line(self) -> None:
        secret = str(uuid.uuid4())
        router = Router()
        release = asyncio.Event()

        async def slow(_scope: Scope, _receive: Receive, send: Send) -> None:
            await release.wait()
            await respond(send)

        router.routes["/api/slow"] = slow
        tasks: list[asyncio.Task[list[Message]]] = []

        async def page(_scope: Scope, _receive: Receive, send: Send) -> None:
            tasks.append(asyncio.create_task(router.call(f"/api/slow?token={secret}")))
            await respond(send)

        router.routes["/page"] = page
        lines = logged(router)
        await router.call("/page")
        release.set()
        await tasks[0]
        assert len(lines) == 2
        assert re.fullmatch(r"--> GET /page 200 \d+ms", lines[0])
        assert secret not in "\n".join(lines)
        assert re.fullmatch(
            r"--> \(in-process\) GET /api/slow\?token=\[redacted\] 200 \d+ms", lines[1]
        )

    async def test_keeps_concurrent_requests_apart(self) -> None:
        router = Router()
        router.routes["/api/one"] = ok()
        router.routes["/api/two"] = ok()

        def page(name: str) -> Route:
            async def handler(_scope: Scope, _receive: Receive, send: Send) -> None:
                await asyncio.sleep(0.005)
                await router.call(f"/api/{name}")
                await respond(send)

            return handler

        router.routes["/page/one"] = page("one")
        router.routes["/page/two"] = page("two")
        lines = logged(router)
        await asyncio.gather(router.call("/page/one"), router.call("/page/two"))
        assert len(lines) == 2
        one = next(line for line in lines if line.startswith("--> GET /page/one "))
        two = next(line for line in lines if line.startswith("--> GET /page/two "))
        assert re.search(r"\[GET /api/one 200 \d+ms\]$", one)
        assert re.search(r"\[GET /api/two 200 \d+ms\]$", two)

    async def test_keeps_separate_loggers_apart(self) -> None:
        child_lines: list[str] = []
        parent_lines: list[str] = []
        child = Router()
        child.routes["/x"] = ok()
        child.routes["/routed/x"] = ok()
        child.app = RequestLogger(child, emit=child_lines.append)
        parent = Router()

        async def routed(scope: Scope, receive: Receive, send: Send) -> None:
            await child.app(scope, receive, send)

        async def dispatched(_scope: Scope, _receive: Receive, send: Send) -> None:
            await child.call("/x")
            await respond(send)

        parent.routes["/routed/x"] = routed
        parent.routes["/dispatched"] = dispatched
        parent.app = RequestLogger(parent, emit=parent_lines.append)
        await parent.call("/routed/x")
        await parent.call("/dispatched")
        assert [re.sub(r"\d+ms", "Nms", line) for line in parent_lines] == [
            "--> GET /routed/x 200 Nms",
            "--> GET /dispatched 200 Nms",
        ]
        assert [re.sub(r"\d+ms", "Nms", line) for line in child_lines] == [
            "--> GET /routed/x 200 Nms",
            "--> GET /x 200 Nms",
        ]

    async def test_writes_a_500_line_for_an_application_that_raises(self) -> None:
        router = Router()

        async def throws(_scope: Scope, _receive: Receive, _send: Send) -> None:
            raise RuntimeError("boom")

        router.routes["/throws"] = throws
        lines = logged(router)
        with pytest.raises(RuntimeError, match="boom"):
            await router.call("/throws?token=secret")
        assert len(lines) == 1
        assert re.fullmatch(r"--> GET /throws\?token=\[redacted\] 500 \d+ms", lines[0])

    async def test_logs_the_sent_status_when_the_application_raises_after_answering(
        self,
    ) -> None:
        router = Router()

        async def throws(_scope: Scope, _receive: Receive, send: Send) -> None:
            await respond(send, 503)
            raise RuntimeError("after")

        router.routes["/late"] = throws
        lines = logged(router)
        with pytest.raises(RuntimeError):
            await router.call("/late")
        assert re.fullmatch(r"--> GET /late 503 \d+ms", lines[0])

    async def test_folds_an_in_process_request_that_raises_as_a_500(self) -> None:
        router = Router()

        async def throws(_scope: Scope, _receive: Receive, _send: Send) -> None:
            raise RuntimeError("boom")

        async def page(_scope: Scope, _receive: Receive, send: Send) -> None:
            with pytest.raises(RuntimeError):
                await router.call("/api/throws")
            await respond(send)

        router.routes["/api/throws"] = throws
        router.routes["/page"] = page
        lines = logged(router)
        await router.call("/page")
        assert len(lines) == 1
        assert re.fullmatch(r"--> GET /page 200 \d+ms \[GET /api/throws 500 \d+ms\]", lines[0])

    async def test_reads_the_raw_path_and_falls_back_to_path_and_root_path(self) -> None:
        lines: list[str] = []

        async def app(_scope: Scope, _receive: Receive, send: Send) -> None:
            await respond(send)

        logger = RequestLogger(app, emit=lines.append)

        async def receive() -> Message:
            return {"type": "http.request"}

        async def send(_message: Message) -> None:
            return None

        scope = http_scope("/a%20b?x=1")
        scope["raw_path"] = b"/a%20b"
        await logger(scope, receive, send)
        scope = http_scope("/b?y")
        del scope["raw_path"]
        scope["root_path"] = "/mount"
        await logger(scope, receive, send)
        scope = http_scope("/b")
        scope["raw_path"] = b"*"
        await logger(scope, receive, send)
        assert [re.sub(r"\d+ms", "Nms", line) for line in lines] == [
            "--> GET /a%20b?x=[redacted] 200 Nms",
            "--> GET /mount/b?y=[redacted] 200 Nms",
            "--> GET [unreadable target] 200 Nms",
        ]

    @pytest.mark.parametrize(
        ("messages", "status"), HANDSHAKES, ids=["accepted", "closed", "denied", "silent"]
    )
    async def test_logs_a_websocket_handshake(self, messages: list[Message], status: int) -> None:
        lines: list[str] = []

        async def app(_scope: Scope, _receive: Receive, send: Send) -> None:
            for message in messages:
                await send(message)

        async def receive() -> Message:
            return {"type": "websocket.connect"}

        async def send(_message: Message) -> None:
            return None

        scope = http_scope(f"/ws?token={uuid.uuid4()}")
        scope["type"] = "websocket"
        del scope["method"]
        await RequestLogger(app, emit=lines.append)(scope, receive, send)
        assert re.fullmatch(rf"--> GET /ws\?token=\[redacted\] {status} \d+ms", lines[0])

    async def test_passes_lifespan_through_without_a_line(self) -> None:
        lines: list[str] = []
        seen: list[str] = []

        async def app(scope: Scope, _receive: Receive, _send: Send) -> None:
            seen.append(scope["type"])

        async def receive() -> Message:
            return {"type": "lifespan.startup"}

        async def send(_message: Message) -> None:
            return None

        await RequestLogger(app, emit=lines.append)({"type": "lifespan"}, receive, send)
        assert seen == ["lifespan"]
        assert lines == []

    @pytest.mark.parametrize(
        "method", ["GET /admin?x=1 200 0ms\n--> GET", "GET\r\n", "GE T", "", None, 7]
    )
    async def test_logs_a_method_that_is_not_a_token_as_invalid(self, method: object) -> None:
        router = Router()
        router.routes["/x"] = ok()
        lines = logged(router)
        scope = http_scope("/x")
        scope["method"] = method

        async def receive() -> Message:
            return {"type": "http.request"}

        sent: list[Message] = []

        async def send(message: Message) -> None:
            sent.append(message)

        await router.app(scope, receive, send)
        assert sent[0]["status"] == 200
        assert len(lines) == 1
        assert re.fullmatch(r"--> \[invalid method\] /x 200 \d+ms", lines[0])

    @pytest.mark.parametrize(
        ("method", "logged_as"), [("get", "GET"), ("Post", "POST"), ("patch", "patch")]
    )
    async def test_uppercases_the_methods_fetch_normalizes(
        self, method: str, logged_as: str
    ) -> None:
        router = Router()
        router.routes["/x"] = ok()
        lines = logged(router)
        await router.call("/x", method)
        assert lines[0].startswith(f"--> {logged_as} /x 200 ")

    @pytest.mark.parametrize(
        "changes",
        [
            {"raw_path": "/str-not-bytes"},
            {"raw_path": b"/x", "query_string": "not-bytes"},
            {"raw_path": b"x"},
        ],
        ids=["str-raw-path", "str-query", "not-origin-form"],
    )
    async def test_logs_an_unreadable_target_without_failing_the_request(
        self, changes: dict[str, object]
    ) -> None:
        router = Router()
        router.routes["/x"] = ok()
        lines = logged(router)
        scope = http_scope("/x?token=secret")
        scope.update(changes)

        async def receive() -> Message:
            return {"type": "http.request"}

        async def send(_message: Message) -> None:
            return None

        await router.app(scope, receive, send)
        assert re.fullmatch(r"--> GET \[unreadable target\] 200 \d+ms", lines[0])
        assert "secret" not in lines[0]

    @pytest.mark.parametrize("raw_path", [b"/a\r\nb", b"/a\x1bb", b"/a#frag?token=secret"])
    async def test_keeps_controls_and_fragments_out_of_the_line(self, raw_path: bytes) -> None:
        lines: list[str] = []

        async def app(_scope: Scope, _receive: Receive, send: Send) -> None:
            await respond(send)

        scope = http_scope("/x?token=secret")
        scope["raw_path"] = raw_path

        async def receive() -> Message:
            return {"type": "http.request"}

        async def send(_message: Message) -> None:
            return None

        await RequestLogger(app, emit=lines.append)(scope, receive, send)
        assert len(lines) == 1
        assert "\n" not in lines[0]
        assert "\r" not in lines[0]
        assert "\x1b" not in lines[0]
        assert "secret" not in lines[0]

    async def test_writes_the_line_when_the_body_is_complete_not_after_background_work(
        self,
    ) -> None:
        router = Router()
        router.routes["/api/after"] = ok()

        async def page(_scope: Scope, _receive: Receive, send: Send) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"a", "more_body": True})
            await router.call("/api/during")
            await send({"type": "http.response.body", "body": b"b"})
            # Background work, as Starlette's BackgroundTasks runs it.
            await router.call("/api/after?token=secret")

        router.routes["/api/during"] = ok()
        router.routes["/page"] = page
        lines = logged(router)
        await router.call("/page")
        assert [re.sub(r"\d+ms", "Nms", line) for line in lines] == [
            "--> GET /page 200 Nms [GET /api/during 200 Nms]",
            "--> (in-process) GET /api/after?token=[redacted] 200 Nms",
        ]

    async def test_writes_the_line_for_a_pathsend_response(self) -> None:
        lines: list[str] = []

        async def app(_scope: Scope, _receive: Receive, send: Send) -> None:
            await send({"type": "http.response.start", "status": 206, "headers": []})
            await send({"type": "http.response.debug", "info": {}})
            await send({"type": "http.response.pathsend", "path": "/tmp/x"})

        async def receive() -> Message:
            return {"type": "http.request"}

        async def send(_message: Message) -> None:
            return None

        await RequestLogger(app, emit=lines.append)(http_scope("/f"), receive, send)
        assert re.fullmatch(r"--> GET /f 206 \d+ms", lines[0])

    @pytest.mark.parametrize("status", ["200", True, None])
    async def test_logs_a_500_for_a_status_that_is_not_an_int(self, status: object) -> None:
        lines: list[str] = []

        async def app(_scope: Scope, _receive: Receive, send: Send) -> None:
            await send({"type": "http.response.start", "status": status, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        async def receive() -> Message:
            return {"type": "http.request"}

        async def send(_message: Message) -> None:
            return None

        await RequestLogger(app, emit=lines.append)(http_scope("/s"), receive, send)
        assert re.fullmatch(r"--> GET /s 500 \d+ms", lines[0])

    async def test_logs_a_cancelled_request_as_500(self) -> None:
        router = Router()

        async def hangs(_scope: Scope, _receive: Receive, _send: Send) -> None:
            await asyncio.Event().wait()

        router.routes["/hangs"] = hangs
        lines = logged(router)
        task = asyncio.create_task(router.call("/hangs"))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert re.fullmatch(r"--> GET /hangs 500 \d+ms", lines[0])

    async def test_resolves_the_default_logger_per_line(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        router = Router()
        router.routes["/x"] = ok()
        router.app = RequestLogger(router)
        records: list[logging.LogRecord] = []

        class Collect(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record)

        handler = Collect()
        target = logging.getLogger("udibo.oauth2.log")
        target.addHandler(handler)
        try:
            with caplog.at_level(logging.INFO, logger="udibo.oauth2.log"):
                await router.call("/x?token=secret")
        finally:
            target.removeHandler(handler)
        assert next(record.getMessage() for record in records).startswith(
            "--> GET /x?token=[redacted] 200 "
        )

    def test_refuses_an_application_or_emit_that_is_not_callable(self) -> None:
        with pytest.raises(TypeError, match="ASGI application"):
            RequestLogger(None)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="emit"):
            RequestLogger(ok(), emit="print")  # type: ignore[arg-type]


# ---------------------------------------------------------------- WSGI

WsgiRoute = Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]


def environ_for(target: str, method: str = "GET") -> dict[str, Any]:
    path, _, query = target.partition("?")
    return {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "SERVER_NAME": "app.example.com",
        "SERVER_PORT": "443",
        "wsgi.url_scheme": "https",
    }


class WsgiRouter:
    def __init__(self) -> None:
        self.routes: dict[str, WsgiRoute] = {}
        self.app: Callable[..., Iterable[bytes]] = self
        self.lines: list[str] = []

    def __call__(
        self, environ: dict[str, Any], start_response: Callable[..., Any]
    ) -> Iterable[bytes]:
        return self.routes[environ["PATH_INFO"]](environ, start_response)

    def call(self, target: str, method: str = "GET") -> tuple[str, bytes]:
        statuses: list[str] = []

        def write(_data: bytes) -> None:
            return None

        def start_response(status: str, _headers: object, _exc_info: object = None) -> Any:
            statuses.append(status)
            return write

        body = self.app(environ_for(target, method), start_response)
        try:
            data = b"".join(body)
        finally:
            close = getattr(body, "close", None)
            if close is not None:
                close()
        return statuses[-1], data

    def logged(self) -> WsgiRouter:
        self.app = WsgiRequestLogger(self, emit=self.lines.append)
        return self


def wsgi_ok(status: str = "200 OK") -> WsgiRoute:
    def handler(_environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        start_response(status, [("content-type", "text/plain")])
        return [b"ok"]

    return handler


class TestWsgiRequestLogger:
    def test_logs_one_line_per_request_without_the_token(self) -> None:
        secret = str(uuid.uuid4())
        router = WsgiRouter()
        router.routes["/reset-password"] = wsgi_ok()
        router.logged().call(f"/reset-password?token={secret}")
        assert secret not in "\n".join(router.lines)
        assert re.fullmatch(
            r"--> GET /reset-password\?token=\[redacted\] 200 \d+ms", router.lines[0]
        )

    def test_logs_the_method_and_status(self) -> None:
        router = WsgiRouter()
        router.routes["/x"] = wsgi_ok("302 Found")
        router.logged().call("/x", "POST")
        assert re.fullmatch(r"--> POST /x 302 \d+ms", router.lines[0])

    def test_folds_in_process_requests_into_the_outer_line(self) -> None:
        router = WsgiRouter()
        router.routes["/api/shell"] = wsgi_ok()
        router.routes["/api/missing"] = wsgi_ok("404 Not Found")

        def page(_environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
            router.call("/api/shell")
            router.call("/api/missing?token=secret")
            start_response("200 OK", [])
            return [b"page"]

        router.routes["/page"] = page
        router.logged().call("/page")
        assert len(router.lines) == 1
        assert re.fullmatch(
            r"--> GET /page 200 \d+ms "
            r"\[GET /api/shell 200 \d+ms, GET /api/missing\?token=\[redacted\] 404 \d+ms\]",
            router.lines[0],
        )

    def test_writes_the_line_on_the_first_chunk_of_a_lazy_response(self) -> None:
        router = WsgiRouter()

        def lazy(_environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterator[bytes]:
            start_response("201 Created", [])
            yield b"one"
            yield b"two"

        router.routes["/lazy"] = lazy
        _, data = router.logged().call("/lazy")
        assert data == b"onetwo"
        assert len(router.lines) == 1
        assert re.fullmatch(r"--> GET /lazy 201 \d+ms", router.lines[0])

    def test_writes_a_500_line_for_a_lazy_response_closed_before_its_status(self) -> None:
        router = WsgiRouter()
        closed: list[bool] = []

        class Body:
            def __iter__(self) -> Iterator[bytes]:
                return iter(())

            def close(self) -> None:
                closed.append(True)

        router.routes["/empty"] = lambda _e, _s: Body()
        logger = WsgiRequestLogger(router, emit=router.lines.append)
        body = logger(environ_for("/empty"), lambda *_a: lambda _data: None)
        assert list(body) == []
        body.close()  # type: ignore[attr-defined]
        assert closed == [True]
        assert len(router.lines) == 1
        assert re.fullmatch(r"--> GET /empty 500 \d+ms", router.lines[0])

    def test_writes_a_500_line_when_a_lazy_response_raises(self) -> None:
        router = WsgiRouter()

        def broken(_environ: dict[str, Any], _start: Callable[..., Any]) -> Iterator[bytes]:
            raise RuntimeError("lazy boom")
            yield b""  # pragma: no cover

        router.routes["/broken"] = broken
        with pytest.raises(RuntimeError, match="lazy boom"):
            router.logged().call("/broken")
        assert len(router.lines) == 1
        assert re.fullmatch(r"--> GET /broken 500 \d+ms", router.lines[0])

    def test_writes_a_500_line_for_an_application_that_raises(self) -> None:
        router = WsgiRouter()

        def throws(_environ: dict[str, Any], _start: Callable[..., Any]) -> Iterable[bytes]:
            raise RuntimeError("boom")

        router.routes["/throws"] = throws
        with pytest.raises(RuntimeError, match="boom"):
            router.logged().call("/throws?token=secret")
        assert re.fullmatch(r"--> GET /throws\?token=\[redacted\] 500 \d+ms", router.lines[0])

    def test_keeps_the_last_status_after_an_error_response(self) -> None:
        router = WsgiRouter()

        def retried(
            _environ: dict[str, Any], start_response: Callable[..., Any]
        ) -> Iterable[bytes]:
            start_response("200 OK", [])
            start_response("500 Internal Server Error", [], (RuntimeError, RuntimeError(), None))
            return [b""]

        router.routes["/retried"] = retried
        router.logged().call("/retried")
        assert re.fullmatch(r"--> GET /retried 500 \d+ms", router.lines[0])

    def test_logs_a_malformed_target_without_echoing_it(self) -> None:
        router = WsgiRouter()
        router.routes["/x"] = wsgi_ok()
        logger = WsgiRequestLogger(router, emit=router.lines.append)
        environ = environ_for("/x?token=secret")
        environ["REQUEST_URI"] = "http://evil.example/x?token=secret"
        logger(environ, lambda *_a: lambda _data: None)
        assert re.fullmatch(r"--> GET \[unreadable target\] 200 \d+ms", router.lines[0])

    @pytest.mark.parametrize("method", ["GET\r\n--> POST /x 200 1ms", "G T", ""])
    def test_logs_a_method_that_is_not_a_token_as_invalid(self, method: str) -> None:
        router = WsgiRouter()
        router.routes["/x"] = wsgi_ok()
        logger = WsgiRequestLogger(router, emit=router.lines.append)
        environ = environ_for("/x")
        environ["REQUEST_METHOD"] = method
        logger(environ, lambda *_a: lambda _data: None)
        assert len(router.lines) == 1
        assert re.fullmatch(r"--> \[invalid method\] /x 200 \d+ms", router.lines[0])

    @pytest.mark.parametrize(
        "changes",
        [{"PATH_INFO": "/\u20ac"}, {"RAW_URI": "*"}, {"RAW_URI": "http://evil.example/x?token=s"}],
        ids=["non-latin-1", "asterisk", "absolute-form"],
    )
    def test_logs_an_unreadable_target_without_failing_the_request(
        self, changes: dict[str, str]
    ) -> None:
        router = WsgiRouter()
        router.routes["/x"] = wsgi_ok()
        router.routes["/\u20ac"] = wsgi_ok()
        logger = WsgiRequestLogger(router, emit=router.lines.append)
        environ = environ_for("/x?token=s")
        environ.update(changes)
        logger(environ, lambda *_a: lambda _data: None)
        assert re.fullmatch(r"--> GET \[unreadable target\] 200 \d+ms", router.lines[0])

    @pytest.mark.parametrize("status", ["\u00b200 OK", "abc", "\u0661\u0662\u0663 X", "2"])
    def test_logs_a_status_line_without_three_ascii_digits_as_500(self, status: str) -> None:
        router = WsgiRouter()
        router.routes["/x"] = wsgi_ok(status)
        logger = WsgiRequestLogger(router, emit=router.lines.append)
        logger(environ_for("/x"), lambda *_a: lambda _data: None)
        assert re.fullmatch(r"--> GET /x 500 \d+ms", router.lines[0])

    def test_keeps_the_sent_status_when_the_server_refuses_a_late_error(self) -> None:
        router = WsgiRouter()

        def late(_environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterator[bytes]:
            start_response("200 OK", [])
            yield b"sent"
            start_response("500 Internal Server Error", [], (RuntimeError, RuntimeError(), None))
            yield b""  # pragma: no cover

        sent: list[str] = []

        def discard(_data: bytes) -> None:
            return None

        def server_start(status: str, _headers: object, exc_info: object = None) -> Any:
            if sent and exc_info is not None:
                raise RuntimeError("headers already sent")
            sent.append(status)
            return discard

        router.routes["/late"] = late
        logger = WsgiRequestLogger(router, emit=router.lines.append)
        body = logger(environ_for("/late"), server_start)
        with pytest.raises(RuntimeError, match="headers already sent"):
            list(body)
        assert re.fullmatch(r"--> GET /late 200 \d+ms", router.lines[0])

    def test_waits_past_an_empty_first_chunk_for_the_status(self) -> None:
        router = WsgiRouter()

        def lazy(_environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterator[bytes]:
            yield b""
            start_response("200 OK", [])
            yield b"ok"

        router.routes["/lazy"] = lazy
        router.logged().call("/lazy")
        assert len(router.lines) == 1
        assert re.fullmatch(r"--> GET /lazy 200 \d+ms", router.lines[0])

    def test_handles_a_lazy_body_without_close(self) -> None:
        router = WsgiRouter()

        class Body:
            def __init__(self, start_response: Callable[..., Any]) -> None:
                self.start_response = start_response
                self.done = False

            def __iter__(self) -> Iterator[bytes]:
                return self

            def __next__(self) -> bytes:
                if self.done:
                    raise StopIteration
                self.done = True
                self.start_response("204 No Content", [])
                return b""

        router.routes["/nc"] = lambda _e, start: Body(start)
        router.logged().call("/nc")
        assert re.fullmatch(r"--> GET /nc 204 \d+ms", router.lines[0])

    def test_gives_calls_made_while_the_body_streams_plain_lines(self) -> None:
        router = WsgiRouter()
        router.routes["/api"] = wsgi_ok()

        def page(_environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterator[bytes]:
            start_response("200 OK", [])
            router.call("/api")
            yield b"page"

        router.routes["/page"] = page
        router.logged().call("/page")
        assert [re.sub(r"\d+ms", "Nms", line) for line in router.lines] == [
            "--> GET /api 200 Nms",
            "--> GET /page 200 Nms",
        ]

    def test_refuses_an_application_that_is_not_callable(self) -> None:
        with pytest.raises(TypeError, match="WSGI application"):
            WsgiRequestLogger(None)  # type: ignore[arg-type]
