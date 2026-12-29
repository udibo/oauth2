"""Serve a harness's application through Django or Flask instead of plain ASGI.

Issue #706 runs the shared scenarios through each framework adapter. The
harnesses keep their aiohttp control API and forward every other request to
the seeded application:

- ``asgi``: the package's own ASGI app, as before.
- ``django``: Django's ASGI handler over URL patterns the harness swaps on
  each reset (async views on the harness's loop).
- ``flask``: a Flask (WSGI) app run in a worker thread, as a WSGI server
  runs it. Its adapters reach the async core through a
  :class:`~udibo.oauth2.sync.LoopRunner` bound to the harness's loop, so
  stores built at reset are used on the loop they belong to.
"""

from __future__ import annotations

import asyncio
import enum
import io
import sys
import types
from collections.abc import Callable, Iterable
from typing import Any, Final, cast

from aiohttp import web

from udibo.oauth2.asgi import ASGIApp, Message, Scope

WsgiApp = Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]


class Framework(enum.StrEnum):
    """Where the harness serves the seeded application."""

    ASGI = "asgi"
    DJANGO = "django"
    FLASK = "flask"


_URLCONF: Final = "udibo_conformance_urls"


def django_app(patterns: list[Any]) -> ASGIApp:
    """Django's ASGI handler serving ``patterns`` at the root.

    The first call configures Django for the process; later calls swap the
    URL patterns, since a reset builds a new server.
    """
    import django  # noqa: PLC0415 - only the django framework needs it
    from django.conf import settings  # noqa: PLC0415
    from django.core.asgi import get_asgi_application  # noqa: PLC0415
    from django.urls import clear_url_caches  # noqa: PLC0415

    module = sys.modules.get(_URLCONF)
    if module is None:
        module = types.ModuleType(_URLCONF)
        sys.modules[_URLCONF] = module
    module.urlpatterns = list(patterns)  # type: ignore[attr-defined]
    if not settings.configured:
        settings.configure(
            DEBUG=False,
            SECRET_KEY="udibo-oauth2-conformance",  # noqa: S106 - a test harness
            ALLOWED_HOSTS=["*"],
            ROOT_URLCONF=_URLCONF,
            MIDDLEWARE=[],
            INSTALLED_APPS=[],
            USE_TZ=True,
            DATABASES={},
            APPEND_SLASH=False,
        )
        django.setup()
    clear_url_caches()
    return cast("ASGIApp", get_asgi_application())


async def run_asgi(app: ASGIApp, request: web.Request) -> web.StreamResponse:
    """Run ``app`` for one aiohttp request, as an ASGI server would."""
    raw_path, _, query = request.raw_path.partition("?")
    host = request.transport.get_extra_info("sockname") if request.transport else None
    peer = request.transport.get_extra_info("peername") if request.transport else None
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": f"{request.version.major}.{request.version.minor}",
        "method": request.method,
        "scheme": "http",
        "path": request.path,
        "raw_path": raw_path.encode("latin-1"),
        "query_string": query.encode("latin-1"),
        "root_path": "",
        "headers": [(name.lower(), value) for name, value in request.raw_headers],
        "server": None if host is None else (host[0], host[1]),
        "client": None if peer is None else (peer[0], peer[1]),
    }
    finished = False

    async def receive() -> Message:
        nonlocal finished
        if finished:
            # As a server does: the client stays connected until the
            # response is sent (Django watches for an early disconnect).
            await answered.wait()
            return {"type": "http.disconnect"}
        chunk = await request.content.readany()
        if not chunk:
            finished = True
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.request", "body": chunk, "more_body": True}

    status = 500
    headers: list[tuple[str, str]] = []
    body = bytearray()

    async def send(message: Message) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            headers.extend(
                (name.decode("latin-1"), value.decode("latin-1"))
                for name, value in message.get("headers", [])
            )
        elif message["type"] == "http.response.body":
            body.extend(message.get("body", b""))

    answered = asyncio.Event()
    try:
        await app(scope, receive, send)
    finally:
        answered.set()
    response = web.Response(status=status, body=bytes(body))
    for name, value in headers:
        if name.lower() != "content-length":
            response.headers.add(name, value)
    return response


async def run_wsgi(app: WsgiApp, request: web.Request) -> web.StreamResponse:
    """Run a WSGI ``app`` for one aiohttp request in a worker thread."""
    body = await request.read()
    query = request.raw_path.partition("?")[2]
    sockname = request.transport.get_extra_info("sockname") if request.transport else None
    environ: dict[str, Any] = {
        "REQUEST_METHOD": request.method,
        "SCRIPT_NAME": "",
        "PATH_INFO": request.path.encode("utf-8").decode("latin-1"),
        "QUERY_STRING": query,
        "RAW_URI": request.raw_path,
        "SERVER_NAME": "127.0.0.1" if sockname is None else str(sockname[0]),
        "SERVER_PORT": "80" if sockname is None else str(sockname[1]),
        "SERVER_PROTOCOL": f"HTTP/{request.version.major}.{request.version.minor}",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(body),
        "wsgi.errors": sys.stderr,
        "wsgi.multithread": True,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    for raw_name, raw_value in request.raw_headers:
        key = raw_name.decode("latin-1").upper().replace("-", "_")
        text = raw_value.decode("latin-1")
        if key in {"CONTENT_TYPE", "CONTENT_LENGTH"}:
            environ[key] = text
            continue
        key = f"HTTP_{key}"
        environ[key] = f"{environ[key]},{text}" if key in environ else text

    def call() -> tuple[str, list[tuple[str, str]], bytes]:
        started: list[tuple[str, list[tuple[str, str]]]] = []

        def start_response(
            status: str, headers: list[tuple[str, str]], _exc_info: object = None
        ) -> Callable[[bytes], None]:
            started[:] = [(status, headers)]
            return lambda _data: None

        result = app(environ, start_response)
        try:
            data = b"".join(result)
        finally:
            close = getattr(result, "close", None)
            if close is not None:
                close()
        status, headers = started[0]
        return status, headers, data

    status, headers, data = await asyncio.to_thread(call)
    response = web.Response(status=int(status[:3]), body=data)
    for name, value in headers:
        if name.lower() != "content-length":
            response.headers.add(name, value)
    return response
