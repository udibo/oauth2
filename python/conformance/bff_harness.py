"""The Python BFF harness for the language-neutral conformance suite.

:class:`~udibo.oauth2.bff.Bff` over a ``DirectClient``, behind the BFF control
API that ``conformance/HARNESS.md`` defines, mirroring
``typescript/conformance/bff-harness.ts``. Run it from ``python/`` with
``uv run python conformance/bff_harness.py``; it prints ``Listening on <url>``.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import math
import os
import re
import signal
import threading
from datetime import UTC, datetime, timedelta
from typing import Any, Final, cast

from _frameworks import Framework, WsgiApp, django_app, run_wsgi
from aiohttp import web

from udibo.oauth2._url import parse_url
from udibo.oauth2.asgi import ASGIApp, Message, Receive, Send
from udibo.oauth2.asgi import Scope as AsgiScope
from udibo.oauth2.bff import (
    BackchannelLogoutOptions,
    Bff,
    BffCookieOptions,
    BffCsrfOptions,
    BffProxy,
    EncryptedCookieAuthRequestStorage,
    EncryptedCookieSessionStore,
    MemoryAuthRequestStorageFactory,
    MemorySessionStore,
    SameSite,
)
from udibo.oauth2.client import DirectClient, TokenBundle, UserInfoClaims
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server.dpop import MemoryDpopReplayStore
from udibo.oauth2.sync import LoopRunner
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.transport import AiohttpTransport, HttpLimits

DEFAULT_CLOCK_SECONDS: Final = 1767225600
"""The default clock, 2026-01-01T00:00:00Z, per ``conformance/HARNESS.md``."""

_KEYS: Final[dict[str, frozenset[str]]] = {
    "": frozenset(
        {
            "issuer",
            "client_id",
            "client_secret",
            "scope",
            "origin",
            "api_prefix",
            "api_upstream",
            "default_return_to",
            "refresh_skew_seconds",
            "cookie",
            "csrf",
            "session_store",
            "rp_initiated_logout",
            "backchannel_logout",
            "resolve_user",
        }
    ),
    "cookie": frozenset({"same_site", "secure"}),
    "csrf": frozenset({"enabled"}),
    "backchannel_logout": frozenset({"max_body_bytes", "replay"}),
    "resolve_user": frozenset({"sub"}),
}
_COOKIE_SECRET: Final = "conformance-bff-cookie-secret-0123456789abcdef"
_NOT_FOUND: Final = Response(status=404)


class InvalidConfigurationError(Exception):
    """A configure body this harness cannot honour; answers ``400 invalid_request``."""


def _start_clock() -> ManualClock:
    return ManualClock(datetime.fromtimestamp(DEFAULT_CLOCK_SECONDS, UTC))


def _as_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def move_clock(clock: ManualClock, body: object) -> str | None:
    """Apply a ``POST /__conformance/clock`` body and return why it was refused, if it was."""
    move: dict[str, Any] = body if isinstance(body, dict) else {}  # pyright: ignore[reportUnknownVariableType]
    to, by = _as_int(move.get("set")), _as_int(move.get("advance"))
    if to is not None and "advance" not in move:
        clock.set(datetime.fromtimestamp(to, UTC))
        return None
    if by is not None and by > 0 and "set" not in move:
        clock.advance(timedelta(seconds=by))
        return None
    return "the body is { set: <epoch seconds> } or { advance: <positive seconds> }"


def _origin_of(url: str) -> str:
    parsed = parse_url(url)
    if parsed is None or parsed.origin == "null":
        raise InvalidConfigurationError(f"{url} is not an absolute URL")
    return parsed.origin


class LoopbackOriginsTransport:
    """Reaches the issuer and upstream origins on loopback, and refuses every other private address.

    ``conformance/HARNESS.md`` lets a client that refuses private-network
    addresses reach the configured origins on loopback, and no others.
    """

    def __init__(self, origins: frozenset[str]) -> None:
        self._origins = origins
        self._local = AiohttpTransport(allow_private_network=True)
        self._public = AiohttpTransport()

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        """Send through the loopback-allowing transport only for a configured origin."""
        parsed = parse_url(request.url)
        allowed = parsed is not None and parsed.origin in self._origins
        transport = self._local if allowed else self._public
        return await transport.send(request, limits)

    async def aclose(self) -> None:
        """Close both transports."""
        await self._local.aclose()
        await self._public.aclose()


def _check_keys(body: dict[str, Any]) -> None:
    for scope, allowed in _KEYS.items():
        value: object = body.get(scope) if scope else body
        if value is None and scope:
            continue
        if not isinstance(value, dict):
            raise InvalidConfigurationError(f"{scope} must be an object")
        for key in cast("dict[str, object]", value):
            if key not in allowed:
                raise InvalidConfigurationError(
                    f"unknown field {f'{scope}.' if scope else ''}{key}"
                )


def _optional(body: dict[str, Any], key: str, kind: type | tuple[type, ...]) -> Any:
    value = body.get(key)
    if value is not None and (
        not isinstance(value, kind) or isinstance(value, bool) != (kind is bool)
    ):
        raise InvalidConfigurationError(f"{key} has the wrong type")
    return value


def _stores(kind: str, origin: str, clock: ManualClock) -> dict[str, Any]:
    if kind == "cookie":
        return {
            "session_store": EncryptedCookieSessionStore(
                secret=_COOKIE_SECRET, key_context=origin, clock=clock
            ),
            "auth_request_storage": EncryptedCookieAuthRequestStorage(
                secret=_COOKIE_SECRET, key_context=origin, clock=clock
            ),
        }
    return {
        "session_store": MemorySessionStore(clock=clock),
        "auth_request_storage": MemoryAuthRequestStorageFactory(clock=clock),
    }


def _settings(body: dict[str, Any]) -> dict[str, Any]:
    """The options a configure body sets; a field it leaves out keeps the library default."""
    options: dict[str, Any] = {}
    if (scope := _optional(body, "scope", str)) is not None:
        options["scope"] = scope
    if (return_to := _optional(body, "default_return_to", str)) is not None:
        options["default_return_to"] = return_to
    if (skew := _optional(body, "refresh_skew_seconds", (int, float))) is not None:
        options["refresh_skew"] = timedelta(seconds=skew)
    cookie: dict[str, Any] = body.get("cookie") or {}
    cookie_options: dict[str, Any] = {}
    if (secure := _optional(cookie, "secure", bool)) is not None:
        cookie_options["secure"] = secure
    if (same_site := _optional(cookie, "same_site", str)) is not None:
        try:
            cookie_options["same_site"] = SameSite(same_site)
        except ValueError:
            raise InvalidConfigurationError(f"same_site {same_site} is not supported") from None
    options["cookie"] = BffCookieOptions(**cookie_options)
    if (rp_logout := _optional(body, "rp_initiated_logout", bool)) is not None:
        options["rp_initiated_logout"] = rp_logout
    csrf: dict[str, Any] = body.get("csrf") or {}
    if (enabled := _optional(csrf, "enabled", bool)) is not None:
        options["csrf"] = BffCsrfOptions(enabled=enabled)
    return options


class Built:
    """One configured BFF: its ASGI app and what to close when it is replaced."""

    def __init__(
        self,
        app: ASGIApp,
        client: DirectClient,
        transport: LoopbackOriginsTransport,
        wsgi: WsgiApp | None = None,
    ) -> None:
        self.app = app
        self.wsgi = wsgi
        self._client = client
        self._transport = transport

    async def aclose(self) -> None:
        """Close the client and the transport."""
        await self._client.aclose()
        await self._transport.aclose()


def build(
    body: dict[str, Any],
    listening: str,
    clock: ManualClock,
    framework: Framework = Framework.ASGI,
) -> Built:
    """Build the BFF a configure body describes.

    Raises:
        InvalidConfigurationError: For a field it does not know or cannot honour.

    """
    _check_keys(body)
    issuer, client_id = body.get("issuer"), body.get("client_id")
    if not isinstance(issuer, str) or not isinstance(client_id, str):
        raise InvalidConfigurationError("issuer and client_id are required")
    origin_value = _optional(body, "origin", str)
    origin = listening if origin_value is None else _origin_of(origin_value)
    session_store = body.get("session_store", "memory")
    if session_store not in ("memory", "cookie"):
        raise InvalidConfigurationError(f"session_store {session_store} is not memory or cookie")
    upstream = _optional(body, "api_upstream", str)
    origins = {_origin_of(issuer)}
    if upstream is not None:
        origins.add(_origin_of(upstream))
    transport = LoopbackOriginsTransport(frozenset(origins))
    secret = _optional(body, "client_secret", str)
    client = DirectClient(
        issuer=issuer,
        client_id=client_id,
        client_secret=secret or None,
        redirect_uri=f"{origin}/auth/callback",
        allow_insecure_endpoints=True,
        transport=transport,
        clock=clock,
    )
    options: dict[str, Any] = {
        "client": client,
        "clock": clock,
        **_stores(session_store, origin, clock),
        **_settings(body),
    }
    resolve = body.get("resolve_user")
    if resolve is not None:
        resolved_sub = _optional(resolve, "sub", str)
        if not resolved_sub:
            raise InvalidConfigurationError("resolve_user.sub must be a non-empty string")
        resolved: UserInfoClaims = {"sub": resolved_sub}

        def resolve_user(_tokens: TokenBundle, _claims: UserInfoClaims | None) -> UserInfoClaims:
            return dict(resolved)

        options["resolve_user"] = resolve_user
    backchannel = body.get("backchannel_logout")
    if backchannel is not None:
        settings: dict[str, Any] = {}
        if (cap := _optional(backchannel, "max_body_bytes", int)) is not None:
            settings["max_body_bytes"] = cap
        if _optional(backchannel, "replay", bool) is True:
            settings["replay_store"] = MemoryDpopReplayStore(clock=clock)
        options["backchannel_logout"] = BackchannelLogoutOptions(**settings)
    try:
        bff = Bff(**options)
    except (TypeError, ValueError) as error:
        raise InvalidConfigurationError(str(error)) from error
    inner: ASGIApp = _not_found
    proxy: BffProxy | None = None
    prefix = str(_optional(body, "api_prefix", str) or "/api").rstrip("/")
    if upstream is not None:
        proxy = bff.proxy(upstream, strip_prefix=prefix, transport=transport)
        inner = _mounted(prefix, proxy)
    if framework is Framework.DJANGO:
        return Built(_django_app(bff, proxy, prefix), client, transport)
    if framework is Framework.FLASK:
        return Built(_not_found, client, transport, _flask_app(bff, proxy, prefix))
    return Built(bff.asgi(inner), client, transport)


def _django_app(bff: Bff, proxy: BffProxy | None, prefix: str) -> ASGIApp:
    from django.urls import re_path  # noqa: PLC0415

    from udibo.oauth2 import django as adapter  # noqa: PLC0415

    patterns: list[Any] = adapter.bff_urls(bff)
    if proxy is not None:
        mount = re.escape(prefix.removeprefix("/"))
        patterns.append(re_path(rf"^{mount}(?:/.*)?$", adapter.bff_proxy(proxy)))
    return django_app(patterns)


def _flask_app(bff: Bff, proxy: BffProxy | None, prefix: str) -> WsgiApp:
    from flask import Flask  # noqa: PLC0415

    from udibo.oauth2 import flask as adapter  # noqa: PLC0415

    runner = LoopRunner(asyncio.get_running_loop())
    app = Flask("udibo_oauth2_bff_conformance")
    app.register_blueprint(adapter.bff_blueprint(bff, runner=runner))
    if proxy is not None:
        view = adapter.bff_proxy(proxy, runner=runner)
        app.add_url_rule(prefix, view_func=view, provide_automatic_options=False)
        app.add_url_rule(f"{prefix}/<path:rest>", view_func=view, provide_automatic_options=False)
    return app.wsgi_app


async def _not_found(scope: AsgiScope, receive: Receive, send: Send) -> None:
    await send({"type": "http.response.start", "status": 404, "headers": []})
    await send({"type": "http.response.body", "body": b"", "more_body": False})


def _mounted(prefix: str, proxy: BffProxy) -> ASGIApp:
    async def app(scope: AsgiScope, receive: Receive, send: Send) -> None:
        path = str(scope.get("path", ""))
        if path == prefix or path.startswith(f"{prefix}/"):
            await proxy(scope, receive, send)
            return
        await _not_found(scope, receive, send)

    return app


async def run_asgi(app: ASGIApp, request: web.Request) -> web.StreamResponse:
    """Run ``app`` for one aiohttp request, as an ASGI server would."""
    raw_path, _, query = request.raw_path.partition("?")
    host = request.transport.get_extra_info("sockname") if request.transport else None
    scope: AsgiScope = {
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


def _invalid(status: int, message: str) -> web.Response:
    return web.json_response(
        {"error": "invalid_request", "error_description": message}, status=status
    )


class BffHarness:
    """The BFF control API in front of the configured BFF."""

    def __init__(self, framework: Framework = Framework.ASGI) -> None:
        self.framework = framework
        self.origin = ""
        self._clock = _start_clock()
        self._built: Built | None = None
        self.app = web.Application(client_max_size=1024**3)
        self.app.router.add_route("*", "/{tail:.*}", self._handle)
        self.app.on_cleanup.append(self._cleanup)

    async def _cleanup(self, _app: web.Application) -> None:
        await self._replace(None)

    async def _replace(self, built: Built | None) -> None:
        previous, self._built = self._built, built
        if previous is not None:
            await previous.aclose()

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        path = request.path
        if path == "/__conformance/info":
            return web.json_response({"language": "python", "role": "bff"})
        if path.startswith("/__conformance/"):
            return await self._control(request, path)
        if self._built is None:
            return web.json_response({"error": "not_seeded"}, status=503)
        if self._built.wsgi is not None:
            return await run_wsgi(self._built.wsgi, request)
        return await run_asgi(self._built.app, request)

    async def _control(self, request: web.Request, path: str) -> web.StreamResponse:  # noqa: PLR0911
        if request.method != "POST":
            return _invalid(405, "control requests are POST")
        raw = await request.read()
        try:
            body: object = json.loads(raw) if raw else None
        except ValueError:
            body = None
        if path == "/__conformance/clock":
            problem = move_clock(self._clock, body)
            if problem is not None:
                return _invalid(400, problem)
            return web.json_response({"now": math.floor(self._clock.now().timestamp())})
        if path == "/__conformance/bff/reset":
            await self._replace(None)
            self._clock = _start_clock()
            return web.Response(status=204)
        if path == "/__conformance/bff/configure":
            fields: dict[str, Any] = body if isinstance(body, dict) else {}  # pyright: ignore[reportUnknownVariableType]
            try:
                built = build(fields, self.origin, self._clock, self.framework)
            except InvalidConfigurationError as error:
                return _invalid(400, str(error))
            await self._replace(built)
            return web.Response(status=204)
        return web.Response(status=404)


async def serve(port: int, *, exit_with_stdin: bool, framework: Framework = Framework.ASGI) -> None:
    """Serve the harness on ``127.0.0.1`` until a signal (or closed stdin) stops it."""
    harness = BffHarness(framework)
    runner = web.AppRunner(harness.app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()
    bound = runner.addresses[0][1]
    harness.origin = f"http://127.0.0.1:{bound}"
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"Listening on {harness.origin}", flush=True)

    if exit_with_stdin:

        def watch_stdin() -> None:
            # The raw descriptor, not sys.stdin: a thread blocked in a buffered
            # read holds its lock and aborts interpreter shutdown.
            while os.read(0, 65536):
                pass
            with contextlib.suppress(RuntimeError):  # the loop already closed
                loop.call_soon_threadsafe(stop.set)

        threading.Thread(target=watch_stdin, name="stdin-watch", daemon=True).start()
    try:
        await stop.wait()
    finally:
        await runner.cleanup()


def main() -> None:
    """Parse ``--port`` and ``--exit-with-stdin`` and serve."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--exit-with-stdin", action="store_true")
    parser.add_argument(
        "--framework", choices=[item.value for item in Framework], default=Framework.ASGI.value
    )
    arguments = parser.parse_args()
    asyncio.run(
        serve(
            arguments.port,
            exit_with_stdin=arguments.exit_with_stdin,
            framework=Framework(arguments.framework),
        )
    )


if __name__ == "__main__":
    main()
