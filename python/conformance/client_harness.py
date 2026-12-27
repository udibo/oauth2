"""The Python client harness for the language-neutral conformance suite.

`DirectClient` behind the client control API that ``conformance/HARNESS.md``
defines, mirroring ``typescript/conformance/client-harness.ts``. Run it from
``python/`` with ``uv run python conformance/client_harness.py``; it prints
``Listening on <url>``.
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
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from aiohttp import web

from udibo.oauth2 import OAuth2Error, Secret
from udibo.oauth2.client import (
    AuthorizationServerEndpoints,
    DirectClient,
    MemoryAuthRequestStorage,
    MemoryRefreshTokenStorage,
    MemoryTokenStorage,
)
from udibo.oauth2.http import Request
from udibo.oauth2.testing import ManualClock

DEFAULT_CLOCK_SECONDS = 1767225600
"""The seed's default ``clock``, 2026-01-01T00:00:00Z, per ``conformance/HARNESS.md``."""

_COMMAND = re.compile(r"/__conformance/client/([a-z_]+)")
_AUTH_METHODS = frozenset({"client_secret_basic", "client_secret_post", "none"})


class UnsupportedConfigurationError(Exception):
    """A command this harness cannot honour; answers ``400`` ``client_error``."""


@dataclass(slots=True)
class _Session:
    client: DirectClient
    tokens: MemoryTokenStorage
    refresh_tokens: MemoryRefreshTokenStorage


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


def _text(body: dict[str, Any], key: str) -> str | None:
    value = body.get(key)
    return value if isinstance(value, str) and value else None


def _fixed_endpoints(body: dict[str, Any]) -> AuthorizationServerEndpoints | None:
    fixed = body.get("endpoints")
    if fixed is None:
        return None
    if not isinstance(fixed, dict):
        raise UnsupportedConfigurationError("endpoints must be an object")
    urls: dict[str, str | None] = {}
    for key in ("authorization", "token", "jwks", "device_authorization"):
        value = fixed.get(key)  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
        if value is not None and not (isinstance(value, str) and value):
            raise UnsupportedConfigurationError(f"endpoints.{key} must be a URL")
        urls[key] = value  # pyright: ignore[reportUnknownArgumentType]
    if urls["authorization"] is None or urls["token"] is None or urls["jwks"] is None:
        raise UnsupportedConfigurationError("endpoints needs authorization, token and jwks")
    return AuthorizationServerEndpoints(
        authorization=urls["authorization"],
        token=urls["token"],
        jwks=urls["jwks"],
        device_authorization=urls["device_authorization"],
    )


def _configure(body: dict[str, Any], clock: ManualClock) -> _Session:
    method = body.get("token_endpoint_auth_method")
    if method is not None and method not in _AUTH_METHODS:
        raise UnsupportedConfigurationError(
            f"token_endpoint_auth_method {method} is not supported by DirectClient"
        )
    issuer, client_id = _text(body, "issuer"), _text(body, "client_id")
    if issuer is None or client_id is None:
        raise UnsupportedConfigurationError("configure needs issuer and client_id")
    for flag in ("dpop", "allow_private_network"):
        if flag in body and not isinstance(body[flag], bool):
            raise UnsupportedConfigurationError(f"{flag} must be true or false")
    secret = _text(body, "client_secret")
    timeout_ms = body.get("timeout_ms")
    if timeout_ms is not None and not (
        isinstance(timeout_ms, (int, float))
        and not isinstance(timeout_ms, bool)
        and math.isfinite(timeout_ms)
        and timeout_ms > 0
    ):
        raise UnsupportedConfigurationError("timeout_ms must be a positive number")
    endpoints = _fixed_endpoints(body)
    tokens = MemoryTokenStorage()
    refresh_tokens = MemoryRefreshTokenStorage()
    client = DirectClient(
        issuer=None if endpoints else issuer,
        endpoints=endpoints,
        expected_issuer=issuer if endpoints else None,
        client_id=client_id,
        client_secret=secret,
        redirect_uri=_text(body, "redirect_uri"),
        dpop=body.get("dpop") is True,
        token_endpoint_auth_method=(
            "client_secret_post" if method == "client_secret_post" and secret else None
        ),
        timeout=None if timeout_ms is None else timedelta(milliseconds=timeout_ms),
        allow_private_network=body.get("allow_private_network") is not False,
        allow_insecure_endpoints=True,
        clock=clock,
        token_storage=tokens,
        refresh_token_storage=refresh_tokens,
        auth_request_storage=MemoryAuthRequestStorage(clock=clock),
    )
    return _Session(client, tokens, refresh_tokens)


async def _token_response(session: _Session) -> dict[str, Any]:
    bundle = await session.tokens.get()
    refresh_token = await session.refresh_tokens.get()
    result: dict[str, Any] = {}
    if bundle is not None:
        result["access_token"] = bundle.access_token.expose()
        result["token_type"] = bundle.token_type
        if bundle.scope is not None:
            result["scope"] = bundle.scope
        if bundle.id_token is not None:
            result["id_token"] = bundle.id_token.expose()
        if bundle.access_token_expires_at is not None:
            result["expires_at"] = math.floor(bundle.access_token_expires_at.timestamp())
    if refresh_token is not None and not refresh_token.is_empty:
        result["refresh_token"] = refresh_token.expose()
    return result


def _timed_out(error: BaseException) -> bool:
    cause: BaseException | None = error
    while cause is not None:
        if isinstance(cause, TimeoutError):
            return True
        cause = cause.__cause__
    return False


def _error_response(error: BaseException) -> web.Response:
    code = (
        str(error.code)
        if isinstance(error, OAuth2Error) and not _timed_out(error)
        else "client_error"
    )
    return web.json_response({"error": code, "error_description": str(error)}, status=400)


def _parse_body(raw: bytes) -> object:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode("utf-8", "replace")


async def _request(session: _Session, body: dict[str, Any]) -> dict[str, Any]:
    method = body.get("method")
    url = body.get("url")
    if not isinstance(url, str):
        raise UnsupportedConfigurationError("request needs a url")
    headers: tuple[tuple[str, str], ...] = ()
    payload = b""
    if "body" in body:
        payload = json.dumps(body["body"], separators=(",", ":")).encode()
        headers = (("content-type", "text/plain;charset=UTF-8"),)
    response = await session.client.fetch(
        Request(
            method=method if isinstance(method, str) else "GET",
            url=url,
            headers=headers,
            body=payload,
        )
    )
    merged: dict[str, str] = {}
    for name, value in response.headers:
        merged[name] = f"{merged[name]}, {value}" if name in merged else value
    return {"status": response.status, "headers": merged, "body": _parse_body(response.body)}


async def _revoke(session: _Session, body: dict[str, Any]) -> None:
    hint: Literal["access_token", "refresh_token"] = (
        "refresh_token" if body.get("token_type_hint") == "refresh_token" else "access_token"
    )
    token: Secret | None
    if hint == "refresh_token":
        token = await session.refresh_tokens.get()
    else:
        bundle = await session.tokens.get()
        token = None if bundle is None else bundle.access_token
    if token is None or token.is_empty:
        raise UnsupportedConfigurationError(f"no {hint} held")
    await session.client.revoke(token, token_type_hint=hint)


async def _run(session: _Session, name: str, body: dict[str, Any]) -> object:  # noqa: PLR0911
    client = session.client
    if name == "authorize":
        extra = body.get("extra")
        scope = body.get("scope")
        redirect = await client.login(
            scope=scope if isinstance(scope, str) else None,
            extra_params=extra if isinstance(extra, dict) and extra else None,  # pyright: ignore[reportUnknownArgumentType]
        )
        return {"url": redirect.url}
    if name == "callback":
        url = body.get("url")
        if not isinstance(url, str):
            raise UnsupportedConfigurationError("callback needs a url")
        _, _, query = url.partition("?")
        await client.handle_authorization_callback(query.partition("#")[0])
        return await _token_response(session)
    if name == "refresh":
        await client.refresh()
        return await _token_response(session)
    if name == "device_authorize":
        scope = body.get("scope")
        return dict(
            await client.start_device_authorization(scope=scope if isinstance(scope, str) else None)
        )
    if name == "device_poll":
        device_code = body.get("device_code")
        if not isinstance(device_code, str):
            raise UnsupportedConfigurationError("device_poll needs a device_code")
        interval = _as_int(body.get("interval"))
        await client.poll_device_token(
            device_code, interval=None if interval is None else timedelta(seconds=interval)
        )
        return await _token_response(session)
    if name == "logout":
        await client.logout()
        return {"cleared": await session.refresh_tokens.get() is None}
    if name == "revoke":
        await _revoke(session, body)
        return {}
    if name == "request":
        return await _request(session, body)
    raise UnsupportedConfigurationError(f"no client command {name}")


class ClientHarness:
    """The client control API as an aiohttp application."""

    def __init__(self) -> None:
        self._session: _Session | None = None
        self._clock = _start_clock()
        self.app = web.Application()
        self.app.router.add_route("*", "/{tail:.*}", self._handle)
        self.app.on_cleanup.append(self._cleanup)

    async def _cleanup(self, _app: web.Application) -> None:
        await self._drop_session()

    async def _drop_session(self) -> None:
        session, self._session = self._session, None
        if session is not None:
            await session.client.aclose()

    async def _handle(self, request: web.Request) -> web.StreamResponse:  # noqa: PLR0911
        path = request.path
        if path == "/__conformance/info":
            return web.json_response({"language": "python", "role": "client"})
        if request.method != "POST":
            return web.json_response(
                {"error": "invalid_request", "error_description": "control requests are POST"},
                status=405,
            )
        body = _parse_body(await request.read())
        if path == "/__conformance/clock":
            problem = move_clock(self._clock, body)
            if problem is not None:
                return web.json_response(
                    {"error": "invalid_request", "error_description": problem}, status=400
                )
            return web.json_response({"now": math.floor(self._clock.now().timestamp())})
        match = _COMMAND.fullmatch(path)
        if match is None:
            return web.Response(status=404)
        name = match.group(1)
        fields: dict[str, Any] = body if isinstance(body, dict) else {}  # pyright: ignore[reportUnknownVariableType]
        try:
            if name == "reset":
                await self._drop_session()
                self._clock = _start_clock()
                return web.json_response({})
            if name == "configure":
                session = _configure(fields, self._clock)
                await self._drop_session()
                self._session = session
                return web.json_response({})
            if self._session is None:
                raise UnsupportedConfigurationError("configure first")  # noqa: TRY301
            return web.json_response(await _run(self._session, name, fields))
        except Exception as error:  # noqa: BLE001 - every failure answers 400
            return _error_response(error)


async def serve(port: int, *, exit_with_stdin: bool) -> None:
    """Serve the harness on ``127.0.0.1`` until a signal (or closed stdin) stops it."""
    runner = web.AppRunner(ClientHarness().app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()
    bound = runner.addresses[0][1]
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"Listening on http://127.0.0.1:{bound}", flush=True)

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
    arguments = parser.parse_args()
    asyncio.run(serve(arguments.port, exit_with_stdin=arguments.exit_with_stdin))


if __name__ == "__main__":
    main()
