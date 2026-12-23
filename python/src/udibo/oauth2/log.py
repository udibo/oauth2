"""Request logging that removes query values, including OAuth callback credentials.

:class:`RequestLogger` wraps an ASGI application (FastAPI, Starlette, Django
under ASGI) and :class:`WsgiRequestLogger` a WSGI one (Flask, Django under
WSGI). Each writes one line per request: method, redacted target, status and
elapsed milliseconds, never headers, bodies or query values. Mount the logger
outermost, around the authentication routes, so callback codes and state stay
out of logs.

Lines go to the ``emit`` callable given, or else to the ``udibo.oauth2.log``
logger at ``INFO``. Python drops ``INFO`` records until logging is
configured (``logging.basicConfig(level=logging.INFO)``, or the server's own
configuration), where TypeScript prints to the console.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable, Iterable, Iterator
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Final, TypeAlias
from urllib.parse import quote

from ada_url import URLSearchParams

from udibo.oauth2._url import parse_url
from udibo.oauth2._wsgi import target_from_environ
from udibo.oauth2.asgi import ASGIApp, Message, Receive, Scope, Send

__all__ = [
    "Emit",
    "RequestLogger",
    "StartResponse",
    "WsgiApplication",
    "WsgiRequestLogger",
    "redacted_request_target",
]

Emit: TypeAlias = Callable[[str], None]
"""Receives each finished log line."""

StartResponse: TypeAlias = Callable[..., Callable[[bytes], object]]
"""WSGI ``start_response(status, headers, exc_info=None)``."""

WsgiApplication: TypeAlias = Callable[[dict[str, Any], StartResponse], Iterable[bytes]]
"""A WSGI application."""

_LOGGER: Final = logging.getLogger(__name__)
_REDACTED: Final = "[redacted]"
_UNREADABLE_TARGET: Final = "[unreadable target]"
_INVALID_METHOD: Final = "[invalid method]"
_TARGET_BASE: Final = "http://localhost"
_TOKEN: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# The methods the Fetch standard uppercases (fetch normalizes them, so Hono
# logs "GET" for a "get" request); any other token stays as sent.
_NORMALIZED_METHODS: Final = frozenset({"DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"})
_STATUS: Final = re.compile(r"[0-9]{3}")


def _encode_uri_component(value: str) -> str:
    # The characters JavaScript's encodeURIComponent leaves as they are.
    return quote(value, safe="!'()*-._~")


def redacted_request_target(url: str) -> str:
    """Return the request target of ``url`` with every query value replaced by ``[redacted]``.

    Keeps the pathname and the percent-encoded parameter names, repeats
    included, and drops the origin and fragment. Use it before recording a
    request URL. Paths and parameter names must themselves hold no secrets.

    >>> redacted_request_target("https://app.example.com/auth/callback?code=secret&state=nonce")
    '/auth/callback?code=[redacted]&state=[redacted]'

    Args:
        url: An absolute request URL.

    Raises:
        ValueError: When ``url`` is not a valid absolute URL.

    """
    parsed = parse_url(url)
    if parsed is None:
        raise ValueError(f"{url!r} is not a valid absolute URL")
    names = list(URLSearchParams(parsed.search).keys())
    if not names:
        return parsed.pathname
    query = "&".join(f"{_encode_uri_component(name)}={_REDACTED}" for name in names)
    return f"{parsed.pathname}?{query}"


def _redacted_target(read: Callable[[], str]) -> str:
    """The redacted origin-form target ``read`` returns, or a placeholder when it cannot be read.

    A logger never changes whether the application runs, so any failure to
    read the target logs the placeholder.
    """
    try:
        target = read()
        if not target.startswith("/"):
            return _UNREADABLE_TARGET
        return redacted_request_target(_TARGET_BASE + target)
    except Exception:  # noqa: BLE001 - fail closed to the placeholder
        return _UNREADABLE_TARGET


def _method(value: object) -> str:
    """The method as a log token, so it cannot forge a line."""
    if not isinstance(value, str) or _TOKEN.fullmatch(value) is None:
        return _INVALID_METHOD
    upper = value.upper()
    return upper if upper in _NORMALIZED_METHODS else value


def _default_emit(line: str) -> None:
    _LOGGER.info("%s", line)


@dataclass(slots=True)
class _OuterRequest:
    calls: list[str] = field(default_factory=lambda: [])
    answered: bool = False


def _summary(method: str, target: str, status: int, started: float) -> str:
    elapsed = (time.perf_counter() - started) * 1000
    # JavaScript's Math.round: halves round up.
    return f"{method} {target} {status} {int(elapsed + 0.5)}ms"


class _Lines:
    """The sink and folding state one logger's requests share."""

    __slots__ = ("_emit", "outer")

    def __init__(self, emit: Emit | None) -> None:
        if emit is not None and not callable(emit):
            raise TypeError("emit must be a callable taking one line")
        self._emit = emit
        # One variable per logger, so a sub-application with its own logger
        # folds only the requests it sees itself.
        self.outer: ContextVar[_OuterRequest | None] = ContextVar(
            "udibo_oauth2_request_logger", default=None
        )

    def write(self, line: str) -> None:
        # Resolved per line, so a handler configured later still sees it.
        (self._emit or _default_emit)(line)


class _Request:
    """One request's place in a logger's folding: an outer line or a folded call."""

    __slots__ = (
        "_finished",
        "_lines",
        "_method",
        "_outer",
        "_own",
        "_started",
        "_target",
        "_token",
    )

    def __init__(self, lines: _Lines, method: str, target: str) -> None:
        self._lines = lines
        self._method = method
        self._target = target
        self._started = time.perf_counter()
        self._finished = False
        self._outer = lines.outer.get()
        self._own: _OuterRequest | None = None
        self._token: Token[_OuterRequest | None] | None = None
        if self._outer is None:
            self._own = _OuterRequest()
            self._token = lines.outer.set(self._own)

    @property
    def finished(self) -> bool:
        return self._finished

    def leave_context(self) -> None:
        """Stop folding new requests into this one; call where it entered."""
        if self._token is not None:
            self._lines.outer.reset(self._token)
            self._token = None

    def finish(self, status: int) -> None:
        """Write or fold this request's line, once.

        Requests made after this one finished, while its context is still
        entered, get lines of their own marked ``(in-process)``.
        """
        if self._finished:
            return
        self._finished = True
        call = _summary(self._method, self._target, status, self._started)
        if self._outer is not None:
            if self._outer.answered:
                self._lines.write(f"--> (in-process) {call}")
            else:
                self._outer.calls.append(call)
            return
        own = self._own
        assert own is not None
        own.answered = True
        folded = f" [{', '.join(own.calls)}]" if own.calls else ""
        self._lines.write(f"--> {call}{folded}")


def _final_status(message: Message, status: int | None) -> tuple[int | None, bool]:
    """The status a sent ASGI message sets, and whether the response is now complete."""
    name = message.get("type")
    if name in {"http.response.start", "websocket.http.response.start"}:
        sent = message.get("status")
        valid = isinstance(sent, int) and not isinstance(sent, bool)
        return (sent if valid else 500), False
    if name in {"http.response.body", "websocket.http.response.body"}:
        return status, not message.get("more_body", False)
    if name == "http.response.pathsend":
        return status, True
    if name == "websocket.accept":
        return (101 if status is None else status), True
    if name == "websocket.close":
        return (403 if status is None else status), True
    return status, False


class RequestLogger:
    """ASGI middleware logging each request as one line, without any query values.

    Each line is ``--> METHOD /path?name=[redacted] STATUS Nms``, written
    when the response is complete (its last body message is sent); headers
    and bodies are never logged. A request whose application raises before
    answering is logged as ``500``; one that raises after answering keeps
    the status it sent. A WebSocket handshake is logged as ``GET`` with
    ``101`` when accepted, the status of a denial response, or ``403`` when
    closed before it was accepted. Lifespan events pass through. A method
    that is not an HTTP token logs as ``[invalid method]`` and a target that
    cannot be read as ``[unreadable target]``.

    A request this middleware sees while it is handling another one (the
    application calling itself in process, for instance through
    ``httpx.ASGITransport``) is folded into the outer request's line, in
    brackets, in completion order. One that finishes after the outer line was
    written, from a task the request started or from its background tasks,
    gets its own line, marked ``(in-process)``. Each logger folds only the
    requests it sees itself; calls made from worker threads are not folded,
    since threads do not inherit the request's context.

    Wrap the outermost application::

        app = RequestLogger(FastAPI())

    """

    __slots__ = ("_app", "_lines")

    def __init__(self, app: ASGIApp, *, emit: Emit | None = None) -> None:
        """Wrap ``app``.

        Raises:
            TypeError: When ``app`` or ``emit`` is not callable.

        """
        if not callable(app):
            raise TypeError("app must be an ASGI application")
        self._app = app
        self._lines = _Lines(emit)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Run the application and write the request's line."""
        kind = scope.get("type")
        if kind not in {"http", "websocket"}:
            await self._app(scope, receive, send)
            return
        method = _method(scope.get("method")) if kind == "http" else "GET"
        request = _Request(self._lines, method, _redacted_target(lambda: _asgi_target(scope)))
        status: int | None = None

        async def observed(message: Message) -> None:
            nonlocal status
            if not request.finished:
                status, complete = _final_status(message, status)
                if complete:
                    request.finish(500 if status is None else status)
            await send(message)

        try:
            await self._app(scope, receive, observed)
        finally:
            request.finish(500 if status is None else status)
            request.leave_context()


class WsgiRequestLogger:
    """WSGI middleware logging each request as one line, without any query values.

    Lines match :class:`RequestLogger`. The line is written once the
    application has returned and chosen its status; for an application that
    sets its status while streaming, when the first non-empty chunk is
    produced, the body ends, or the response is closed. A request whose
    application raises before choosing a status is logged as ``500``.

    Requests the application makes to itself while it runs are folded into
    the outer line, as :class:`RequestLogger` does. Ones it makes while its
    body streams run outside the request's context, so they get plain lines
    of their own without the ``(in-process)`` mark.

    Wrap Flask's ``app.wsgi_app`` or Django's WSGI application::

        app.wsgi_app = WsgiRequestLogger(app.wsgi_app)

    """

    __slots__ = ("_app", "_lines")

    def __init__(self, app: WsgiApplication, *, emit: Emit | None = None) -> None:
        """Wrap ``app``.

        Raises:
            TypeError: When ``app`` or ``emit`` is not callable.

        """
        if not callable(app):
            raise TypeError("app must be a WSGI application")
        self._app = app
        self._lines = _Lines(emit)

    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        """Run the application and write the request's line."""
        method = _method(environ.get("REQUEST_METHOD"))
        request = _Request(
            self._lines, method, _redacted_target(lambda: target_from_environ(environ))
        )
        status: list[int] = []

        def observed(
            status_line: str,
            headers: list[tuple[str, str]],
            exc_info: tuple[type[BaseException], BaseException, TracebackType | None] | None = None,
        ) -> Callable[[bytes], object]:
            # The server may refuse a late call (exc_info after the headers
            # went out): record only a status it accepted.
            write = start_response(status_line, headers, exc_info)
            code = status_line[:3] if isinstance(status_line, str) else ""  # pyright: ignore[reportUnnecessaryIsInstance]
            status[:] = [int(code) if _STATUS.fullmatch(code) else 500]
            return write

        try:
            body = self._app(environ, observed)
        except BaseException:
            request.finish(status[0] if status else 500)
            request.leave_context()
            raise
        request.leave_context()
        if status:
            request.finish(status[0])
            return body
        return _FinishWhenStatusKnown(body, request, status)


class _FinishWhenStatusKnown:
    """A WSGI body that writes the line once the application has chosen its status."""

    __slots__ = ("_body", "_iterator", "_request", "_status")

    def __init__(self, body: Iterable[bytes], request: _Request, status: list[int]) -> None:
        self._body = body
        self._iterator: Iterator[bytes] | None = None
        self._request = request
        self._status = status

    def _finish(self) -> None:
        self._request.finish(self._status[0] if self._status else 500)

    def __iter__(self) -> Iterator[bytes]:
        return self

    def __next__(self) -> bytes:
        if self._iterator is None:
            self._iterator = iter(self._body)
        try:
            chunk = next(self._iterator)
        except BaseException:
            self._finish()
            raise
        if self._status or chunk:
            self._finish()
        return chunk

    def close(self) -> None:
        try:
            close = getattr(self._body, "close", None)
            if close is not None:
                close()
        finally:
            self._finish()


def _asgi_target(scope: Scope) -> str:
    raw_path = scope.get("raw_path")
    if raw_path:
        path = bytes(raw_path).decode("latin-1")
    else:
        root, path = str(scope.get("root_path", "")), str(scope.get("path", "/"))
        if root and not path.startswith(root):
            path = root + path
    query = bytes(scope.get("query_string", b"")).decode("latin-1")
    return path + (f"?{query}" if query else "")
