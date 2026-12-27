"""Fetching JSON from an authorization server for a resource server reader.

Every failure is an OAuth 2.0 error: the authorization server being
unreachable, slow or answering 5xx is ``temporarily_unavailable``, anything
that points at configuration (a 4xx, a redirect, a body that is too large or
not JSON) is ``server_error``.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import TYPE_CHECKING, Self

from udibo.oauth2 import _json
from udibo.oauth2.errors import ServerError, TemporarilyUnavailableError
from udibo.oauth2.text import utf8_decode
from udibo.oauth2.transport import (
    AiohttpTransport,
    HttpLimits,
    HttpTransport,
    ResponseTooLargeError,
)

if TYPE_CHECKING:
    from types import TracebackType

    from udibo.oauth2.http import Request


def check_timeout(value: timedelta, option: str) -> float:
    """Return ``value`` in seconds, refusing a deadline that is not positive."""
    if not isinstance(value, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError(f"{option} must be a timedelta")
    seconds = value.total_seconds()
    if not seconds > 0:
        raise ValueError(f"{option} must be positive")
    return seconds


def check_max_bytes(value: int, option: str) -> int:
    """Return ``value``, refusing a byte limit that is not a positive integer."""
    if type(value) is not int or value < 1 or value > 2**53 - 1:
        raise ValueError(f"{option} must be a positive integer, got {value!r}")
    return value


class OwnedTransport:
    """A transport given by the application, or a default one this reader owns and closes."""

    __slots__ = ("_closed", "_given", "_owned")

    def __init__(self, transport: HttpTransport | None) -> None:
        """Use ``transport``, or create an :class:`AiohttpTransport` on first use."""
        self._given = transport
        self._owned: AiohttpTransport | None = None
        self._closed = False

    def get(self) -> HttpTransport:
        """Return the transport to send with.

        Raises:
            RuntimeError: When the reader was closed.

        """
        if self._closed:
            raise RuntimeError("the reader was closed")
        if self._given is not None:
            return self._given
        if self._owned is None:
            self._owned = AiohttpTransport()
        return self._owned

    async def aclose(self) -> None:
        """Close the default transport if one was created; never the application's."""
        self._closed = True
        owned, self._owned = self._owned, None
        if owned is not None:
            await owned.aclose()


class ClosingReader:
    """Mixin giving a reader ``aclose`` and ``async with`` over its :class:`OwnedTransport`."""

    __slots__ = ()

    _transport: OwnedTransport

    async def aclose(self) -> None:
        """Close the HTTP transport this reader created; one it was given stays open."""
        await self._transport.aclose()

    async def __aenter__(self) -> Self:
        """Return the reader; leaving the block closes what it owns."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the HTTP transport this reader created."""
        await self.aclose()


async def fetch_json(
    transport: HttpTransport,
    request: Request,
    *,
    label: str,
    timeout: float,  # noqa: ASYNC109 - the deadline is applied here, around any transport
    max_response_bytes: int,
) -> object:
    """Send ``request`` and parse a 2xx JSON answer, mapping every failure to an OAuth 2.0 error.

    ``timeout`` bounds the whole exchange, body included, even for a
    transport that applies no deadline of its own; a body over
    ``max_response_bytes`` is refused even if the transport read it.
    """
    limits = HttpLimits(timeout=timedelta(seconds=timeout), max_response_bytes=max_response_bytes)
    try:
        async with asyncio.timeout(timeout):
            response = await transport.send(request, limits)
    except ResponseTooLargeError:
        raise ServerError(f"{label} response exceeded {max_response_bytes} bytes") from None
    except Exception as cause:
        raise TemporarilyUnavailableError(f"{label} request failed") from cause
    if not 200 <= response.status < 300:
        message = f"{label} request failed (HTTP {response.status})"
        if response.status >= 500:
            raise TemporarilyUnavailableError(message)
        raise ServerError(message)
    if len(response.body) > max_response_bytes:
        raise ServerError(f"{label} response exceeded {max_response_bytes} bytes")
    try:
        return _json.loads(utf8_decode(response.body))
    except (ValueError, RecursionError) as cause:
        raise ServerError(f"{label} response was not JSON") from cause
