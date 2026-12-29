"""Helpers the authorization server's endpoints share."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any, Final, TypeVar

from udibo.oauth2 import _json
from udibo.oauth2.errors import OAuth2Error, ServerError, is_local_oauth2_error
from udibo.oauth2.http import Response

__all__ = [
    "JSON_CONTENT_TYPE",
    "NO_STORE",
    "fixed_answer",
    "json_response",
    "notify",
    "oauth2_error_response",
]

_LOGGER: Final = logging.getLogger("udibo.oauth2.server")
_T = TypeVar("_T")

JSON_CONTENT_TYPE: Final = "application/json;charset=UTF-8"
NO_STORE: Final = (("cache-control", "no-store"), ("pragma", "no-cache"))


async def fixed_answer(run: Callable[[], Awaitable[_T]]) -> tuple[_T] | None:
    """Run ``run`` for an endpoint whose answer must not depend on its failure.

    Returns ``(value,)`` on success and ``None`` when ``run`` raised a local
    OAuth error below 500, so the endpoint gives its fixed answer (rule 8).
    A local ``server_error`` propagates as itself; anything else becomes
    ``server_error``. Cancellation propagates.
    """
    try:
        return (await run(),)
    except Exception as error:
        if isinstance(error, OAuth2Error) and is_local_oauth2_error(error):
            if error.status < 500:
                return None
            if str(error.code) == "server_error":
                raise
        raise ServerError("unexpected error", cause=error) from error


async def notify(
    hook: Callable[[Any], Awaitable[None] | None] | None, event: object, failure: str
) -> None:
    """Call an application's event ``hook``; an exception from it is logged as ``failure``."""
    if hook is None:
        return
    try:
        result = hook(event)
        if result is not None:
            await result
    except Exception:
        _LOGGER.exception(failure)


def json_response(
    body: object, *, status: int = 200, headers: tuple[tuple[str, str], ...] = ()
) -> Response:
    """Answer ``body`` as JSON with the OAuth content type."""
    return Response(
        status=status,
        headers=(("content-type", JSON_CONTENT_TYPE), *headers),
        body=_json.dumps(body).encode("utf-8"),
    )


def oauth2_error_response(error: OAuth2Error) -> Response:
    """Answer ``error`` as an RFC 6749 section 5.2 body with its headers."""
    headers = tuple((name, value) for name, value in error.headers if name != "content-type")
    return json_response(error.to_oauth2_dict(), status=error.status, headers=headers)
