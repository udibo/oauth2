"""URL safety helpers: an open-redirect guard and the sign-in continuation URL."""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import quote

from udibo.oauth2._url import parse_url

__all__ = ["DEFAULT_MAX_RETURN_TO_LENGTH", "login_continuation", "safe_return_to"]

_RESOLUTION_ORIGIN: Final = "http://safe-return-to.invalid"
_CONTINUATION_BASE: Final = "http://login.continuation.local"
_CONTROL: Final = re.compile("[\x00-\x1f\x7f]")
_SURROGATE: Final = re.compile("[\ud800-\udfff]")
_ASTRAL: Final = re.compile("[\U00010000-\U0010ffff]")

DEFAULT_MAX_RETURN_TO_LENGTH: Final = 2048
"""``safe_return_to``'s default ``max_length``, in UTF-16 code units."""


def _utf16_length(value: str) -> int:
    # The limit counts UTF-16 code units, as JavaScript's String.length does.
    return len(value) + len(_ASTRAL.findall(value))


def _encode_uri_component(value: str) -> str:
    return quote(value, safe="!'()*-._~")


def safe_return_to(
    value: str | None,
    fallback: str = "/",
    *,
    max_length: float = DEFAULT_MAX_RETURN_TO_LENGTH,
) -> str:
    r"""Open-redirect guard for a ``return_to`` or redirect target.

    Returns ``value`` only when it is a safe in-app destination: a path
    beginning with a single ``/`` that still resolves to the current origin.
    This rejects absolute URLs, protocol-relative ``//evil.com``, backslash
    ``/\evil.com`` tricks that browsers resolve as a host, and any value
    containing a C0 control character or DEL (browsers strip TAB, CR and LF
    before parsing a URL, so ``/<TAB>/evil.com`` would otherwise navigate to
    ``evil.com``). A lone surrogate, which no URL or header can carry, is
    refused too. Anything else collapses to ``fallback``, returned verbatim:
    it is trusted configuration, never user input.

    Percent-encoded control characters (``/%09/x``) pass through: a browser
    does not decode them before parsing, so they stay on the origin.

    A value longer than ``max_length`` UTF-16 code units (2048 by default;
    ``math.inf`` accepts any length) also collapses to ``fallback``, so a
    caller that stores the result cannot be made to hold an arbitrarily large
    string per anonymous request.

    >>> safe_return_to("/dashboard"), safe_return_to("https://evil.com")
    ('/dashboard', '/')
    >>> safe_return_to("//evil.com"), safe_return_to(None, "/home")
    ('/', '/home')
    """
    if not value or not value.startswith("/"):
        return fallback
    if _utf16_length(value) > max_length:
        return fallback
    if _CONTROL.search(value) or _SURROGATE.search(value):
        return fallback
    resolved = parse_url(value, _RESOLUTION_ORIGIN)
    if resolved is None or resolved.origin != _RESOLUTION_ORIGIN:
        return fallback
    if resolved.pathname.startswith("//"):
        return fallback
    return value


def _path_of(url: str) -> str:
    parsed = parse_url(url, _CONTINUATION_BASE)
    if parsed is None:
        raise ValueError(f"not a URL or path: {url!r}")
    return parsed.pathname


def login_continuation(
    return_to: str | None,
    *,
    authorize_endpoint: str | None = None,
    login_path: str = "/auth/login",
    default_return_to: str = "/",
    max_return_to_length: float = DEFAULT_MAX_RETURN_TO_LENGTH,
) -> str:
    """The URL that starts or resumes sign-in toward ``return_to``.

    For an application that owns its login surface and hands back to the
    OAuth 2.0 or BFF flow once it authenticates a user:

    - When ``return_to`` is an in-flight authorize URL (its path equals
      ``authorize_endpoint``'s path, so the request already carries its
      ``state``), it is returned unchanged and the flow resumes.
    - Otherwise the result is ``{login_path}?return_to=<return_to>``, which
      starts a fresh login.

    ``return_to`` is guarded by :func:`safe_return_to` and falls back to
    ``default_return_to``. ``authorize_endpoint``, ``login_path`` and
    ``default_return_to`` are trusted application configuration.

    Raises:
        ValueError: When ``authorize_endpoint`` is not a URL or path.

    """
    safe = safe_return_to(return_to, default_return_to, max_length=max_return_to_length)
    if authorize_endpoint and _path_of(safe) == _path_of(authorize_endpoint):
        return safe
    return f"{login_path}?return_to={_encode_uri_component(safe)}"
