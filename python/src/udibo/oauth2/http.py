"""Immutable HTTP request and response values (root ``PORTING.md`` rule 17).

Python has no standard request type, so the core speaks these small values
and each framework adapter converts to and from them. Headers are an ordered
tuple of ``(name, value)`` pairs with lowercase names: a repeated header
stays repeated, and ``Set-Cookie`` is never joined into one value.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final, TypeAlias, cast

__all__ = ["Headers", "HeadersInput", "Request", "Response", "normalize_headers"]

Headers: TypeAlias = tuple[tuple[str, str], ...]
"""Header pairs in order, names lowercase."""

HeadersInput: TypeAlias = Iterable[tuple[str, str]] | Mapping[str, str]
"""What a value accepts as headers: pairs, or a mapping of one value per name."""

_TOKEN: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_FIELD_VALUE: Final = re.compile(r"[\t\x20-\x7e\x80-\xff]*")
_SET_COOKIE: Final = "set-cookie"


def normalize_headers(headers: HeadersInput, /) -> Headers:
    """Return ``headers`` as ordered pairs with lowercase names.

    Raises:
        TypeError: When a name or value is not a ``str``.
        ValueError: When a name is not an HTTP token, or a value holds a
            control character (CR and LF would split the message) or a
            character outside Latin-1 (RFC 9110 field values).

    """
    pairs: Iterable[tuple[str, str]] = (
        cast("Mapping[str, str]", headers).items() if isinstance(headers, Mapping) else headers
    )
    normalized: list[tuple[str, str]] = []
    for name, value in pairs:
        if not isinstance(name, str) or not isinstance(value, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("header names and values must be str")
        if _TOKEN.fullmatch(name) is None:
            raise ValueError(f"{name!r} is not a valid header name")
        if _FIELD_VALUE.fullmatch(value) is None:
            raise ValueError(
                f"the {name} header value holds a control character or a character outside Latin-1"
            )
        normalized.append((name.lower(), value.strip(" \t")))
    return tuple(normalized)


_SENSITIVE_HEADERS: Final = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "dpop",
        "x-admin-token",
        "x-csrf",
    }
)
_URL_HEADERS: Final = frozenset({"location", "content-location"})


def _without_query(url: str, /) -> str:
    """Return ``url`` with its query and fragment shown as ``?[REDACTED]``."""
    cut = min((index for index in (url.find("?"), url.find("#")) if index != -1), default=-1)
    return url if cut == -1 else url[:cut] + "?[REDACTED]"


def _redacted(headers: Headers, /) -> Headers:
    """Return ``headers`` with credentials, and the query of a URL, shown as ``[REDACTED]``."""
    return tuple(
        (
            name,
            "[REDACTED]"
            if name in _SENSITIVE_HEADERS
            else _without_query(value)
            if name in _URL_HEADERS
            else value,
        )
        for name, value in headers
    )


class _HeaderAccess:
    __slots__ = ()
    headers: Headers

    def header(self, name: str, /) -> str | None:
        """Return the header's values joined with ``", "``, or ``None`` when absent.

        Raises:
            ValueError: For ``Set-Cookie``, whose values cannot be joined; use
                :meth:`header_values`.

        """
        key = name.lower()
        if key == _SET_COOKIE:
            raise ValueError("Set-Cookie values cannot be joined: use header_values()")
        values = [value for header, value in self.headers if header == key]
        return ", ".join(values) if values else None

    def header_values(self, name: str, /) -> tuple[str, ...]:
        """Return every value of the header, in order."""
        key = name.lower()
        return tuple(value for header, value in self.headers if header == key)


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class Request(_HeaderAccess):
    """An HTTP request: method, absolute URL, headers and the whole body.

    The ``repr`` shows credential headers (``authorization``, ``cookie``,
    ``dpop`` and the like) and the URL's query and fragment, which can carry
    a code or token, as ``[REDACTED]``, and leaves out the body.
    """

    method: str
    """The HTTP method, upper case."""
    url: str
    """The absolute request URL."""
    headers: Headers = ()
    """The headers as ``(name, value)`` pairs, names lower-cased."""
    body: bytes = field(default=b"", repr=False)
    """The whole request body."""
    extensions: Mapping[str, Any] = field(default_factory=dict[str, Any], repr=False, compare=False)
    """What the server adapter passes along, unread by this package.

    ``request_from_asgi`` sets ``"asgi.scope"`` to the ASGI scope, so callbacks
    such as ``authenticate_user`` can read session or framework state.
    """

    def __post_init__(self) -> None:
        """Check the method and normalize the headers and body.

        Raises:
            ValueError: When the method is not an HTTP token.

        """
        if _TOKEN.fullmatch(self.method) is None:
            raise ValueError(f"{self.method!r} is not a valid HTTP method")
        object.__setattr__(self, "headers", normalize_headers(self.headers))
        object.__setattr__(self, "body", bytes(self.body))

    def __repr__(self) -> str:
        """Show the method, URL and headers, with credentials and queries redacted."""
        return (
            f"Request(method={self.method!r}, url={_without_query(self.url)!r}, "
            f"headers={_redacted(self.headers)!r})"
        )


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class Response(_HeaderAccess):
    """An HTTP response: status, headers and the whole body.

    The ``repr`` shows credential headers (``set-cookie`` and the like) and
    the query of a ``location`` URL, which can carry an authorization code,
    as ``[REDACTED]``, and leaves out the body.
    """

    status: int
    """The HTTP status code."""
    headers: Headers = ()
    """The headers as ``(name, value)`` pairs, names lower-cased."""
    body: bytes = field(default=b"", repr=False)
    """The whole response body."""

    def __post_init__(self) -> None:
        """Check the status and normalize the headers and body.

        Raises:
            ValueError: When the status is not between 100 and 599.

        """
        if type(self.status) is not int or not 100 <= self.status <= 599:
            raise ValueError(f"{self.status!r} is not an HTTP status")
        object.__setattr__(self, "headers", normalize_headers(self.headers))
        object.__setattr__(self, "body", bytes(self.body))

    def __repr__(self) -> str:
        """Show the status and headers, with credentials and queries redacted."""
        return f"Response(status={self.status!r}, headers={_redacted(self.headers)!r})"

    @property
    def ok(self) -> bool:
        """Whether the status is 2xx."""
        return 200 <= self.status < 300
