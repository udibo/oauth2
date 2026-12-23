"""The cookies a backend-for-frontend reads and sets.

:class:`CookieJar` holds one request's cookies and the ``Set-Cookie`` headers
written while the request is handled. :class:`CookieOptions` overrides the
attributes of a cookie the BFF sets; its default name carries the ``__Host-``
prefix whenever the attributes allow it.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta
from typing import Final

from udibo.oauth2.bff._cookie_syntax import (
    SameSite,
    check_attributes,
    check_name,
    prefix_conflicts,
    same_site_conflict,
)
from udibo.oauth2.http import Request

__all__ = ["MAX_COOKIE_AGE", "CookieJar", "CookieOptions", "SameSite"]

MAX_COOKIE_AGE: Final = timedelta(days=400)
"""The longest ``Max-Age`` browsers honor (RFC 6265bis): 400 days."""

_RELAXED_NAME: Final = re.compile(r"[!#-:<>-\[\]-~]+")
_VALUE: Final = re.compile(r"[ !#-:<-\[\]-~]*")
_ESCAPE_RUN: Final = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_UNESCAPED: Final = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class CookieOptions:
    """Attribute overrides for the pending sign-in cookie, and the base of the BFF's cookie options.

    The default name is prefix-aware: it carries ``__Host-`` only when
    ``secure`` is on, ``path`` is ``/`` and there is no ``domain``, and is the
    bare name otherwise. An explicit ``name`` whose ``__Host-`` or
    ``__Secure-`` prefix the other attributes contradict is refused when the
    store or BFF is built, instead of emitting a cookie every browser drops.

    Attributes:
        name: The cookie name; the prefix-aware default when ``None``.
        path: The cookie path; ``/`` when ``None``.
        secure: Whether the cookie is ``Secure``. Turn it off only for local
            plain-HTTP development.
        same_site: The ``SameSite`` policy; each cookie has its own default.
        domain: The cookie domain; host-bound when ``None`` or empty.

    """

    name: str | None = None
    path: str | None = None
    secure: bool = True
    same_site: SameSite | None = None
    domain: str | None = None


def _trim(value: str) -> str:
    return value.strip(" \t")


def _decode_run(run: str) -> str:
    try:
        return bytes.fromhex(run.replace("%", "")).decode("utf-8")
    except UnicodeDecodeError:
        return run


def _percent_decode(value: str) -> str:
    """Decode ``%XX`` escapes as Hono's ``tryDecodeURIComponent`` does.

    Each run of escapes that decodes as UTF-8 is decoded; a run that does
    not, and a ``%`` not followed by two hex digits, is kept as written.
    """
    if "%" not in value:
        return value
    return _ESCAPE_RUN.sub(lambda match: _decode_run(match.group(0)), value)


def _encode_uri_component(value: str) -> str:
    return "".join(
        char if char in _UNESCAPED else "".join(f"%{byte:02X}" for byte in char.encode("utf-8"))
        for char in value
    )


class CookieJar:
    """One request's cookies and the ``Set-Cookie`` headers written for it.

    A store bound to the request reads and writes through it, and the BFF
    copies :attr:`set_cookie_headers` onto the response. Reads see the
    request's cookies only, never ones set while it is handled. Several
    ``Cookie`` headers are joined with ``"; "``, as HTTP/2 lets a client
    split them.
    """

    __slots__ = ("_header", "_set")

    def __init__(self, cookie_headers: Iterable[str] = ()) -> None:
        """Create a jar over the request's ``Cookie`` header values.

        Args:
            cookie_headers: Every ``Cookie`` header value, in order.

        """
        if isinstance(cookie_headers, str):
            raise TypeError("pass the Cookie header values as a sequence of strings")
        self._header = "; ".join(cookie_headers)
        self._set: list[str] = []

    @classmethod
    def from_request(cls, request: Request, /) -> CookieJar:
        """Create a jar over ``request``'s ``Cookie`` headers."""
        return cls(request.header_values("cookie"))

    def get(self, name: str, /) -> str | None:
        """Return the value of the first well-formed ``name`` cookie, or ``None``.

        Surrounding double quotes are dropped and ``%XX`` escapes decoded
        where they decode as UTF-8. A value holding characters a cookie value
        cannot hold is skipped in favor of a later cookie of the same name.
        """
        if not self._header:
            return None
        for pair in self._header.split(";"):
            equals = pair.find("=")
            if equals == -1:
                continue
            cookie_name = _trim(pair[:equals])
            if cookie_name != name or _RELAXED_NAME.fullmatch(cookie_name) is None:
                continue
            value = _trim(pair[equals + 1 :])
            if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            if _VALUE.fullmatch(value) is not None:
                return _percent_decode(value)
        return None

    def set(
        self,
        name: str,
        value: str,
        /,
        *,
        path: str = "/",
        domain: str | None = None,
        secure: bool = True,
        http_only: bool = True,
        same_site: SameSite = SameSite.LAX,
        max_age: timedelta | None = None,
    ) -> None:
        """Append a ``Set-Cookie`` for ``name=value``.

        The value is percent-encoded as JavaScript's ``encodeURIComponent``
        does. ``max_age`` is rounded up to whole seconds and capped at
        :data:`MAX_COOKIE_AGE`.

        Raises:
            ValueError: For a name that is not a cookie token; a path or
                domain holding anything but printable ASCII other than ``;``,
                or a path not starting with ``/``; a ``__Host-`` or
                ``__Secure-`` name the attributes contradict; ``SameSite=None``
                without ``Secure``; or a negative ``max_age``.

        """
        check_name(name)
        domain = domain or None
        check_attributes(path, domain)
        conflicts = prefix_conflicts(name, secure=secure, path=path, domain=domain)
        if conflicts:
            raise ValueError(
                f"cookie name {name!r} has a prefix its attributes contradict: "
                f"{' and '.join(conflicts)}"
            )
        same_site = SameSite(same_site)
        if same_site_conflict(same_site, secure=secure):
            raise ValueError('cookie same_site "None" requires Secure')
        cookie = f"{name}={_encode_uri_component(value)}"
        if max_age is not None:
            if max_age < timedelta(0):
                raise ValueError("cookie max_age must not be negative")
            seconds = math.ceil(min(max_age, MAX_COOKIE_AGE) / timedelta(seconds=1))
            cookie += f"; Max-Age={seconds}"
        if domain is not None:
            cookie += f"; Domain={domain}"
        cookie += f"; Path={path}"
        if http_only:
            cookie += "; HttpOnly"
        if secure:
            cookie += "; Secure"
        cookie += f"; SameSite={same_site.value}"
        self._set.append(cookie)

    def delete(
        self,
        name: str,
        /,
        *,
        path: str = "/",
        domain: str | None = None,
        secure: bool = True,
        http_only: bool = True,
        same_site: SameSite = SameSite.LAX,
    ) -> None:
        """Append a ``Set-Cookie`` that deletes ``name``: an empty value with ``Max-Age=0``.

        Raises:
            ValueError: As :meth:`set` does.

        """
        self.set(
            name,
            "",
            path=path,
            domain=domain,
            secure=secure,
            http_only=http_only,
            same_site=same_site,
            max_age=timedelta(0),
        )

    @property
    def set_cookie_headers(self) -> tuple[str, ...]:
        """The ``Set-Cookie`` header values written so far, in order."""
        return tuple(self._set)

    def __repr__(self) -> str:
        return f"CookieJar([REDACTED], set={len(self._set)})"
