"""WHATWG URL parsing shared by every module that reads a URL.

The TypeScript reference parses URLs with the platform's ``URL``, which in
Node is Ada. Python uses the same parser through ``ada-url``, so a URL is read
the same way in both languages. ``urllib.parse`` is never used for protocol
input: it does not implement the WHATWG rules.
"""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import quote

from ada_url import URL

__all__ = ["URL", "decode_uri_component", "encode_uri_component", "parse_url"]

_HEX: Final = frozenset("0123456789abcdefABCDEF")
_LONE_SURROGATE: Final = re.compile("[\ud800-\udfff]")


def _usv(value: str) -> str:
    # A JavaScript string reaching URL is converted to a USVString: each lone
    # surrogate becomes U+FFFD. Python strings cannot hold a surrogate pair, so
    # every surrogate here is lone.
    return _LONE_SURROGATE.sub("�", value)


_SPECIAL_SCHEMES: Final = frozenset({"ftp:", "file:", "http:", "https:", "ws:", "wss:"})


def _valid_ace_label(label: str) -> bool:
    try:
        decoded = label[4:].encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return False
    if not decoded:
        return False
    if decoded.isascii():
        return True
    again = _parse(f"http://{decoded}/")
    return again is not None and again.hostname == label


def _parse(value: str, base: str | None = None) -> URL | None:
    try:
        return URL(_usv(value), None if base is None else _usv(base))
    except ValueError:
        return None


def parse_url(value: str, base: str | None = None) -> URL | None:
    """Parse ``value`` as the WHATWG URL parser does, or return ``None``.

    The ``ada-url`` wheel accepts a domain label that is already ASCII and
    starts with ``xn--`` without decoding it, as some JavaScript runtimes do
    too. One that is not valid punycode (``xn--*``, ``xn--zz``) is refused
    here, as conformance/vectors/redirect-uri.json requires of every language.
    """
    url = _parse(value, base)
    if url is None:
        return None
    if url.protocol in _SPECIAL_SCHEMES and any(
        label.startswith("xn--") and not _valid_ace_label(label)
        for label in url.hostname.split(".")
    ):
        return None
    return url


def encode_uri_component(value: str) -> str:
    """Encode as JavaScript's ``encodeURIComponent``; a lone surrogate raises ``UnicodeError``."""
    return quote(value, safe="!'()*-._~")


def decode_uri_component(value: str) -> str | None:
    """Decode as JavaScript's ``decodeURIComponent``, or ``None`` where it throws."""
    out: list[str] = []
    index = 0
    while index < len(value):
        if value[index] != "%":
            out.append(value[index])
            index += 1
            continue
        run = bytearray()
        while index < len(value) and value[index] == "%":
            pair = value[index + 1 : index + 3]
            if len(pair) != 2 or not set(pair) <= _HEX:
                return None
            run.append(int(pair, 16))
            index += 3
        try:
            out.append(run.decode("utf-8"))
        except UnicodeDecodeError:
            return None
    return "".join(out)
