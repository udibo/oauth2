"""WHATWG URL parsing shared by every module that reads a URL.

The TypeScript reference parses URLs with the platform's ``URL``, which in
Node is Ada. Python uses the same parser through ``ada-url``, so a URL is read
the same way in both languages. ``urllib.parse`` is never used for protocol
input: it does not implement the WHATWG rules.
"""

from __future__ import annotations

import re
from typing import Final

from ada_url import URL

__all__ = ["URL", "parse_url"]

_LONE_SURROGATE: Final = re.compile("[\ud800-\udfff]")


def _usv(value: str) -> str:
    # A JavaScript string reaching URL is converted to a USVString: each lone
    # surrogate becomes U+FFFD. Python strings cannot hold a surrogate pair, so
    # every surrogate here is lone.
    return _LONE_SURROGATE.sub("�", value)


def parse_url(value: str, base: str | None = None) -> URL | None:
    """Parse ``value`` as the WHATWG URL parser does, or return ``None``."""
    try:
        return URL(_usv(value), None if base is None else _usv(base))
    except ValueError:
        return None
