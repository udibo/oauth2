"""The bundled Public Suffix List, as an ``is_public_suffix`` implementation.

A *public suffix* is a domain you can only register names **under**, never
**at**: ``com``, ``co.uk``, ``deno.net``, ``s3.amazonaws.com``. The
authorization server needs the distinction to bound a wildcard redirect URI:
everything a wildcard covers must belong to one registrant, which is only true
when the domain beneath it is a registrable name rather than a shared suffix.

This module is separate from :mod:`udibo.oauth2.server` on purpose. The list is
about 150 kB, and a server that never accepts wildcard registrations should not
load it, so :func:`udibo.oauth2.server.check_redirect_uri_pattern` takes the
check as an argument and refuses every pattern when none is given::

    from udibo.oauth2.server.public_suffix import is_public_suffix

The snapshot covers both the ICANN and the private sections. The private
section is the security-relevant half here: every shared hosting platform a
wildcard must not straddle (``github.io``, ``vercel.app``,
``blob.core.windows.net``) is listed there and nowhere else. It is the same
snapshot the TypeScript package ships.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from typing import Final

from udibo.oauth2._url import parse_url
from udibo.oauth2.server import _public_suffix_rules as _snapshot

__all__ = ["PUBLIC_SUFFIX_LIST_INFO", "PublicSuffixListInfo", "is_public_suffix"]


@dataclass(frozen=True, slots=True)
class PublicSuffixListInfo:
    """Where the snapshot came from, when, and what it hashed to."""

    source: str
    """The upstream file this snapshot was generated from."""
    retrieved: str
    """The date the snapshot was taken, as ``YYYY-MM-DD``."""
    sha256: str
    """SHA-256 of the upstream file, hex encoded."""
    rule_count: int
    """How many rules the snapshot holds."""


PUBLIC_SUFFIX_LIST_INFO: Final = PublicSuffixListInfo(
    source=_snapshot.SOURCE,
    retrieved=_snapshot.RETRIEVED,
    sha256=_snapshot.SHA256,
    rule_count=_snapshot.RULE_COUNT,
)

_NOT_PRINTABLE_ASCII: Final = re.compile(r"[^!-~]")


@cache
def _rules() -> frozenset[str]:
    return frozenset(_snapshot.RULES.splitlines())


def _ascii_labels(domain: str) -> list[str] | None:
    trimmed = domain.removesuffix(".")
    if not trimmed:
        return None
    if _NOT_PRINTABLE_ASCII.search(trimmed):
        url = parse_url(f"https://{trimmed}")
        ascii_host = url.hostname if url is not None else ""
    else:
        ascii_host = trimmed.lower()
    if not ascii_host:
        return None
    labels = ascii_host.split(".")
    if any(not label for label in labels):
        return None
    return labels


def _public_suffix_label_count(labels: list[str]) -> int:
    rules = _rules()
    matched = 0
    for i in range(len(labels) - 1, -1, -1):
        candidate = ".".join(labels[i:])
        if f"!{candidate}" in rules:
            return len(labels) - i - 1
        if candidate in rules or (
            i < len(labels) - 1 and "*." + ".".join(labels[i + 1 :]) in rules
        ):
            matched = len(labels) - i
    return 1 if matched == 0 else matched


def is_public_suffix(domain: str) -> bool:
    """Whether a domain is a public suffix: a name others register *under*.

    Implements the publicsuffix.org algorithm against the bundled snapshot,
    including wildcard rules (``*.ck``), exception rules (``!www.ck``), and
    the implicit ``*`` rule that makes any unlisted top-level domain a public
    suffix. The argument may be Unicode or punycode, upper or lower case, with
    or without a trailing dot. A host that cannot be normalized (empty, or
    with an empty label) is reported as a public suffix, so a caller bounding
    a wildcard fails closed.

    >>> is_public_suffix("co.uk"), is_public_suffix("deno.net")
    (True, True)
    >>> is_public_suffix("myorg.deno.net"), is_public_suffix("example.com")
    (False, False)
    """
    labels = _ascii_labels(domain)
    if labels is None:
        return True
    return _public_suffix_label_count(labels) == len(labels)
