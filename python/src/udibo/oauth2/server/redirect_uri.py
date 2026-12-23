"""Redirect URI registration checks and matching.

A requested ``redirect_uri`` is authorized by a client's registered redirect
URIs in this order: an exact string match, then a loopback IP literal with any
port (RFC 8252 section 7.3), then a single-wildcard host pattern such as
``https://myapp-*.myorg.example.com/auth/callback``. A pattern only ever
matches when a Public Suffix List check is supplied and the pattern passes
:func:`check_redirect_uri_pattern`.

URLs are read with the WHATWG URL parser, the same one the TypeScript
reference uses.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, TypeAlias

from udibo.oauth2._url import URL, parse_url

__all__ = [
    "IsPublicSuffix",
    "RedirectUriPatternRule",
    "RedirectUriPatternViolation",
    "check_redirect_uri_pattern",
    "is_redirect_uri_pattern",
    "match_redirect_uri",
]

IsPublicSuffix: TypeAlias = Callable[[str], bool]
"""Whether a domain is a public suffix, as
:func:`udibo.oauth2.server.public_suffix.is_public_suffix` answers."""


class RedirectUriPatternRule(StrEnum):
    """The registration rule a wildcard redirect URI broke."""

    SYNTAX = "syntax"
    SCHEME = "scheme"
    WILDCARD_COUNT = "wildcard-count"
    WILDCARD_PLACEMENT = "wildcard-placement"
    PARENT_DOMAIN = "parent-domain"


@dataclass(frozen=True, slots=True)
class RedirectUriPatternViolation:
    """Why a wildcard redirect URI cannot be registered, with a fix in ``message``."""

    rule: RedirectUriPatternRule
    """The rule that was violated."""
    message: str
    """A message naming the rule and the reason it exists."""


# A label no registry issues; a PSL hit on it catches `*.r.appspot.com` rules.
_CHILD_PROBE_LABEL: Final = "udibo-public-suffix-probe"

# RFC 8252 section 7.3 IP literals only; `localhost` is excluded per section 8.3.
_LOOPBACK_HOSTNAMES: Final = frozenset({"127.0.0.1", "[::1]"})


def _host_labels(hostname: str) -> list[str] | None:
    normalized = hostname.removesuffix(".")
    if not normalized:
        return None
    labels = normalized.split(".")
    if any(not label for label in labels):
        return None
    return labels


def is_redirect_uri_pattern(redirect_uri: str) -> bool:
    """Whether a registered redirect URI is a wildcard pattern (contains ``*``)."""
    return "*" in redirect_uri


def check_redirect_uri_pattern(  # noqa: PLR0911 - one return per rule
    pattern: str, is_public_suffix: IsPublicSuffix | None = None
) -> RedirectUriPatternViolation | None:
    """Check a wildcard redirect URI before it is registered.

    Returns ``None`` when ``pattern`` is not a pattern or is an acceptable
    one, otherwise the rule it broke. Without ``is_public_suffix`` every
    pattern is refused, since the server cannot tell an owned domain from a
    shared one.
    """
    if not is_redirect_uri_pattern(pattern):
        return None

    url = parse_url(pattern)
    if url is None:
        return RedirectUriPatternViolation(
            RedirectUriPatternRule.SYNTAX,
            f'"{pattern}" is not a valid absolute URL, so it cannot be matched against a '
            "redirect_uri. Register the full callback URL, for example "
            "https://myapp-*.myorg.example.com/auth/callback.",
        )

    if url.protocol != "https:":
        return RedirectUriPatternViolation(
            RedirectUriPatternRule.SCHEME,
            f'"{pattern}" must use https. A wildcard registration covers hosts that do not '
            "exist yet, so the authorization code it receives has to be protected in transit.",
        )

    if pattern.count("*") != 1:
        return RedirectUriPatternViolation(
            RedirectUriPatternRule.WILDCARD_COUNT,
            f'"{pattern}" must contain exactly one "*". More than one wildcard widens the set '
            "of matching hosts past what can be reasoned about.",
        )

    labels = _host_labels(url.hostname)
    if labels is None:
        return RedirectUriPatternViolation(
            RedirectUriPatternRule.SYNTAX,
            f'"{pattern}" has an empty host label. Remove the repeated or leading "." (a host '
            'like "a..example.com" cannot resolve, and an empty label beside the wildcard '
            "would match anything).",
        )

    if "*" not in labels[0]:
        return RedirectUriPatternViolation(
            RedirectUriPatternRule.WILDCARD_PLACEMENT,
            f'"{pattern}" may only use "*" in the leftmost part of the host, never in the '
            "scheme, port, path, query, or fragment. A wildcard elsewhere would let an "
            "attacker choose where the authorization code is sent.",
        )

    parent_domain = ".".join(labels[1:])

    if is_public_suffix is None:
        return RedirectUriPatternViolation(
            RedirectUriPatternRule.PARENT_DOMAIN,
            f'"{pattern}" cannot be registered: this server has no Public Suffix List, so it '
            f'cannot tell whether "{parent_domain}" is a namespace your organization controls '
            "or one anyone can obtain a host under. Register the callback URLs in full, or "
            "ask the operator to configure is_public_suffix.",
        )

    if is_public_suffix(parent_domain):
        return RedirectUriPatternViolation(
            RedirectUriPatternRule.PARENT_DOMAIN,
            f'"{pattern}" wildcards "{parent_domain}", which is a public suffix: anyone can '
            "register a name directly under it, obtain a neighbouring host, and receive your "
            "authorization codes. Put the wildcard under a domain your organization "
            f"registered, for example https://myapp-*.myorg.{parent_domain}/callback.",
        )

    if is_public_suffix(f"{_CHILD_PROBE_LABEL}.{parent_domain}"):
        return RedirectUriPatternViolation(
            RedirectUriPatternRule.PARENT_DOMAIN,
            f'"{pattern}" wildcards "{parent_domain}", whose subdomains are each a public '
            "suffix belonging to a different registrant, so a neighbouring host is available "
            "to anyone. Put the wildcard under a domain your organization registered.",
        )

    return None


def _same_except_host(a: URL, b: URL) -> bool:
    return (
        a.protocol == b.protocol
        and a.username == b.username
        and a.password == b.password
        and a.pathname == b.pathname
        and a.search == b.search
        and a.hash == b.hash
    )


def _matches_loopback(registration: str, redirect_uri: str) -> bool:
    # RFC 8252 section 7.3 compares the text as sent: only the port may
    # differ, and it must be a canonical decimal port from 1 to 65535.
    if is_redirect_uri_pattern(registration):
        return False
    registered = _split_redirect(registration)
    requested = _split_redirect(redirect_uri)
    if registered is None or requested is None:
        return False
    if registered[0] != requested[0] or registered[2] != requested[2]:
        return False
    registered_host = _split_authority(registered[1])
    requested_host = _split_authority(requested[1])
    if registered_host is None or requested_host is None:
        return False
    host, port = requested_host
    return (
        registered_host[0] in _LOOPBACK_HOSTNAMES
        and host == registered_host[0]
        and (not port or _canonical_port(port[1:]))
    )


def _split_redirect(raw: str) -> tuple[str, str, str] | None:
    scheme, separator, after = raw.partition("://")
    if not separator or scheme not in {"http", "https"}:
        return None
    end = next((i for i, c in enumerate(after) if c in "/?#"), len(after))
    return scheme, after[:end], after[end:]


def _split_authority(authority: str) -> tuple[str, str] | None:
    host, port = authority, ""
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            return None
        host, port = authority[: end + 1], authority[end + 1 :]
    elif ":" in authority:
        colon = authority.index(":")
        host, port = authority[:colon], authority[colon:]
    return (host, port) if not port or port.startswith(":") else None


def _canonical_port(port: str) -> bool:
    return (
        port.isascii()
        and port.isdigit()
        and not port.startswith("0")
        and len(port) <= 5
        and 0 < int(port) <= 65535
    )


def _matches_pattern(  # noqa: PLR0911 - mirrors the TypeScript steps
    pattern: str, redirect_uri: str, is_public_suffix: IsPublicSuffix | None
) -> bool:
    if check_redirect_uri_pattern(pattern, is_public_suffix) is not None:
        return False
    pattern_url = parse_url(pattern)
    url = parse_url(redirect_uri)
    if pattern_url is None or url is None:  # pragma: no cover - the check above parsed it
        return False
    if url.protocol != "https:" or url.port != pattern_url.port:
        return False
    if not _same_except_host(pattern_url, url):
        return False
    if "*" in url.hostname or url.hostname.endswith("."):
        return False
    pattern_labels = _host_labels(pattern_url.hostname)
    labels = _host_labels(url.hostname)
    if pattern_labels is None or labels is None or len(pattern_labels) != len(labels):
        return False
    if pattern_labels[1:] != labels[1:]:
        return False
    prefix, suffix = pattern_labels[0].split("*")
    label = labels[0]
    return (
        len(label) > len(prefix) + len(suffix)
        and label.startswith(prefix)
        and label.endswith(suffix)
    )


def match_redirect_uri(
    registered: Sequence[str],
    redirect_uri: str,
    is_public_suffix: IsPublicSuffix | None = None,
) -> str | None:
    """Return the registered redirect URI that authorizes ``redirect_uri``, or ``None``.

    Exact string matches win, then loopback IP literals with any port, then
    single-wildcard host patterns (only with ``is_public_suffix``). A
    requested URI containing ``*`` never matches.
    """
    if is_redirect_uri_pattern(redirect_uri):
        return None
    for entry in registered:
        if entry == redirect_uri:
            return entry
    for entry in registered:
        if _matches_loopback(entry, redirect_uri):
            return entry
    for entry in registered:
        if is_redirect_uri_pattern(entry) and _matches_pattern(
            entry, redirect_uri, is_public_suffix
        ):
            return entry
    return None
