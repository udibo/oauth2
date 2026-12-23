"""Cookie attributes and names the BFF's cookies resolve to, shared by its stores."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from udibo.oauth2.bff._cookie_syntax import (
    SameSite,
    check_attributes,
    check_name,
    prefix_conflicts,
    same_site_conflict,
)
from udibo.oauth2.bff.cookies import CookieJar, CookieOptions


@dataclass(frozen=True, slots=True)
class CookieAttributes:
    secure: bool
    path: str
    domain: str | None
    same_site: SameSite
    http_only: bool = True


def resolve_attributes(
    options: CookieOptions | None, default_same_site: SameSite
) -> CookieAttributes:
    options = options if options is not None else CookieOptions()
    same_site = options.same_site if options.same_site is not None else default_same_site
    return CookieAttributes(
        secure=options.secure is not False,
        path=options.path if options.path is not None else "/",
        domain=options.domain or None,
        same_site=SameSite(same_site),
    )


def resolve_cookie_name(
    options: CookieOptions | None,
    attributes: CookieAttributes,
    base: str,
    consequence: str,
) -> str:
    """Validate ``options`` and answer the cookie's name.

    Raises:
        ValueError: When no browser would accept the cookie.

    """
    if same_site_conflict(attributes.same_site, secure=attributes.secure):
        raise ValueError(
            'cookie same_site is "None", which requires Secure, but cookie secure is '
            f"False. Every browser rejects such a cookie, so {consequence}. Leave "
            'cookie secure on, or use "Lax" for local http development.'
        )
    check_attributes(attributes.path, attributes.domain)
    name = options.name if options is not None else None
    if name is None:
        host_prefix_ok = attributes.secure and attributes.path == "/" and attributes.domain is None
        return f"__Host-{base}" if host_prefix_ok else base
    check_name(name)
    conflicts = prefix_conflicts(
        name, secure=attributes.secure, path=attributes.path, domain=attributes.domain
    )
    if not conflicts:
        return name
    if name.lower().startswith("__host-"):
        raise ValueError(
            f'cookie name {name!r} uses the "__Host-" prefix, which requires Secure, '
            f"Path=/, and no Domain, but {' and '.join(conflicts)}. Every browser "
            f"rejects such a cookie, so {consequence}. Remove the conflicting "
            "attribute or drop the prefix from the cookie name."
        )
    raise ValueError(
        f'cookie name {name!r} uses the "__Secure-" prefix, which requires Secure, '
        "but cookie secure is False. Every browser rejects such a cookie, so "
        f"{consequence}. Leave cookie secure on or drop the prefix from the "
        "cookie name."
    )


def set_cookie(
    jar: CookieJar, name: str, value: str, attributes: CookieAttributes, max_age: timedelta | None
) -> None:
    """Append a ``Set-Cookie`` for ``name=value`` with ``attributes``."""
    jar.set(
        name,
        value,
        path=attributes.path,
        domain=attributes.domain,
        secure=attributes.secure,
        http_only=attributes.http_only,
        same_site=attributes.same_site,
        max_age=max_age,
    )


def delete_cookie(jar: CookieJar, name: str, attributes: CookieAttributes) -> None:
    """Append a ``Set-Cookie`` that deletes ``name``."""
    set_cookie(jar, name, "", attributes, timedelta(0))
