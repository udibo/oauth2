"""What a cookie name and its attributes may hold, shared by the jar and the stores."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Final


class SameSite(StrEnum):
    """A cookie's ``SameSite`` policy."""

    STRICT = "Strict"
    """Sent only on same-site requests."""
    LAX = "Lax"
    """Also sent on top-level navigations from other sites."""
    NONE = "None"
    """Sent on every request; requires ``Secure``."""


NAME: Final = re.compile(r"[\w!#$%&'*.^`|~+-]+", re.ASCII)
_ATTRIBUTE: Final = re.compile(r"[\x20-\x3a\x3c-\x7e]*")


def check_name(name: str) -> None:
    """Refuse a name that is not a cookie token.

    Raises:
        ValueError: When it is not.

    """
    if NAME.fullmatch(name) is None:
        raise ValueError(f"cookie name {name!r} is not a valid token")


def check_attributes(path: str, domain: str | None) -> None:
    """Refuse a path or domain that could break or bend the ``Set-Cookie`` header.

    Raises:
        ValueError: When either holds anything but printable ASCII other than
            ``;``, or the path does not start with ``/``.

    """
    for attribute, value in (("path", path), ("domain", domain)):
        if value is not None and _ATTRIBUTE.fullmatch(value) is None:
            raise ValueError(
                f'cookie {attribute} must be printable ASCII without ";", CR, LF or '
                "other control characters"
            )
    if not path.startswith("/"):
        raise ValueError(f"cookie path must start with '/', got {path!r}")


def prefix_conflicts(name: str, *, secure: bool, path: str, domain: str | None) -> list[str]:
    """Return what contradicts ``name``'s ``__Host-`` or ``__Secure-`` prefix.

    Prefixes match case-insensitively, as browsers match them.
    """
    lower = name.lower()
    conflicts: list[str] = []
    if lower.startswith("__host-"):
        if not secure:
            conflicts.append("cookie secure is False")
        if domain is not None:
            conflicts.append(f"cookie domain is {domain!r}")
        if path != "/":
            conflicts.append(f"cookie path is {path!r}")
    elif lower.startswith("__secure-") and not secure:
        conflicts.append("cookie secure is False")
    return conflicts


def same_site_conflict(same_site: SameSite, *, secure: bool) -> bool:
    """Whether ``SameSite=None`` is asked for without ``Secure``."""
    return same_site is SameSite.NONE and not secure
