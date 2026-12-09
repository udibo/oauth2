"""Which seeded claims a token carries for a granted scope."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from udibo.oauth2.scope import Scope

__all__ = ["claims_for_scope", "claims_supported_by"]

_SCOPE_CLAIMS: Final[Mapping[str, tuple[str, ...]]] = {
    "profile": (
        "name",
        "family_name",
        "given_name",
        "middle_name",
        "nickname",
        "preferred_username",
        "profile",
        "picture",
        "website",
        "gender",
        "birthdate",
        "zoneinfo",
        "locale",
        "updated_at",
    ),
    "email": ("email", "email_verified"),
    "address": ("address",),
    "phone": ("phone_number", "phone_number_verified"),
}

_CLAIM_SCOPE: Final[Mapping[str, str]] = {
    claim: scope for scope, claims in _SCOPE_CLAIMS.items() for claim in claims
}


def claims_for_scope(claims: Mapping[str, object], scope: Scope | None) -> dict[str, object]:
    """The claims a token for ``scope`` may carry.

    Each standard claim is released only when the scope OpenID Connect Core
    §5.4 maps it to was granted; every non-standard claim always is.
    """
    return {
        name: value
        for name, value in claims.items()
        if (required := _CLAIM_SCOPE.get(name)) is None or (scope is not None and required in scope)
    }


def claims_supported_by(users: Iterable[Mapping[str, object]]) -> list[str]:
    """``sub`` and every claim any of the seeded users carries, sorted."""
    names = {"sub"}
    for claims in users:
        names.update(claims)
    return sorted(names)
