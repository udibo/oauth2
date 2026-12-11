"""What an authenticated request may do: scope, roles, permissions and organization.

:class:`Authorization` is read from a token's claims by
:func:`authorization_from_claims`; :class:`RequireConditions` names what a
route needs, and :meth:`Authorization.unmet` reports the first condition a
request fails.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Literal, cast

from udibo.oauth2.scope import Scope

__all__ = [
    "Authorization",
    "AuthorizationFailure",
    "OrganizationContext",
    "OrganizationMatch",
    "OrganizationRequirement",
    "RequireConditions",
    "authorization_from_claims",
]


def _strings(value: object, name: str) -> tuple[str, ...]:
    if isinstance(value, str) or not isinstance(value, Iterable):
        raise TypeError(f"{name} must be a sequence of non-empty strings")
    items = tuple(cast("Iterable[object]", value))
    if not all(isinstance(item, str) and item for item in items):
        raise TypeError(f"{name} must be a sequence of non-empty strings")
    return cast("tuple[str, ...]", items)


@dataclass(frozen=True, slots=True, kw_only=True)
class OrganizationContext:
    """The organization a request acts in.

    Attributes:
        id: The organization's id (the ``org_id`` claim).
        slug: Its slug (``org_slug``), if the token carries one.
        roles: The user's roles in it (``org_roles``).

    """

    id: str
    slug: str | None = None
    roles: frozenset[str] = field(default_factory=frozenset[str])

    def __post_init__(self) -> None:
        """Freeze ``roles`` given as any iterable of strings.

        Raises:
            TypeError: When ``roles`` is a single string.

        """
        roles: object = self.roles
        if isinstance(roles, str):
            raise TypeError("roles must be an iterable of strings, not one string")
        object.__setattr__(self, "roles", frozenset(cast("Iterable[str]", roles)))


@dataclass(frozen=True, slots=True, kw_only=True)
class OrganizationMatch:
    """One organization, named by exactly one of ``id`` or ``slug``.

    Raises:
        TypeError: When neither or both are given, or one is not a string.

    """

    id: str | None = None
    """The organization's id; give this or ``slug``, not both."""
    slug: str | None = None
    """The organization's slug; give this or ``id``, not both."""

    def __post_init__(self) -> None:
        """Check that exactly one string names the organization."""
        given = [value for value in (self.id, self.slug) if value is not None]
        if len(given) != 1 or not isinstance(given[0], str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("an organization match names exactly one id or slug string")


@dataclass(frozen=True, slots=True, kw_only=True)
class OrganizationRequirement:
    """A route's organization condition.

    ``organization`` is the organization the request must act in; ``None``
    accepts any active organization.
    """

    organization: OrganizationMatch | None = None
    """The organization the request must act in; ``None`` accepts any active organization."""

    def __post_init__(self) -> None:
        """Check the match's type."""
        if self.organization is not None and not isinstance(  # pyright: ignore[reportUnnecessaryIsInstance]
            self.organization, OrganizationMatch
        ):
            raise TypeError("organization must be an OrganizationMatch or None")


@dataclass(frozen=True, slots=True, kw_only=True)
class RequireConditions:
    """What a route requires. Every condition given must hold.

    Attributes:
        scope: Scope the token must grant.
        permission: Permissions the user must have, all of them.
        role: Roles the user must have, all of them.
        org_role: Roles the user must have in the active organization.
        organization: The organization the request must act in.

    Raises:
        TypeError: For a scope that is not a :class:`Scope`, a list that is
            not a sequence of non-empty strings, or an organization that is
            not an :class:`OrganizationRequirement`.

    """

    scope: Scope | None = None
    permission: tuple[str, ...] = ()
    role: tuple[str, ...] = ()
    org_role: tuple[str, ...] = ()
    organization: OrganizationRequirement | None = None

    def __post_init__(self) -> None:
        """Check every condition's type, as the reference's ``assertRequireConditions``."""
        if self.scope is not None and not isinstance(self.scope, Scope):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("scope must be a Scope")
        for name in ("permission", "role", "org_role"):
            object.__setattr__(self, name, _strings(getattr(self, name), name))
        if self.organization is not None and not isinstance(  # pyright: ignore[reportUnnecessaryIsInstance]
            self.organization, OrganizationRequirement
        ):
            raise TypeError("organization must be an OrganizationRequirement")


@dataclass(frozen=True, slots=True)
class AuthorizationFailure:
    """The first condition a request did not meet.

    Attributes:
        kind: Which condition failed.
        required: The role or permission it lacked, or the organization requirement.

    """

    kind: Literal["organization", "role", "org_role", "permission"]
    required: str | OrganizationRequirement


@dataclass(frozen=True, slots=True, kw_only=True)
class Authorization:
    """What an authenticated request may do.

    Attributes:
        scope: The granted scope, or ``None``.
        roles: The user's roles.
        permissions: The user's permissions.
        organization: The organization the request acts in, or ``None``.

    """

    scope: Scope | None = None
    roles: frozenset[str] = field(default_factory=frozenset[str])
    permissions: frozenset[str] = field(default_factory=frozenset[str])
    organization: OrganizationContext | None = None

    def __post_init__(self) -> None:
        """Freeze ``roles`` and ``permissions`` given as any iterable of strings.

        Raises:
            TypeError: When either is a single string, which would split into characters.

        """
        for name in ("roles", "permissions"):
            value: object = getattr(self, name)
            if isinstance(value, str):
                raise TypeError(f"{name} must be an iterable of strings, not one string")
            object.__setattr__(self, name, frozenset(cast("Iterable[str]", value)))

    def has_scope(self, scope: str) -> bool:
        """Whether the granted scope holds every token of ``scope``, literally."""
        return self.scope is not None and self.scope >= Scope(scope)

    def can(self, permission: str) -> bool:
        """Whether the user has ``permission``."""
        return permission in self.permissions

    def has_role(self, role: str) -> bool:
        """Whether the user has ``role``."""
        return role in self.roles

    def has_org_role(self, role: str) -> bool:
        """Whether the user has ``role`` in the active organization."""
        return self.organization is not None and role in self.organization.roles

    def in_organization(self, organization: OrganizationMatch | None = None) -> bool:
        """Whether the request acts in ``organization``, or in any when it is ``None``."""
        if self.organization is None:
            return False
        if organization is None:
            return True
        if organization.id is not None:
            return self.organization.id == organization.id
        return organization.slug is not None and self.organization.slug == organization.slug

    def unmet(self, conditions: RequireConditions) -> AuthorizationFailure | None:
        """The first of ``conditions`` (other than scope) this request fails, or ``None``.

        The organization is checked first, then roles, organization roles and
        permissions, each in order.
        """
        requirement = conditions.organization
        if requirement is not None and not self.in_organization(requirement.organization):
            return AuthorizationFailure("organization", requirement)
        for role in conditions.role:
            if not self.has_role(role):
                return AuthorizationFailure("role", role)
        for role in conditions.org_role:
            if not self.has_org_role(role):
                return AuthorizationFailure("org_role", role)
        for permission in conditions.permission:
            if not self.can(permission):
                return AuthorizationFailure("permission", permission)
        return None


def _strings_of(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in cast("list[object]", value) if isinstance(item, str)]


def authorization_from_claims(
    claims: Mapping[str, object] | None, scope: Scope | None = None
) -> Authorization:
    """Read roles, permissions and the organization from a token's claims.

    ``roles`` and ``permissions`` are lists of strings; ``org_id`` (with
    ``org_slug`` and ``org_roles``) names the active organization. Entries
    of the wrong type are ignored.
    """
    claims = claims or {}
    org_id, org_slug = claims.get("org_id"), claims.get("org_slug")
    return Authorization(
        scope=scope,
        roles=frozenset(_strings_of(claims.get("roles"))),
        permissions=frozenset(_strings_of(claims.get("permissions"))),
        organization=OrganizationContext(
            id=org_id,
            slug=org_slug if isinstance(org_slug, str) else None,
            roles=frozenset(_strings_of(claims.get("org_roles"))),
        )
        if isinstance(org_id, str)
        else None,
    )
