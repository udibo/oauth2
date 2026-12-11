"""The records a :class:`~udibo.oauth2.testing.FakeTenant` is seeded with."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal, cast

from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.models import AccessTokenFormat, Client, User

__all__ = [
    "FakeTenantClient",
    "FakeTenantGrant",
    "FakeTenantLinkedAccount",
    "FakeTenantMachinePermission",
    "FakeTenantMembership",
    "FakeTenantOrganization",
    "FakeTenantOrganizationRole",
    "FakeTenantResource",
    "FakeTenantSignIn",
    "FakeTenantSubject",
    "FakeTenantTokenRequest",
    "FakeTenantUser",
]

FakeTenantMachinePermission = Literal["resource_grants.read"]
"""A management permission a tenant administrator assigns a machine application.

A real tenant also knows ``resource_grants.write``; the fake answers only the
read it serves.
"""


def _strings(owner: str, name: str, value: object) -> tuple[str, ...]:
    if isinstance(value, str | bytes) or not isinstance(value, tuple | list):
        raise TypeError(f"{owner}.{name} must be a sequence of strings")
    items = tuple(cast("tuple[object, ...] | list[object]", value))
    if not all(isinstance(item, str) for item in items):
        raise TypeError(f"{owner}.{name} must hold only strings")
    return tuple(str(item) for item in items)


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantUser(User):
    """A person in a :class:`~udibo.oauth2.testing.FakeTenant`.

    Attributes:
        id: The subject every token and answer names.
        username: The ``username`` introspection reports.
        name: The ``name`` claim UserInfo reports, and the name the
            organization API's member listing gives the person; the listing
            falls back to ``username``.
        email: The ``email`` claim UserInfo reports. An invitation to this
            address offers the person a pending membership rather than an
            invitation.
        email_verified: The ``email_verified`` claim. While ``False``,
            invitations to the address stay hidden from the person's offers
            and cannot be accepted.
        permissions: Permissions held tenant-wide, in every organization and
            on every resource.
        user_metadata: The person's own metadata bucket, as ``GET /api/account``
            first reports it.
        has_password: Whether the person has a password. Without one, a
            linked account is their only way in, and the account API refuses
            to disconnect the last of them.

    """

    username: str  # pyright: ignore[reportIncompatibleVariableOverride, reportGeneralTypeIssues]
    name: str | None = None
    email: str | None = None
    email_verified: bool = True
    permissions: tuple[str, ...] = ()
    user_metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({}), hash=False
    )
    has_password: bool = True

    def __post_init__(self) -> None:
        """Copy ``permissions`` to a tuple and ``user_metadata`` to a read-only mapping."""
        object.__setattr__(
            self, "permissions", _strings("FakeTenantUser", "permissions", self.permissions)
        )
        object.__setattr__(self, "user_metadata", MappingProxyType(dict(self.user_metadata)))


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantClient(Client):
    """An OAuth2 application registered in a :class:`~udibo.oauth2.testing.FakeTenant`.

    Its ``grants`` default to ``authorization_code`` and ``refresh_token``;
    name ``client_credentials`` for a machine application, whose token from
    that grant is the application's own and names no person.

    Attributes:
        secret: ``None`` for a public client. Only a confidential client may
            use the ``client_credentials`` grant (RFC 6749 section 4.4), and
            only a confidential client may introspect, and only the tokens
            issued to it; any other introspection answers ``active: false``.
        scopes: The scopes a ``client_credentials`` token may carry, as an
            administrator allowlists them on a real tenant. An application
            allowed that grant has to state it (``()`` denies every scope);
            :meth:`~udibo.oauth2.testing.FakeTenant.add_client` raises
            otherwise. The fake's machine vocabulary is
            ``identity:organizations:read`` and ``identity:organizations:write``,
            so any other scope, an OIDC scope included, is refused
            ``invalid_scope``. Ignored on every other grant.
        machine_permissions: The permissions a tenant administrator assigned
            this machine application. ``GET /api/resource-grants`` answers only
            a ``client_credentials`` token of an application holding
            ``resource_grants.read``, and hides itself with a 404 from every
            other.
        access_token_format: ``jwt`` issues RFC 9068 access tokens signed with
            the tenant's JWKS key, for a resource server that validates
            locally. Defaults to ``opaque``.
        audience: A JWT access token's ``aud``; the client id by default.
        type: Whose application this is. A ``first-party`` application's
            credentials belong to the login session they were issued from, so
            a later sign-in in that browser revokes them, revoking one ends
            the session, and ending the session revokes them. A
            ``third-party`` application's credentials only name that session
            as the one they came from, and outlive it.

    """

    grants: tuple[GrantType | str, ...] = (
        GrantType.AUTHORIZATION_CODE,
        GrantType.REFRESH_TOKEN,
    )
    """The grant types the application may use."""
    access_token_format: AccessTokenFormat = AccessTokenFormat.OPAQUE
    secret: str | None = field(default=None, repr=False)
    scopes: tuple[str, ...] | None = None
    machine_permissions: tuple[FakeTenantMachinePermission, ...] = ()
    audience: str | None = None
    type: Literal["first-party", "third-party"] = "first-party"

    def __post_init__(self) -> None:
        """Check the sequences as :class:`~udibo.oauth2.Client` does."""
        Client.__post_init__(self)
        if self.scopes is not None:
            object.__setattr__(self, "scopes", _strings("FakeTenantClient", "scopes", self.scopes))
        permissions = _strings("FakeTenantClient", "machine_permissions", self.machine_permissions)
        object.__setattr__(self, "machine_permissions", permissions)
        for permission in permissions:
            if permission != "resource_grants.read":
                raise ValueError(
                    "FakeTenantClient.machine_permissions holds an unknown permission:"
                    f" {permission!r}"
                )
        if self.type not in ("first-party", "third-party"):
            raise ValueError("FakeTenantClient.type must be first-party or third-party")


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantOrganization:
    """An organization in a :class:`~udibo.oauth2.testing.FakeTenant`.

    Attributes:
        id: The id ``org_id`` carries and every scoped answer is keyed by.
        slug: The handle ``org_slug`` carries; never an authorization key.
        name: The display name ``/api/memberships`` reports; the slug by default.

    """

    id: str
    slug: str
    name: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantMembership:
    """A person's place in one organization.

    Attributes:
        roles: The roles the membership holds, as ``org_roles``,
            ``/api/memberships`` and the organization API report them.
            ``owner``, ``admin`` and ``member`` are the built-in tiers;
            ``owner`` and ``admin`` may manage the organization through its
            API, and only ``owner`` may delete it or deal in the ``owner``
            tier. An empty tuple is read as ``("member",)``, because a
            membership on a real tenant always holds a role.
        permissions: Permissions held inside this organization only, apart
            from any application role granted there. They end with the
            membership.

    """

    roles: tuple[str, ...] = ("member",)
    permissions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Copy the sequences to tuples."""
        object.__setattr__(self, "roles", _strings("FakeTenantMembership", "roles", self.roles))
        object.__setattr__(
            self,
            "permissions",
            _strings("FakeTenantMembership", "permissions", self.permissions),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantSubject:
    """Who a resource grant is for: a user, or an organization whose every member it admits."""

    type: Literal["user", "organization"]
    """``user`` or ``organization``."""
    id: str
    """The user's or organization's id."""

    def __post_init__(self) -> None:
        """Refuse a subject type other than ``user`` or ``organization``."""
        if self.type not in ("user", "organization"):
            raise ValueError("FakeTenantSubject.type must be user or organization")


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantResource:
    """One resource instance: a registered type, and your id for the instance."""

    type: str
    """The registered resource type."""
    id: str
    """Your id for the instance."""


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantGrant:
    """Permissions on one resource instance, for one subject.

    Attributes:
        resource: A type registered with
            :meth:`~udibo.oauth2.testing.FakeTenant.register_resource_type`,
            and your id for the instance.
        subject: A user, or an organization whose every member it admits.
        permissions: What the subject may do on that one resource.
        role: The slug of the role the grant confers, as
            ``GET /api/resource-grants`` reports it. Defaults to a slug built
            from ``permissions``. A built-in tier is listed as ``builtInRole``
            with no ``roleId``. It changes only how the grant is listed.

    """

    resource: FakeTenantResource
    subject: FakeTenantSubject
    permissions: tuple[str, ...]
    role: str | None = None

    def __post_init__(self) -> None:
        """Copy ``permissions`` to a tuple."""
        object.__setattr__(
            self, "permissions", _strings("FakeTenantGrant", "permissions", self.permissions)
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantOrganizationRole:
    """A tenant-wide role defined beside the built-in tiers.

    A membership or an invitation may name it by slug, and an organization's
    manager may grant it to a member as an application role by id.

    Attributes:
        slug: The role a membership, an invitation or ``org_roles`` names.
        name: How the role is named to people; the slug by default.
        id: The id ``member-roles`` lists and ``POST .../members/:userId/roles``
            takes. Defaults to a new UUID, or to the id the slug already has
            when it is defined again.
        permissions: What the role confers inside an organization on a member
            it is granted to there.

    """

    slug: str
    name: str | None = None
    id: str | None = None
    permissions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Copy ``permissions`` to a tuple."""
        object.__setattr__(
            self,
            "permissions",
            _strings("FakeTenantOrganizationRole", "permissions", self.permissions),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantLinkedAccount:
    """An external account a person can sign in with.

    Attributes:
        provider: The provider's key, such as ``google`` or ``github``.
        display_name: How the provider is named to the person; the key by default.
        email: The address the provider reported, if any.

    """

    provider: str
    display_name: str | None = None
    email: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantSignIn:
    """How the next sign-in resolves.

    Attributes:
        organization_id: The organization the person picks while signing in.
            Tokens from that sign-in carry its ``org_id``, ``org_slug`` and
            ``org_roles``, and its permissions join theirs. Without it a person
            in exactly one organization gets that one; a person in several
            gets none. An ``organization`` parameter on the authorization
            request, by id or slug, overrides both, and is refused
            ``invalid_request`` when the person is not a member.
        user_agent: The browser ``GET /api/account/sessions`` reports for a
            new login session.
        ip_address: The address it reports.

    """

    organization_id: str | None = None
    user_agent: str | None = None
    ip_address: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeTenantTokenRequest:
    """What :meth:`~udibo.oauth2.testing.FakeTenant.issue_access_token` mints a token for.

    Attributes:
        client_id: The registered client the token is issued to.
        user_id: The person the token is for.
        organization_id: The organization the token answers for. Without it
            a person in exactly one organization gets that one; a person in
            several gets none.
        scope: The granted scope.

    """

    client_id: str
    user_id: str
    organization_id: str | None = None
    scope: str = "openid"
