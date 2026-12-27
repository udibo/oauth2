"""The services an authorization server is built from, as typing protocols.

An application implements these over its own database; the
:mod:`udibo.oauth2.testing` module has in-memory implementations, and
:mod:`udibo.oauth2.testing.contract` checks an implementation against the
shared store contracts. Every method is ``async``. The methods that guard a
single use (code exchange, rotation, revocation) must be atomic: there is no
fallback that makes a non-atomic store safe.
"""

from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Generic, Protocol

from typing_extensions import TypeVar

from udibo.oauth2._duration import check_duration
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.errors import OAuth2Error
from udibo.oauth2.models import (
    ActorClaim,
    AuthenticationContext,
    AuthorizationCode,
    Client,
    ClientT,
    DeviceAuthorization,
    RefreshToken,
    Token,
    TokenConfirmation,
    User,
    UserT,
)
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret

__all__ = [
    "AcceptScope",
    "AccessTokenExtensions",
    "AccessTokenRequest",
    "AuthorizationCodeService",
    "AuthorizationCodeServiceDefaults",
    "AuthorizationCodeTokenStore",
    "ClientService",
    "CodeClaimed",
    "CodeExchange",
    "CodeExchanged",
    "CodeRefused",
    "DeviceAuthorizationKey",
    "DeviceAuthorizationService",
    "DeviceCodeKey",
    "DeviceCodeTokenStore",
    "GrantScope",
    "RefreshTokenRequest",
    "RefreshTokenStore",
    "RejectScope",
    "ResourcePolicy",
    "ResourcePolicyContext",
    "ScopeDecision",
    "TokenGenerator",
    "TokenPolicy",
    "TokenReader",
    "TokenStore",
    "TokenTypeHint",
    "UserCodeKey",
    "UserService",
    "authorization_code_service_defaults",
    "default_token_policy",
    "device_authorization_key",
    "opaque_token_generator",
]

_T = TypeVar("_T")
_T_co = TypeVar("_T_co", covariant=True)
_ClientT_co = TypeVar("_ClientT_co", bound=Client, covariant=True, default=Client)
_UserT_co = TypeVar("_UserT_co", bound=User, covariant=True, default=User)
_ClientT_contra = TypeVar("_ClientT_contra", bound=Client, contravariant=True, default=Client)
_UserT_contra = TypeVar("_UserT_contra", bound=User, contravariant=True, default=User)


class UserService(Protocol[_UserT_co]):
    """Finds users, and checks a password for the password grant."""

    async def get(self, user_id: str, /) -> _UserT_co | None:
        """Return the user with ``user_id``, or ``None``."""
        ...

    async def get_authenticated(self, username: str, password: str, /) -> _UserT_co | None:
        """Return the user whose ``password`` matches, or ``None``.

        The password grant issues tokens for the user returned with no second
        factor of its own, so enforce any MFA policy for that grant here. An
        :class:`~udibo.oauth2.OAuth2Error` raised here becomes the response.
        """
        ...


class ClientService(Protocol[ClientT, _UserT_co]):
    """Finds and authenticates clients."""

    async def get(self, client_id: str, /) -> ClientT | None:
        """Return the client with ``client_id``, or ``None``."""
        ...

    async def get_authenticated(
        self, client_id: str, secret: str | None = None, /
    ) -> ClientT | None:
        """Return the client if ``secret`` authenticates it, or ``None``.

        A public client resolves only without a secret (``None`` or empty); a
        confidential client only with its correct secret, compared in
        constant time. Both arguments are unauthenticated input.
        """
        ...

    async def get_user(self, client: ClientT, /) -> _UserT_co | None:
        """Return the user a client-credentials token acts for.

        ``None`` is the conformant answer and yields a machine token. Resolve a
        user only for a principal of its own, such as a service account,
        never a human owner (RFC 9700 section 4.15).
        """
        ...


class TokenTypeHint(enum.StrEnum):
    """Which kind of token value :meth:`TokenStore.revoke` is given."""

    ACCESS_TOKEN = "access_token"
    REFRESH_TOKEN = "refresh_token"


class TokenReader(Protocol[_ClientT_co, _UserT_co]):
    """Resolves an access token, as a resource server needs."""

    async def get_token(self, access_token: str, /) -> Token[_ClientT_co, _UserT_co] | None:
        """Return the live token for ``access_token``, or ``None``."""
        ...


class TokenStore(TokenReader[ClientT, UserT], Protocol[ClientT, UserT]):
    """Persists and revokes tokens.

    Every read restores what was saved: ``authentication_context``,
    ``resource``, ``actor``, ``exchanged_from`` and ``confirmation`` included,
    on access, refresh and revoked records alike. The grants refuse a saved
    result that lost a binding.
    """

    async def get_refresh_token(self, refresh_token: str, /) -> RefreshToken[ClientT, UserT] | None:
        """Return the live token for ``refresh_token``; its ``access_token`` may be empty."""
        ...

    async def save(self, token: Token[ClientT, UserT], /) -> Token[ClientT, UserT]:
        """Persist an access token without a refresh token and return the saved record.

        Raise :class:`TypeError` for a :class:`~udibo.oauth2.RefreshToken`.
        """
        ...

    async def save_refresh_token(
        self, token: RefreshToken[ClientT, UserT], /
    ) -> RefreshToken[ClientT, UserT]:
        """Persist an access token with its refresh token and return the saved record."""
        ...

    async def revoke(self, value: str, token_type: TokenTypeHint, /) -> bool:
        """Revoke the whole token one of whose values is ``value``.

        Return ``True`` only for the call that removed a live token, and
        ``False`` for every other call, concurrent calls for the same token
        included. **Compare and delete atomically**: single-use checks are
        built on this answer. In SQL it is a ``DELETE``'s affected-row count.

        A revoke racing a :meth:`RefreshTokenStore.rotate` of the same refresh
        token either removes it before the rotation claims it, or answers
        ``False`` only once the rotated-out tombstone is visible through
        :meth:`get_revoked_refresh_token`: the revocation endpoint then revokes
        the family, which it cannot find otherwise.
        """
        ...

    async def get_revoked_refresh_token(
        self, refresh_token: str, /
    ) -> RefreshToken[ClientT, UserT] | None:
        """Return the tombstone of a revoked or rotated-out refresh token.

        Keep revoked records findable rather than deleting them: reuse
        detection and the revocation endpoint's family revocation read them.
        Return the tombstone unconditionally; replay grace is judged by
        :meth:`RefreshTokenStore.is_within_replay_grace`, never by hiding it.
        """
        ...

    async def revoke_family(self, family_id: str, /) -> bool:
        """Revoke every token of a rotation family; return whether anything was revoked.

        Linearizable with :meth:`RefreshTokenStore.rotate`: afterwards the
        family has no live member, no later rotation of a member succeeds, and
        a rotation that committed first has its successor revoked. One
        per-family lock taken by both methods meets this.
        """
        ...

    async def revoke_by_user(self, user_id: str, /) -> bool:
        """Revoke every token issued to the user, and keep their families revoked.

        Return ``True`` when at least one live token was removed. A successor
        that a rotation in flight saves afterwards must be stored already
        revoked. Codes and device approvals are not tokens; end them in their
        own stores.
        """
        ...


@dataclass(frozen=True, slots=True)
class CodeExchanged(Generic[_T_co]):
    """The store claimed the code and saved ``token``."""

    token: _T_co
    """The token the store saved."""


@dataclass(frozen=True, slots=True)
class CodeClaimed:
    """The code was already claimed or never stored; nothing was saved."""


@dataclass(frozen=True, slots=True)
class CodeRefused:
    """The store will not issue a token for this code; nothing was saved.

    The grant spends the code and answers with ``error``, whose status must
    be below 500: one of 500 or more is read as a failure.
    """

    error: OAuth2Error
    """The error to answer with; its status must be below 500."""


CodeExchange = CodeExchanged[_T] | CodeClaimed | CodeRefused
"""The outcome of an atomic code or device-code exchange."""


class AuthorizationCodeTokenStore(TokenStore[ClientT, UserT], Protocol[ClientT, UserT]):
    """A token store the authorization code grant can redeem codes through."""

    async def exchange_code(
        self,
        code: str,
        authorization_code: AuthorizationCode[ClientT, UserT],
        token: Token[ClientT, UserT],
        /,
    ) -> CodeExchange[Token[ClientT, UserT]]:
        """Claim ``code`` and persist ``token`` in one atomic step, or do neither.

        Key the claim and the saved token on ``code``, never on
        ``authorization_code.code``. Concurrent calls for one code persist
        exactly one token. Raise only when the store fails, and leave the code
        claimable then; an :class:`~udibo.oauth2.OAuth2Error` with a status
        below 500 is read as a refusal. After an exchange the code service's
        ``get`` returns ``None`` for the code. Store the token so
        :meth:`revoke_code` finds it, with its ``code_verifier_hash``, and
        make the two linearizable.
        """
        ...

    async def revoke_code(
        self,
        code: str,
        client: ClientT | None = None,
        code_verifier_hash: str | None = None,
        /,
    ) -> bool:
        """Revoke every token issued with a replayed code, and their rotation families.

        Revoke only when ``client`` is the client the code's tokens were
        issued to, and, when ``code_verifier_hash`` is given, only when it
        equals the hash persisted with them (tokens saved without one never
        match); otherwise revoke nothing and return ``False``. Return whether
        any tokens were revoked, which the grant reports as a code replay
        (RFC 6819 section 4.4.1.1).
        """
        ...


class DeviceCodeTokenStore(TokenStore[ClientT, UserT], Protocol[ClientT, UserT]):
    """A token store the device authorization grant can redeem approvals through."""

    async def exchange_device_code(
        self,
        device_code: str,
        authorization: DeviceAuthorization[ClientT, UserT],
        token: Token[ClientT, UserT],
        /,
    ) -> CodeExchange[Token[ClientT, UserT]]:
        """Claim the device authorization by both codes and persist ``token`` atomically.

        Key the claim on ``device_code``, never on ``authorization.device_code``.
        Concurrent calls persist exactly one token. Raise only when the store
        fails, and leave the authorization claimable then.
        """
        ...


class RefreshTokenStore(TokenStore[ClientT, UserT], Protocol[ClientT, UserT]):
    """A token store the refresh token grant can rotate through."""

    async def rotate(
        self, current: RefreshToken[ClientT, UserT], successor: RefreshToken[ClientT, UserT], /
    ) -> RefreshToken[ClientT, UserT] | None:
        """Claim ``current`` and persist ``successor`` atomically, or do neither.

        Return the saved successor, or ``None`` with nothing persisted when
        ``current`` was already claimed or revoked or its family was revoked.
        Concurrent calls produce exactly one successor. Stamp the rotated-out
        record's ``rotated_at``, keep it findable through
        :meth:`TokenStore.get_revoked_refresh_token` from the moment the claim
        is visible, revoke its access token,
        and stay linearizable with :meth:`TokenStore.revoke_family`.
        """
        ...

    async def has_live_refresh_token(self, family_id: str, /) -> bool:
        """Whether the family still has a live, unexpired refresh token."""
        ...

    async def is_within_replay_grace(
        self, tombstone: RefreshToken[ClientT, UserT], grace_seconds: float, /
    ) -> bool:
        """Whether ``tombstone`` was rotated out no more than ``grace_seconds`` ago.

        Measured on the clock that stamped the rotation, so instances whose
        clocks drift still agree. Never a reason to hide a tombstone.
        """
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class ResourcePolicyContext:
    """Where a resource decision is being made."""

    grant_type: str
    """The grant asking: ``client_credentials`` at the token endpoint, or ``authorization_code`` at
    the authorization endpoint. A custom grant may pass its own ``grant_type``.
    """


@dataclass(frozen=True, slots=True, kw_only=True)
class AccessTokenExtensions:
    """Bindings a grant adds to the access token it asks for."""

    actor: ActorClaim | None = None
    """The RFC 8693 ``act`` claim of a token issued by token exchange."""
    confirmation: TokenConfirmation | None = None
    """The RFC 9449 key binding of a DPoP-bound token, emitted as ``cnf``."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AccessTokenRequest(Generic[_ClientT_co, _UserT_co]):
    """What a token generator is asked to issue an access token for."""

    client: _ClientT_co
    """The client the token is issued to."""
    user: _UserT_co | None = None
    """The resource owner, absent for client credentials."""
    scope: Scope | None = None
    """The granted scope."""
    authentication_context: AuthenticationContext | None = None
    """The authentication event the token carries."""
    expires_at: datetime | None = None
    """The expiry the grant stores for this token."""
    resource: str | None = None
    """The RFC 8707 resource the token is bound to."""
    extensions: AccessTokenExtensions | None = None
    """Further claims the token states, such as ``act`` and ``cnf``."""


@dataclass(frozen=True, slots=True, kw_only=True)
class RefreshTokenRequest(Generic[_ClientT_co, _UserT_co]):
    """What a token generator is asked to issue a refresh token for."""

    client: _ClientT_co
    """The client the token is issued to."""
    user: _UserT_co
    """The resource owner."""
    scope: Scope | None = None
    """The granted scope."""


class TokenGenerator(Protocol[_ClientT_contra, _UserT_contra]):
    """Generates access and refresh token values."""

    async def generate_access_token(
        self, request: AccessTokenRequest[_ClientT_contra, _UserT_contra], /
    ) -> str | Secret:
        """Return a new access token value."""
        ...

    async def generate_refresh_token(
        self, request: RefreshTokenRequest[_ClientT_contra, _UserT_contra], /
    ) -> str | Secret:
        """Return a new refresh token value."""
        ...


@dataclass(frozen=True, slots=True)
class AcceptScope:
    """Grant the requested scope as asked."""


@dataclass(frozen=True, slots=True)
class GrantScope:
    """Grant ``scope`` in place of the requested scope."""

    scope: Scope
    """The scope to grant."""


@dataclass(frozen=True, slots=True)
class RejectScope:
    """Refuse the request with ``invalid_scope``."""


ScopeDecision = AcceptScope | GrantScope | RejectScope
"""A token policy's answer about a requested scope."""


class TokenPolicy(Protocol[_ClientT_contra, _UserT_contra]):
    """Decides scopes and lifetimes."""

    async def accepted_scope(
        self, client: _ClientT_contra, user: _UserT_contra | None, scope: Scope | None, /
    ) -> ScopeDecision:
        """Decide the scope a token may carry."""
        ...

    async def access_token_expires_at(
        self, client: _ClientT_contra, user: _UserT_contra | None, scope: Scope | None, /
    ) -> datetime | None:
        """When a new access token expires; ``None`` for never."""
        ...

    async def refresh_token_expires_at(
        self, client: _ClientT_contra, user: _UserT_contra, scope: Scope | None, /
    ) -> datetime | None:
        """When a new refresh token expires; ``None`` for never."""
        ...

    async def refresh_token_family_expires_at(
        self,
        client: _ClientT_contra,
        user: _UserT_contra | None,
        family_created_at: datetime,
        scope: Scope | None,
        /,
    ) -> datetime | None:
        """The absolute cap of a rotation family first issued at ``family_created_at``."""
        ...


class ResourcePolicy(Protocol[_ClientT_contra, _UserT_contra]):
    """Decides whether a token may be bound to an RFC 8707 resource."""

    async def accepted_resource(
        self,
        client: _ClientT_contra,
        user: _UserT_contra | None,
        resource: str | None,
        scope: Scope | None,
        context: ResourcePolicyContext,
        /,
    ) -> bool:
        """Whether the token may be issued for ``resource`` (``None`` for no resource)."""
        ...


class AuthorizationCodeServiceDefaults(Protocol[_ClientT_contra, _UserT_contra]):
    """The code generation and lifetime half of an :class:`AuthorizationCodeService`."""

    async def generate_code(
        self, client: _ClientT_contra, user: _UserT_contra, scope: Scope | None, /
    ) -> str | Secret:
        """Return a new authorization code value."""
        ...

    async def expires_at(
        self, client: _ClientT_contra, user: _UserT_contra, scope: Scope | None, /
    ) -> datetime:
        """When a new code expires."""
        ...


class AuthorizationCodeService(
    AuthorizationCodeServiceDefaults[ClientT, UserT], Protocol[ClientT, UserT]
):
    """Issues, stores and claims authorization codes."""

    async def get(self, code: str, /) -> AuthorizationCode[ClientT, UserT] | None:
        """Return the unclaimed code, or ``None``."""
        ...

    async def save(
        self, authorization_code: AuthorizationCode[ClientT, UserT], /
    ) -> AuthorizationCode[ClientT, UserT]:
        """Persist a new code and return the saved record."""
        ...

    async def revoke(self, code: str, /) -> bool:
        """Claim the code; ``True`` only for the call that removed it."""
        ...


@dataclass(frozen=True, slots=True)
class DeviceCodeKey:
    """Find a device authorization by its device code."""

    device_code: str
    """The device code."""


@dataclass(frozen=True, slots=True)
class UserCodeKey:
    """Find a device authorization by its user code."""

    user_code: str
    """The user code."""


DeviceAuthorizationKey = DeviceCodeKey | UserCodeKey
"""Which of its two codes a device authorization is found by."""


def device_authorization_key(
    authorization: DeviceAuthorization[ClientT, UserT],
) -> DeviceAuthorizationKey:
    """Return the key a record looked up by either code is found by again."""
    if authorization.device_code.is_empty:
        return UserCodeKey(authorization.user_code.expose())
    return DeviceCodeKey(authorization.device_code.expose())


class DeviceAuthorizationService(Protocol[ClientT, UserT]):
    """Issues, stores and decides device authorizations (RFC 8628)."""

    @property
    def lifetime(self) -> timedelta:
        """How long a device authorization lives."""
        ...

    @property
    def interval(self) -> timedelta:
        """The polling interval as a whole-second duration."""
        ...

    async def generate_device_code(self, client: ClientT, scope: Scope | None, /) -> str | Secret:
        """Return a new device code value."""
        ...

    async def generate_user_code(self, client: ClientT, scope: Scope | None, /) -> str | Secret:
        """Return a new user code value."""
        ...

    async def expires_at(self, client: ClientT, scope: Scope | None, /) -> datetime:
        """When a new device authorization expires."""
        ...

    async def save(
        self, authorization: DeviceAuthorization[ClientT, UserT], /
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Persist a new device authorization and return the saved record."""
        ...

    async def get_by_device_code(
        self, device_code: str, /
    ) -> DeviceAuthorization[ClientT, UserT] | None:
        """Return the authorization for ``device_code``; its ``user_code`` may be empty."""
        ...

    async def get_by_user_code(
        self, user_code: str, /
    ) -> DeviceAuthorization[ClientT, UserT] | None:
        """Return the authorization for ``user_code``; its ``device_code`` may be empty."""
        ...

    async def approve(
        self, key: DeviceAuthorizationKey, user: UserT, scope: Scope | None = None, /
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Approve a pending authorization for ``user``, optionally narrowing its scope.

        Raise when it is missing, already decided or expired.
        """
        ...

    async def deny(self, key: DeviceAuthorizationKey, /) -> DeviceAuthorization[ClientT, UserT]:
        """Deny a pending authorization. Raise when it is missing, decided or expired."""
        ...

    async def update_last_polled(
        self, key: DeviceAuthorizationKey, interval: timedelta, /
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Record a poll now and the interval the device must keep."""
        ...

    async def revoke(self, key: DeviceAuthorizationKey, /) -> bool:
        """Remove the authorization by both codes; ``True`` only for the call that removed it."""
        ...


@dataclass(frozen=True, slots=True)
class _DefaultTokenPolicy(Generic[ClientT, UserT]):
    access_token_lifetime: timedelta
    refresh_token_lifetime: timedelta
    refresh_token_max_lifetime: timedelta | None
    clock: Clock

    async def accepted_scope(
        self, client: ClientT, user: UserT | None, scope: Scope | None, /
    ) -> ScopeDecision:
        return AcceptScope()

    async def access_token_expires_at(
        self, client: ClientT, user: UserT | None, scope: Scope | None, /
    ) -> datetime | None:
        return self.clock.now() + self.access_token_lifetime

    async def refresh_token_expires_at(
        self, client: ClientT, user: UserT, scope: Scope | None, /
    ) -> datetime | None:
        return self.clock.now() + self.refresh_token_lifetime

    async def refresh_token_family_expires_at(
        self,
        client: ClientT,
        user: UserT | None,
        family_created_at: datetime,
        scope: Scope | None,
        /,
    ) -> datetime | None:
        if self.refresh_token_max_lifetime is None:
            return None
        return family_created_at + self.refresh_token_max_lifetime


def default_token_policy(
    *,
    access_token_lifetime: timedelta = timedelta(seconds=3600),
    refresh_token_lifetime: timedelta = timedelta(seconds=1_209_600),
    refresh_token_max_lifetime: timedelta | None = None,
    clock: Clock = SYSTEM_CLOCK,
) -> TokenPolicy[Client, User]:
    """Return a policy that accepts every requested scope and applies fixed lifetimes.

    Pass whole-second ``timedelta`` values. Defaults are one hour for access
    tokens and fourteen days for refresh tokens. ``refresh_token_max_lifetime`` caps a
    rotation family's total lifetime; without it a family can be refreshed
    forever.

    Raises:
        TypeError: When a supplied lifetime is not a timedelta.
        ValueError: When a lifetime includes fractional seconds or
            ``refresh_token_lifetime`` exceeds ``refresh_token_max_lifetime``.

    """
    for name, value in (
        ("access_token_lifetime", access_token_lifetime),
        ("refresh_token_lifetime", refresh_token_lifetime),
    ):
        check_duration(name, value)
    if refresh_token_max_lifetime is not None:
        check_duration("refresh_token_max_lifetime", refresh_token_max_lifetime)
    if (
        refresh_token_max_lifetime is not None
        and refresh_token_lifetime > refresh_token_max_lifetime
    ):
        raise ValueError("refresh_token_lifetime must not exceed refresh_token_max_lifetime")
    return _DefaultTokenPolicy(
        access_token_lifetime, refresh_token_lifetime, refresh_token_max_lifetime, clock
    )


class _OpaqueTokenGenerator:
    __slots__ = ()

    async def generate_access_token(self, request: AccessTokenRequest[Client, User], /) -> str:
        return str(uuid.uuid4())

    async def generate_refresh_token(self, request: RefreshTokenRequest[Client, User], /) -> str:
        return str(uuid.uuid4())


def opaque_token_generator() -> TokenGenerator[Client, User]:
    """Return a generator of random UUID access and refresh tokens."""
    return _OpaqueTokenGenerator()


@dataclass(frozen=True, slots=True)
class _CodeDefaults:
    lifetime: timedelta
    clock: Clock

    async def generate_code(self, client: Client, user: User, scope: Scope | None, /) -> str:
        return str(uuid.uuid4())

    async def expires_at(self, client: Client, user: User, scope: Scope | None, /) -> datetime:
        return self.clock.now() + self.lifetime


def authorization_code_service_defaults(
    *, lifetime: timedelta = timedelta(seconds=600), clock: Clock = SYSTEM_CLOCK
) -> AuthorizationCodeServiceDefaults[Client, User]:
    """Return UUID code generation and a fixed code lifetime (ten minutes by default)."""
    check_duration("lifetime", lifetime)
    return _CodeDefaults(lifetime, clock)
