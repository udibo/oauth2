"""In-memory services for tests and examples.

They keep digests, not raw codes or tokens, and hold each claim and save in
one synchronous step, so concurrent tasks on one event loop see the atomicity
a database transaction gives. Nothing outlives the process.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Generic

from udibo.oauth2._crypto.password import PasswordCredential, PasswordHasher, Pbkdf2PasswordHasher
from udibo.oauth2._duration import check_duration
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, is_past
from udibo.oauth2.crypto import sha256_hash, timing_safe_equal_string
from udibo.oauth2.errors import ServerError
from udibo.oauth2.models import (
    ActorClaim,
    AuthenticationContext,
    AuthorizationCode,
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
from udibo.oauth2.server.services import (
    ClientService,
    CodeClaimed,
    CodeExchange,
    CodeExchanged,
    DeviceAuthorizationKey,
    DeviceCodeKey,
    TokenTypeHint,
    UserService,
)

__all__ = [
    "MemoryAuthorizationCodeService",
    "MemoryClientService",
    "MemoryDeviceAuthorizationService",
    "MemoryTokenStore",
    "MemoryUserService",
]

_FIXTURE_PBKDF2_ITERATIONS = 1_000
_USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXYZ23456789"


def _username(user: User) -> str:
    if user.username is None:
        raise ValueError("MemoryUserService needs every user to have a username")
    return user.username


class MemoryUserService(Generic[UserT]):
    """Users and their password hashes, in memory.

    Every user needs a ``username``. Hashes use PBKDF2 with a low iteration
    count fit for tests, unless ``passwords`` is given.
    """

    __slots__ = ("_by_id", "_by_username", "_credentials", "_passwords")

    def __init__(self, *, passwords: PasswordHasher | None = None) -> None:
        self._by_id: dict[str, UserT] = {}
        self._by_username: dict[str, UserT] = {}
        self._credentials: dict[str, PasswordCredential] = {}
        self._passwords: PasswordHasher = (
            Pbkdf2PasswordHasher(iterations=_FIXTURE_PBKDF2_ITERATIONS)
            if passwords is None
            else passwords
        )

    async def add(self, user: UserT, password: str) -> None:
        """Register ``user`` with ``password``.

        Raises:
            ValueError: When the id or username is taken, or the user has no username.

        """
        username = _username(user)
        if user.id in self._by_id:
            raise ValueError(f"a user with id {user.id!r} already exists")
        if username in self._by_username:
            raise ValueError(f"a user with username {username!r} already exists")
        credential = await self._passwords.hash(password)
        if user.id in self._by_id or username in self._by_username:
            raise ValueError("the user was added concurrently")
        self._by_id[user.id] = user
        self._by_username[username] = user
        self._credentials[user.id] = credential

    async def get(self, user_id: str, /) -> UserT | None:
        """Return the user with ``user_id``, or ``None``."""
        return self._by_id.get(user_id)

    async def get_authenticated(self, username: str, password: str, /) -> UserT | None:
        """Return the user whose password matches, or ``None``."""
        user = self._by_username.get(username)
        if user is None:
            return None
        credential = self._credentials[user.id]
        return user if await self._passwords.verify(password, credential) else None

    async def find_by_username(self, username: str) -> UserT | None:
        """Return the user with ``username``, or ``None``."""
        return self._by_username.get(username)

    async def get_credential(self, user_id: str) -> PasswordCredential | None:
        """Return the user's stored password credential, or ``None``."""
        return self._credentials.get(user_id)

    async def set_credential(self, user_id: str, credential: PasswordCredential) -> None:
        """Replace the user's stored password credential.

        Raises:
            ValueError: When there is no such user.

        """
        if user_id not in self._by_id:
            raise ValueError(f"no user with id {user_id!r}")
        self._credentials[user_id] = credential


class MemoryClientService(Generic[ClientT, UserT]):
    """Clients and their secret digests, in memory.

    A client added with a secret is confidential; one without is public.
    ``get_user`` resolves the owner a client was added with.
    """

    __slots__ = ("_by_id", "_owners", "_secret_hashes", "_users")

    def __init__(self, *, user_service: UserService[UserT]) -> None:
        self._by_id: dict[str, ClientT] = {}
        self._secret_hashes: dict[str, str] = {}
        self._owners: dict[str, str] = {}
        self._users = user_service

    async def add(
        self, client: ClientT, secret: str | None = None, owner_user_id: str | None = None
    ) -> None:
        """Register ``client``, confidential when ``secret`` is non-empty.

        Raises:
            ValueError: When the id is taken.

        """
        if client.id in self._by_id:
            raise ValueError(f"a client with id {client.id!r} already exists")
        self._by_id[client.id] = client
        if secret:
            self._secret_hashes[client.id] = sha256_hash(secret)
        if owner_user_id:
            self._owners[client.id] = owner_user_id

    async def get(self, client_id: str, /) -> ClientT | None:
        """Return the client with ``client_id``, or ``None``."""
        return self._by_id.get(client_id)

    async def get_authenticated(
        self, client_id: str, secret: str | None = None, /
    ) -> ClientT | None:
        """Return the client if ``secret`` authenticates it, or ``None``."""
        client = self._by_id.get(client_id)
        if client is None:
            return None
        stored = self._secret_hashes.get(client_id)
        if stored is None:
            return None if secret else client
        if not secret:
            return None
        return client if timing_safe_equal_string(sha256_hash(secret), stored) else None

    async def get_user(self, client: ClientT, /) -> UserT | None:
        """Return the owner the client was added with, or ``None``."""
        owner = self._owners.get(client.id)
        return None if owner is None else await self._users.get(owner)


@dataclass(slots=True, kw_only=True)
class _StoredToken:
    access_token_hash: str
    client_id: str
    access_token_expires_at: datetime | None = None
    user_id: str | None = None
    scope: Scope | None = None
    resource: str | None = None
    actor: ActorClaim | None = None
    exchanged_from: str | None = None
    confirmation: TokenConfirmation | None = None
    authentication_context: AuthenticationContext | None = None
    refresh_token_hash: str | None = None
    refresh_token_expires_at: datetime | None = None
    code_hash: str | None = None
    code_verifier_hash: str | None = None
    family_id: str | None = None
    family_created_at: datetime | None = None
    refresh_scope: Scope | None = None
    rotated_at: datetime | None = None


@dataclass(slots=True, kw_only=True)
class _CodeBucket:
    client_id: str
    code_verifier_hash: str | None
    access_token_hashes: set[str] = field(default_factory=set[str])
    family_ids: set[str] = field(default_factory=set[str])


@dataclass(slots=True, kw_only=True)
class _StoredCode:
    expires_at: datetime
    client_id: str
    user_id: str
    scope: Scope | None
    redirect_uri: str | None
    challenge: str | None
    challenge_method: str | None
    nonce: str | None
    authentication_context: AuthenticationContext | None
    resource: str | None
    actor: ActorClaim | None
    dpop_jkt: str | None


class MemoryAuthorizationCodeService(Generic[ClientT, UserT]):
    """Authorization codes, keyed by digest, in memory."""

    __slots__ = ("_clients", "_clock", "_codes", "_users", "lifetime")

    def __init__(
        self,
        *,
        client_service: ClientService[ClientT, UserT],
        user_service: UserService[UserT],
        lifetime: timedelta = timedelta(seconds=600),
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._clients = client_service
        self._users = user_service
        self._clock = clock
        self._codes: dict[str, _StoredCode] = {}
        check_duration("lifetime", lifetime)
        self.lifetime = lifetime
        """Seconds a code lives."""

    def _claim(self, code_hash: str) -> bool:
        return self._codes.pop(code_hash, None) is not None

    async def generate_code(self, client: ClientT, user: UserT, scope: Scope | None, /) -> str:
        """Return a random UUID."""
        return str(uuid.uuid4())

    async def expires_at(self, client: ClientT, user: UserT, scope: Scope | None, /) -> datetime:
        """Return now plus :attr:`lifetime`."""
        return self._clock.now() + self.lifetime

    async def get(self, code: str, /) -> AuthorizationCode[ClientT, UserT] | None:
        """Return the unclaimed code, or ``None`` (also when its client or user is gone)."""
        stored = self._codes.get(sha256_hash(code))
        if stored is None:
            return None
        client = await self._clients.get(stored.client_id)
        user = await self._users.get(stored.user_id)
        if client is None or user is None:
            return None
        return AuthorizationCode(
            code=Secret(code),
            expires_at=stored.expires_at,
            client=client,
            user=user,
            scope=stored.scope,
            redirect_uri=stored.redirect_uri,
            challenge=stored.challenge,
            challenge_method=stored.challenge_method,
            nonce=stored.nonce,
            authentication_context=stored.authentication_context,
            resource=stored.resource,
            actor=stored.actor,
            dpop_jkt=stored.dpop_jkt,
        )

    async def save(
        self, authorization_code: AuthorizationCode[ClientT, UserT], /
    ) -> AuthorizationCode[ClientT, UserT]:
        """Store the code by its digest and return it."""
        code_hash = sha256_hash(authorization_code.code.expose())
        self._codes[code_hash] = _StoredCode(
            expires_at=authorization_code.expires_at,
            client_id=authorization_code.client.id,
            user_id=authorization_code.user.id,
            scope=authorization_code.scope,
            redirect_uri=authorization_code.redirect_uri,
            challenge=authorization_code.challenge,
            challenge_method=authorization_code.challenge_method,
            nonce=authorization_code.nonce,
            authentication_context=authorization_code.authentication_context,
            resource=authorization_code.resource,
            actor=authorization_code.actor,
            dpop_jkt=authorization_code.dpop_jkt,
        )
        return authorization_code

    async def revoke(self, code: str, /) -> bool:
        """Claim the code; ``True`` only for the call that removed it."""
        return self._claim(sha256_hash(code))


@dataclass(slots=True, kw_only=True)
class _StoredDevice:
    device_code_hash: str
    user_code_hash: str
    expires_at: datetime
    client_id: str
    scope: Scope | None
    interval: timedelta
    authorized: bool
    user_id: str | None
    denied: bool
    last_polled: datetime | None


class MemoryDeviceAuthorizationService(Generic[ClientT, UserT]):
    """Device authorizations, keyed by the digests of both codes, in memory."""

    __slots__ = ("_by_device", "_by_user", "_clients", "_clock", "_users", "interval", "lifetime")

    def __init__(
        self,
        *,
        client_service: ClientService[ClientT, UserT],
        user_service: UserService[UserT],
        lifetime: timedelta = timedelta(seconds=1800),
        interval: timedelta = timedelta(seconds=5),
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._clients = client_service
        self._users = user_service
        self._clock = clock
        self._by_device: dict[str, _StoredDevice] = {}
        self._by_user: dict[str, _StoredDevice] = {}
        check_duration("lifetime", lifetime)
        self.lifetime = lifetime
        """How long a device authorization lives."""
        check_duration("interval", interval)
        self.interval = interval
        """The polling interval as a whole-second duration."""

    def _claim(self, device_code_hash: str) -> bool:
        stored = self._by_device.pop(device_code_hash, None)
        if stored is None:
            return False
        self._by_user.pop(stored.user_code_hash, None)
        return True

    async def generate_device_code(self, client: ClientT, scope: Scope | None, /) -> str:
        """Return a random UUID."""
        return str(uuid.uuid4())

    async def generate_user_code(self, client: ClientT, scope: Scope | None, /) -> str:
        """Return eight unambiguous characters as ``XXXX-XXXX``."""
        chars = [secrets.choice(_USER_CODE_ALPHABET) for _ in range(8)]
        return "".join(chars[:4]) + "-" + "".join(chars[4:])

    async def expires_at(self, client: ClientT, scope: Scope | None, /) -> datetime:
        """Return now plus :attr:`lifetime`."""
        return self._clock.now() + self.lifetime

    async def _hydrate(
        self, stored: _StoredDevice, device_code: str, user_code: str
    ) -> DeviceAuthorization[ClientT, UserT] | None:
        client = await self._clients.get(stored.client_id)
        if client is None:
            return None
        user = None if stored.user_id is None else await self._users.get(stored.user_id)
        if stored.user_id is not None and user is None:
            return None
        return DeviceAuthorization(
            device_code=Secret(device_code),
            user_code=Secret(user_code),
            expires_at=stored.expires_at,
            client=client,
            scope=stored.scope,
            interval=stored.interval,
            authorized=stored.authorized,
            user=user,
            denied=stored.denied,
            last_polled=stored.last_polled,
        )

    async def save(
        self, authorization: DeviceAuthorization[ClientT, UserT], /
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Store the authorization by both code digests and return it."""
        stored = _StoredDevice(
            device_code_hash=sha256_hash(authorization.device_code.expose()),
            user_code_hash=sha256_hash(authorization.user_code.expose()),
            expires_at=authorization.expires_at,
            client_id=authorization.client.id,
            scope=authorization.scope,
            interval=authorization.interval,
            authorized=authorization.authorized,
            user_id=None if authorization.user is None else authorization.user.id,
            denied=authorization.denied,
            last_polled=authorization.last_polled,
        )
        self._by_device[stored.device_code_hash] = stored
        self._by_user[stored.user_code_hash] = stored
        return authorization

    async def get_by_device_code(
        self, device_code: str, /
    ) -> DeviceAuthorization[ClientT, UserT] | None:
        """Return the authorization for ``device_code``, with an empty user code."""
        stored = self._by_device.get(sha256_hash(device_code))
        return None if stored is None else await self._hydrate(stored, device_code, "")

    async def get_by_user_code(
        self, user_code: str, /
    ) -> DeviceAuthorization[ClientT, UserT] | None:
        """Return the authorization for ``user_code``, with an empty device code."""
        stored = self._by_user.get(sha256_hash(user_code))
        return None if stored is None else await self._hydrate(stored, "", user_code)

    def _find(self, key: DeviceAuthorizationKey) -> _StoredDevice | None:
        if isinstance(key, DeviceCodeKey):
            return self._by_device.get(sha256_hash(key.device_code))
        return self._by_user.get(sha256_hash(key.user_code))

    async def _hydrate_for(
        self, stored: _StoredDevice, key: DeviceAuthorizationKey
    ) -> DeviceAuthorization[ClientT, UserT]:
        if isinstance(key, DeviceCodeKey):
            authorization = await self._hydrate(stored, key.device_code, "")
        else:
            authorization = await self._hydrate(stored, "", key.user_code)
        if authorization is None:
            raise LookupError("the device authorization's client or user is gone")
        return authorization

    def _find_pending(self, key: DeviceAuthorizationKey, method: str) -> _StoredDevice:
        stored = self._find(key)
        if stored is None:
            raise LookupError(f"{method}: device authorization not found")
        if stored.authorized or stored.denied:
            raise ValueError(f"{method}: device authorization already decided")
        if is_past(stored.expires_at, self._clock.now()):
            raise ValueError(f"{method}: device authorization expired")
        return stored

    async def approve(
        self, key: DeviceAuthorizationKey, user: UserT, scope: Scope | None = None, /
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Approve a pending authorization for ``user``, narrowing its scope when given."""
        stored = self._find_pending(key, "approve")
        stored.authorized = True
        stored.user_id = user.id
        if scope is not None:
            stored.scope = scope
        return await self._hydrate_for(stored, key)

    async def deny(self, key: DeviceAuthorizationKey, /) -> DeviceAuthorization[ClientT, UserT]:
        """Deny a pending authorization."""
        stored = self._find_pending(key, "deny")
        stored.denied = True
        return await self._hydrate_for(stored, key)

    async def update_last_polled(
        self, key: DeviceAuthorizationKey, interval: timedelta, /
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Record a poll now and the interval the device must keep."""
        stored = self._find(key)
        if stored is None:
            raise LookupError("update_last_polled: device authorization not found")
        check_duration("interval", interval)
        stored.last_polled = self._clock.now()
        stored.interval = interval
        return await self._hydrate_for(stored, key)

    async def revoke(self, key: DeviceAuthorizationKey, /) -> bool:
        """Remove the authorization by both codes."""
        stored = self._find(key)
        if stored is None:
            return False
        return self._claim(stored.device_code_hash)


class MemoryTokenStore(Generic[ClientT, UserT]):
    """Access and refresh tokens, keyed by digest, in memory.

    It implements every token store protocol: code exchange (with an
    ``authorization_code_service``), device-code exchange (with a
    ``device_authorization_service``), rotation and family revocation.
    """

    __slots__ = (
        "_by_access",
        "_by_code",
        "_by_refresh",
        "_clients",
        "_clock",
        "_codes",
        "_devices",
        "_revoked",
        "_revoked_families",
        "_users",
    )

    def __init__(
        self,
        *,
        client_service: ClientService[ClientT, UserT],
        user_service: UserService[UserT],
        authorization_code_service: MemoryAuthorizationCodeService[ClientT, UserT] | None = None,
        device_authorization_service: MemoryDeviceAuthorizationService[ClientT, UserT]
        | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._clients = client_service
        self._users = user_service
        self._codes = authorization_code_service
        self._devices = device_authorization_service
        self._clock = clock
        self._by_access: dict[str, _StoredToken] = {}
        self._by_refresh: dict[str, _StoredToken] = {}
        self._by_code: dict[str, _CodeBucket] = {}
        self._revoked: dict[str, _StoredToken] = {}
        self._revoked_families: set[str] = set()

    async def exchange_code(
        self,
        code: str,
        authorization_code: AuthorizationCode[ClientT, UserT],
        token: Token[ClientT, UserT],
        /,
    ) -> CodeExchange[Token[ClientT, UserT]]:
        """Claim ``code`` from the code service and store ``token`` in one step."""
        if self._codes is None:
            raise ServerError("MemoryTokenStore needs authorization_code_service to exchange codes")
        stored = self._prepare(replace(token, code=Secret(code)))
        if not self._codes._claim(sha256_hash(code)):  # pyright: ignore[reportPrivateUsage]
            return CodeClaimed()
        self._store(stored)
        return CodeExchanged(token)

    async def exchange_device_code(
        self,
        device_code: str,
        authorization: DeviceAuthorization[ClientT, UserT],
        token: Token[ClientT, UserT],
        /,
    ) -> CodeExchange[Token[ClientT, UserT]]:
        """Claim the device authorization and store ``token`` in one step."""
        if self._devices is None:
            raise ServerError(
                "MemoryTokenStore needs device_authorization_service to exchange device codes"
            )
        stored = self._prepare(token)
        if not self._devices._claim(sha256_hash(device_code)):  # pyright: ignore[reportPrivateUsage]
            return CodeClaimed()
        self._store(stored)
        return CodeExchanged(token)

    async def _hydrate(
        self, stored: _StoredToken, access_token: str, refresh_token: str | None = None
    ) -> Token[ClientT, UserT] | None:
        client = await self._clients.get(stored.client_id)
        if client is None:
            return None
        user = None if stored.user_id is None else await self._users.get(stored.user_id)
        if stored.user_id is not None and user is None:
            return None
        if stored.refresh_token_hash is not None:
            return RefreshToken(
                access_token=Secret(access_token),
                access_token_expires_at=stored.access_token_expires_at,
                client=client,
                user=user,
                scope=stored.scope,
                resource=stored.resource,
                actor=stored.actor,
                exchanged_from=stored.exchanged_from,
                confirmation=stored.confirmation,
                authentication_context=stored.authentication_context,
                refresh_token=Secret(refresh_token or ""),
                refresh_token_expires_at=stored.refresh_token_expires_at,
                family_id=stored.family_id,
                family_created_at=stored.family_created_at,
                refresh_scope=stored.refresh_scope,
                rotated_at=stored.rotated_at,
            )
        return Token(
            access_token=Secret(access_token),
            access_token_expires_at=stored.access_token_expires_at,
            client=client,
            user=user,
            scope=stored.scope,
            resource=stored.resource,
            actor=stored.actor,
            exchanged_from=stored.exchanged_from,
            confirmation=stored.confirmation,
            authentication_context=stored.authentication_context,
        )

    async def _hydrate_refresh(
        self, stored: _StoredToken, refresh_token: str
    ) -> RefreshToken[ClientT, UserT] | None:
        token = await self._hydrate(stored, "", refresh_token)
        return token if isinstance(token, RefreshToken) else None

    def _exchanged_from_live(self, stored: _StoredToken) -> bool:
        parent = stored.exchanged_from
        seen: set[str] = set()
        while parent is not None and parent not in seen:
            seen.add(parent)
            ancestor = self._by_access.get(parent)
            if ancestor is None:
                return False
            parent = ancestor.exchanged_from
        return True

    async def get_token(self, access_token: str, /) -> Token[ClientT, UserT] | None:
        """Return the live token for ``access_token``, or ``None``."""
        stored = self._by_access.get(sha256_hash(access_token))
        if stored is None:
            return None
        if not self._exchanged_from_live(stored):
            self._by_access.pop(stored.access_token_hash, None)
            return None
        return await self._hydrate(stored, access_token)

    async def get_refresh_token(self, refresh_token: str, /) -> RefreshToken[ClientT, UserT] | None:
        """Return the live token for ``refresh_token``, with an empty access token."""
        stored = self._by_refresh.get(sha256_hash(refresh_token))
        return None if stored is None else await self._hydrate_refresh(stored, refresh_token)

    async def save(self, token: Token[ClientT, UserT], /) -> Token[ClientT, UserT]:
        """Store an access token without a refresh token."""
        if isinstance(token, RefreshToken):
            raise TypeError("save takes no refresh token; use save_refresh_token")
        self._store(self._prepare(token))
        return token

    async def save_refresh_token(
        self, token: RefreshToken[ClientT, UserT], /
    ) -> RefreshToken[ClientT, UserT]:
        """Store an access token with its refresh token."""
        self._store(self._prepare(token))
        return token

    def _prepare(self, token: Token[ClientT, UserT]) -> _StoredToken:
        stored = _StoredToken(
            access_token_hash=sha256_hash(token.access_token.expose()),
            access_token_expires_at=token.access_token_expires_at,
            client_id=token.client.id,
            user_id=None if token.user is None else token.user.id,
            scope=token.scope,
            resource=token.resource,
            actor=token.actor,
            exchanged_from=token.exchanged_from,
            confirmation=token.confirmation,
            authentication_context=token.authentication_context,
            code_hash=None if token.code is None else sha256_hash(token.code.expose()),
            code_verifier_hash=token.code_verifier_hash or None,
        )
        if isinstance(token, RefreshToken):
            stored.refresh_token_hash = sha256_hash(token.refresh_token.expose())
            stored.refresh_token_expires_at = token.refresh_token_expires_at
            stored.family_id = token.family_id
            stored.family_created_at = token.family_created_at
            stored.refresh_scope = token.refresh_scope
        return stored

    def _store(self, stored: _StoredToken) -> None:
        if stored.code_hash is not None:
            bucket = self._by_code.get(stored.code_hash)
            if bucket is None:
                bucket = _CodeBucket(
                    client_id=stored.client_id, code_verifier_hash=stored.code_verifier_hash
                )
                self._by_code[stored.code_hash] = bucket
            bucket.access_token_hashes.add(stored.access_token_hash)
            if stored.family_id:
                bucket.family_ids.add(stored.family_id)
        if stored.refresh_token_hash is not None:
            if stored.family_id and stored.family_id in self._revoked_families:
                self._revoked[stored.refresh_token_hash] = stored
                return
            self._by_refresh[stored.refresh_token_hash] = stored
        self._by_access[stored.access_token_hash] = stored

    async def revoke(self, value: str, token_type: TokenTypeHint, /) -> bool:
        """Remove the token ``value`` belongs to; ``True`` only for the call that did."""
        digest = sha256_hash(value)
        index = self._by_refresh if token_type == TokenTypeHint.REFRESH_TOKEN else self._by_access
        stored = index.get(digest)
        if stored is None:
            return False
        self._by_access.pop(stored.access_token_hash, None)
        if stored.refresh_token_hash is not None:
            self._revoked[stored.refresh_token_hash] = stored
            self._by_refresh.pop(stored.refresh_token_hash, None)
        return True

    async def rotate(
        self, current: RefreshToken[ClientT, UserT], successor: RefreshToken[ClientT, UserT], /
    ) -> RefreshToken[ClientT, UserT] | None:
        """Tombstone ``current`` and store ``successor`` in one step, or neither."""
        current_hash = sha256_hash(current.refresh_token.expose())
        prepared = self._prepare(successor)
        stored = self._by_refresh.get(current_hash)
        if stored is None or any(
            family and family in self._revoked_families
            for family in (stored.family_id, prepared.family_id)
        ):
            return None
        stored.rotated_at = self._clock.now()
        self._by_access.pop(stored.access_token_hash, None)
        del self._by_refresh[current_hash]
        self._revoked[current_hash] = stored
        self._store(prepared)
        return successor

    async def has_live_refresh_token(self, family_id: str, /) -> bool:
        """Whether the family has a refresh token that is neither revoked nor expired."""
        now = self._clock.now()
        return any(
            stored.family_id == family_id
            and (
                stored.refresh_token_expires_at is None
                or not is_past(stored.refresh_token_expires_at, now)
            )
            for stored in self._by_refresh.values()
        )

    async def is_within_replay_grace(
        self, tombstone: RefreshToken[ClientT, UserT], grace_seconds: float, /
    ) -> bool:
        """Whether the tombstone was rotated out within ``grace_seconds`` on this store's clock."""
        stored = self._revoked.get(sha256_hash(tombstone.refresh_token.expose()))
        if stored is None or stored.rotated_at is None:
            return False
        return self._clock.now() - stored.rotated_at <= timedelta(seconds=grace_seconds)

    async def get_revoked_refresh_token(
        self, refresh_token: str, /
    ) -> RefreshToken[ClientT, UserT] | None:
        """Return the tombstone of a revoked or rotated-out refresh token."""
        stored = self._revoked.get(sha256_hash(refresh_token))
        return None if stored is None else await self._hydrate_refresh(stored, refresh_token)

    async def revoke_family(self, family_id: str, /) -> bool:
        """Revoke the family and keep it revoked."""
        return self._revoke_family(family_id)

    async def revoke_by_user(self, user_id: str, /) -> bool:
        """Revoke every token of the user, and keep their families revoked."""
        families = {
            stored.family_id
            for index in (self._by_refresh, self._by_access, self._revoked)
            for stored in index.values()
            if stored.user_id == user_id and stored.family_id
        }
        revoked = False
        for family_id in families:
            if self._revoke_family(family_id):
                revoked = True
        for digest, stored in list(self._by_refresh.items()):
            if stored.user_id == user_id:
                self._revoked[digest] = stored
                del self._by_refresh[digest]
                revoked = True
        for digest, stored in list(self._by_access.items()):
            if stored.user_id == user_id:
                del self._by_access[digest]
                revoked = True
        return revoked

    def _revoke_family(self, family_id: str) -> bool:
        self._revoked_families.add(family_id)
        revoked = False
        for digest, stored in list(self._by_refresh.items()):
            if stored.family_id == family_id:
                self._revoked[digest] = stored
                del self._by_refresh[digest]
                self._by_access.pop(stored.access_token_hash, None)
                revoked = True
        for digest, stored in list(self._by_access.items()):
            if stored.family_id == family_id:
                del self._by_access[digest]
                revoked = True
        return revoked

    async def revoke_code(
        self,
        code: str,
        client: ClientT | None = None,
        code_verifier_hash: str | None = None,
        /,
    ) -> bool:
        """Revoke the tokens issued with a replayed code and their families."""
        code_hash = sha256_hash(code)
        bucket = self._by_code.get(code_hash)
        if bucket is None or not bucket.access_token_hashes:
            return False
        if client is not None and client.id != bucket.client_id:
            return False
        if code_verifier_hash is not None and code_verifier_hash != bucket.code_verifier_hash:
            return False
        for family_id in bucket.family_ids:
            self._revoke_family(family_id)
        for access_token_hash in bucket.access_token_hashes:
            stored = self._by_access.pop(access_token_hash, None)
            if stored is not None and stored.refresh_token_hash is not None:
                self._by_refresh.pop(stored.refresh_token_hash, None)
        del self._by_code[code_hash]
        return True
