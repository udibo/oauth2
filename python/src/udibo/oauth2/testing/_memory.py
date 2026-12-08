"""In-memory services for tests and examples.

They keep digests, not raw codes or tokens, and hold each claim and save in
one synchronous step, so concurrent tasks on one event loop see the atomicity
a database transaction gives. Nothing outlives the process.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Generic

from udibo.oauth2._crypto.password import PasswordCredential, PasswordHasher, Pbkdf2PasswordHasher
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, is_past
from udibo.oauth2.crypto import sha256_hash, timing_safe_equal_string
from udibo.oauth2.models import (
    ActorClaim,
    AuthenticationContext,
    AuthorizationCode,
    ClientT,
    DeviceAuthorization,
    User,
    UserT,
)
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret
from udibo.oauth2.server.services import (
    ClientService,
    DeviceAuthorizationKey,
    DeviceCodeKey,
    UserService,
)

__all__ = [
    "MemoryAuthorizationCodeService",
    "MemoryClientService",
    "MemoryDeviceAuthorizationService",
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
        credential = self._credentials.get(user.id)
        if credential is None:
            return None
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
class _StoredCode:
    code_hash: str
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


class MemoryAuthorizationCodeService(Generic[ClientT, UserT]):
    """Authorization codes, keyed by digest, in memory."""

    __slots__ = ("_clients", "_clock", "_codes", "_users", "lifetime")

    def __init__(
        self,
        *,
        client_service: ClientService[ClientT, UserT],
        user_service: UserService[UserT],
        lifetime: int = 600,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._clients = client_service
        self._users = user_service
        self._clock = clock
        self._codes: dict[str, _StoredCode] = {}
        self.lifetime = lifetime
        """Seconds a code lives."""

    def _claim(self, code_hash: str) -> bool:
        return self._codes.pop(code_hash, None) is not None

    async def generate_code(self, client: ClientT, user: UserT, scope: Scope | None, /) -> str:
        """Return a random UUID."""
        return str(uuid.uuid4())

    async def expires_at(self, client: ClientT, user: UserT, scope: Scope | None, /) -> datetime:
        """Return now plus :attr:`lifetime`."""
        return self._clock.now() + timedelta(seconds=self.lifetime)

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
        )

    async def save(
        self, authorization_code: AuthorizationCode[ClientT, UserT], /
    ) -> AuthorizationCode[ClientT, UserT]:
        """Store the code by its digest and return it."""
        code_hash = sha256_hash(authorization_code.code.expose())
        self._codes[code_hash] = _StoredCode(
            code_hash=code_hash,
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
    interval: int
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
        lifetime: int = 1800,
        interval: int = 5,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._clients = client_service
        self._users = user_service
        self._clock = clock
        self._by_device: dict[str, _StoredDevice] = {}
        self._by_user: dict[str, _StoredDevice] = {}
        self.lifetime = lifetime
        """Seconds a device authorization lives."""
        self.interval = interval
        """The polling interval in seconds."""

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
        return self._clock.now() + timedelta(seconds=self.lifetime)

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
        self, key: DeviceAuthorizationKey, interval: int, /
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Record a poll now and the interval the device must keep."""
        stored = self._find(key)
        if stored is None:
            raise LookupError("update_last_polled: device authorization not found")
        stored.last_polled = self._clock.now()
        stored.interval = interval
        return await self._hydrate_for(stored, key)

    async def revoke(self, key: DeviceAuthorizationKey, /) -> bool:
        """Remove the authorization by both codes."""
        stored = self._find(key)
        if stored is None:
            return False
        return self._claim(stored.device_code_hash)
