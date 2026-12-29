"""Session stores for the backend-for-frontend.

Two shapes are supported:

- **Stateful**: the cookie holds a random session id and the tokens live in a
  server-side store keyed by it (:class:`MemorySessionStore`, or your own
  database-backed :class:`SessionStore`). Revocation is instant, the cookie is
  tiny, and a leaked session id is useless outside your server; the store must
  be shared to scale across instances.
- **Stateless** (:class:`EncryptedCookieSessionStore`): the cookie value *is*
  the token bundle, sealed with AES-256-GCM under a server-held secret, so no
  server-side storage is needed. Revocation needs ``/revoke`` and a cleared
  cookie, the cookie grows with the tokens and must stay under about 4 KB, and
  key rotation needs care.

A raw "token in cookie" store is deliberately not shipped: a leaked log line
holding the cookie would yield a working bearer token. A leaked encrypted
cookie still works as a session cookie against the BFF until it expires.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import (
    Any,
    Final,
    NotRequired,
    Protocol,
    TypedDict,
    TypeGuard,
    TypeVar,
    cast,
    runtime_checkable,
)

from udibo.oauth2.bff._cookie_keys import (
    SESSION_COOKIE_KEY_INFO,
    check_key_context,
    derive_cookie_key,
    secret_list,
)
from udibo.oauth2.bff._wire import parse_epoch_ms, session_from_json, session_to_json
from udibo.oauth2.client.base import UserInfoClaims
from udibo.oauth2.client.storage import (
    StoredTokenBundle,
    TokenBundle,
    restore_token_bundle,
    stored_token_bundle,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, epoch_milliseconds
from udibo.oauth2.crypto import seal_json, unseal_json
from udibo.oauth2.errors import InvalidGrantError
from udibo.oauth2.secret import Secret, is_secret_placeholder, same_secret

__all__ = [
    "DEFAULT_SESSION_MAX_AGE",
    "BackchannelLogoutStore",
    "BoundedSessionStore",
    "EncryptedCookieSessionStore",
    "MemorySessionStore",
    "RefreshLease",
    "RefreshLockStore",
    "SessionData",
    "SessionStore",
    "StoredSessionData",
    "restore_session_data",
    "session_store_max_age",
    "stored_session_data",
    "supports_backchannel_logout",
    "supports_refresh_lock",
]

_T = TypeVar("_T")

DEFAULT_SESSION_MAX_AGE: Final = timedelta(days=14)
"""Default session lifetime, shared by :class:`EncryptedCookieSessionStore` and the BFF.

A BFF built with neither configured has a cookie and a server-side session
that expire together. Long enough that an app used weekly never nags, short
enough that a credential left on an unattended phone dies on its own.
"""

_MAX_TIMER: Final = timedelta(milliseconds=2**31 - 1)


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class SessionData:
    """The data a BFF keeps per session.

    Attributes:
        tokens: The current token bundle.
        created_at: When the session was created.
        updated_at: When the session was last updated.
        refresh_token: The refresh token, if one was issued.
        user: Cached user claims the session route answers with, without
            exposing tokens to the browser: the ID token's claims at callback
            time, as the BFF's ``resolve_user`` replaces them when set.
        sid: The OP session id (the ID token's ``sid``), when present.
            Back-channel logout targets a session by it, falling back to the
            OP subject when the logout token carries no ``sid`` or the
            session recorded none.
        sub: The OP subject (the ID token's ``sub``), kept apart from
            ``user``, which ``resolve_user`` may replace with the
            application's own id. Back-channel logout matches on it; a session
            stored before it existed falls back to ``user["sub"]``.
        iss: The OP issuer (the ID token's ``iss``). With ``sub``, what a
            refreshed ID token is checked against when the session no longer
            holds the ID token it signed in with.

    """

    tokens: TokenBundle
    created_at: datetime
    updated_at: datetime
    refresh_token: Secret | None = None
    user: UserInfoClaims | None = field(default=None, hash=False, repr=False)
    sid: Secret | None = None
    sub: str | None = None
    iss: str | None = None

    def __post_init__(self) -> None:
        """Check the OP session id and require times with a UTC offset.

        Raises:
            TypeError: When ``sid`` is set without a ``Secret``.
            ValueError: When ``created_at`` or ``updated_at`` is naive.

        """
        sid = cast("object", self.sid)
        if sid is not None and not isinstance(sid, Secret):
            raise TypeError("SessionData.sid must be a Secret")
        if self.created_at.utcoffset() is None or self.updated_at.utcoffset() is None:
            raise ValueError("SessionData times must be timezone-aware")


class SessionStore(Protocol):
    """Where a BFF keeps its sessions.

    A store may be stateful (the cookie holds a session id and the data lives
    on the server) or stateless (the cookie holds the sealed data itself).
    ``create`` and ``update`` answer the cookie value to set; ``read`` answers
    the session for a cookie value, or ``None`` when it matches no live
    session.
    """

    async def create(self, data: SessionData, /) -> str:
        """Create a session and return the cookie value to set."""
        ...

    async def read(self, cookie_value: str, /) -> SessionData | None:
        """Return the session's data, or ``None`` when it is missing or invalid."""
        ...

    async def update(self, cookie_value: str, data: SessionData, /) -> str:
        """Replace a session's data and return the cookie value to set.

        A stateful store answers the same value; a stateless one a new value
        on every update. A stateful store must refuse a missing, expired or
        revoked session atomically with
        :class:`~udibo.oauth2.InvalidGrantError`: updating never creates or
        restores a session.
        """
        ...

    async def destroy(self, cookie_value: str, /) -> None:
        """Destroy the session ``cookie_value`` identifies."""
        ...


@runtime_checkable
class BackchannelLogoutStore(Protocol):
    """Optional :class:`SessionStore` capability: destroy sessions for a back-channel logout.

    Stateful stores can implement it. A stateless store cannot enumerate its
    sessions, so it leaves it out and the BFF's back-channel route stays off.
    """

    async def destroy_by_logout(self, *, sub: str | None = None, sid: str | None = None) -> int:
        """Destroy every session a validated logout token targets and return how many.

        The sessions :func:`matches_logout` names: with ``sid``, the sessions
        with that OP session id and the sessions of ``sub`` that recorded no
        ``sid``; otherwise every session for ``sub``. ``sub`` is the OP
        subject (:attr:`SessionData.sub`), not the user ``resolve_user``
        returned. Back a persistent store with an index on both.
        """
        ...


def matches_logout(data: SessionData, /, *, sub: str | None = None, sid: str | None = None) -> bool:
    """Whether a validated logout token's ``sub`` and ``sid`` name a session.

    Its OP session id equals ``sid``, or, when there is no ``sid`` or the
    session recorded none, its OP subject equals ``sub``. The OP subject is
    :attr:`SessionData.sub`, falling back to ``user["sub"]`` for a session
    stored before that field existed. A :class:`BackchannelLogoutStore` that
    filters in its own query applies the same rule.
    """
    if sid is not None:
        if not sid or is_secret_placeholder(sid):
            return False
        if data.sid is not None:
            return data.sid.equals(sid)
    if sub is None:
        return False
    subject = data.sub
    if subject is None and data.user is not None:
        user_sub = data.user.get("sub")
        subject = user_sub if isinstance(user_sub, str) else None
    return subject == sub


def supports_backchannel_logout(store: object, /) -> TypeGuard[BackchannelLogoutStore]:
    """Whether ``store`` implements :class:`BackchannelLogoutStore`."""
    return callable(getattr(store, "destroy_by_logout", None))


class RefreshLease(Protocol):
    """The fence a :class:`RefreshLockStore` passes to the refresh it runs.

    Its ``update`` and ``destroy`` take effect only while that call still
    holds the lock. Once another call has taken the lock, the lease is never
    current again.
    """

    async def update(self, data: SessionData, /) -> str:
        """Write the locked session as one atomic step that checks the lease is current.

        Raises:
            InvalidGrantError: When the lease is no longer current, or the
                session is missing, expired or revoked. It never creates or
                restores a session.

        """
        ...

    async def destroy(self, refresh_token: Secret, /) -> bool:
        """Destroy the locked session while the lease is current and it stores ``refresh_token``.

        The BFF calls it after the authorization server refuses that refresh
        token. Returns whether it destroyed the session.
        """
        ...


@runtime_checkable
class RefreshLockStore(Protocol):
    """Optional :class:`SessionStore` capability: one token refresh at a time per session.

    Without it, a BFF shares a refresh only between requests on the same
    instance. Two instances that refresh one session at once both present its
    refresh token: against a server that rotates refresh tokens, the loser's
    exchange fails or trips reuse detection, and the user is signed out. With
    it, the BFF re-reads the session while it holds the lock and uses a peer's
    fresh tokens instead. Implement it on any store more than one instance
    shares.

    - The lock is keyed by the cookie value, so only a store whose ``update``
      answers the value it was given can implement it.
    - The lock must not block the store's own ``read``, ``update`` or ``destroy``.
    - Release it when ``refresh`` settles, including when it raises.
    - The lock covers the token request too. If it expires when its holder
      dies, expire it well after a refresh can take, or renew it while
      ``refresh`` runs.
    - Raise when the lock cannot be taken within a bound you choose; the BFF
      then answers ``502`` and keeps the session.

    Keep the lock beside the session record, so the lease's conditional write
    is one compare-and-set on that record, and never hold a database
    transaction open across ``refresh``.
    """

    async def with_refresh_lock(
        self, cookie_value: str, refresh: Callable[[RefreshLease], Awaitable[_T]], /
    ) -> _T:
        """Run ``refresh`` while no other call for ``cookie_value``, on any instance, runs."""
        ...


def supports_refresh_lock(store: object, /) -> TypeGuard[RefreshLockStore]:
    """Whether ``store`` implements :class:`RefreshLockStore`."""
    return callable(getattr(store, "with_refresh_lock", None))


@runtime_checkable
class BoundedSessionStore(Protocol):
    """Optional :class:`SessionStore` capability: the store says its maximum session age.

    The BFF reads it to refuse a session cookie that would die before the
    sessions the store keeps serving.
    """

    @property
    def max_age(self) -> timedelta:
        """The age past which the store stops honoring a session."""
        ...


def session_store_max_age(store: object, /) -> timedelta | None:
    """Return the maximum session age ``store`` enforces, or ``None`` when it says none."""
    max_age = getattr(store, "max_age", None)
    return max_age if isinstance(max_age, timedelta) else None


def _timer(name: str, value: timedelta | None) -> timedelta | None:
    if value is None:
        return None
    if not isinstance(value, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
        raise TypeError(f"{name} must be a timedelta")
    if not timedelta(0) < value <= _MAX_TIMER:
        raise ValueError(
            f"{name} must be positive and at most 2147483647 milliseconds, got {value}. "
            "Leave it unset for no limit."
        )
    return value


@dataclass(slots=True, eq=False)
class _Lease:
    expires_at: datetime | None


class _MemoryRefreshLease:
    __slots__ = ("_cookie_value", "_lease", "_store")

    def __init__(self, store: MemorySessionStore, cookie_value: str, lease: _Lease) -> None:
        self._store = store
        self._cookie_value = cookie_value
        self._lease = lease

    async def update(self, data: SessionData, /) -> str:
        if not self._store._holds(self._cookie_value, self._lease):  # pyright: ignore[reportPrivateUsage]
            raise InvalidGrantError("the session's refresh lock was lost")
        return await self._store.update(self._cookie_value, data)

    async def destroy(self, refresh_token: Secret, /) -> bool:
        return self._store._destroy_if(self._cookie_value, self._lease, refresh_token)  # pyright: ignore[reportPrivateUsage]


class MemorySessionStore:
    """A stateful session store in memory.

    Sessions are lost when the process restarts: for one process, tests and
    development. Use a persistent store in production.
    """

    __slots__ = ("_clock", "_lease_duration", "_leases", "_lock_wait", "_sessions", "_waiters")

    def __init__(
        self,
        *,
        refresh_lease: timedelta | None = None,
        refresh_lock_wait: timedelta | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create an empty store.

        Args:
            refresh_lease: How long a ``with_refresh_lock`` call holds the lock
                without renewing it. The store renews it every third of this
                while the refresh runs; a lease that still lapses is lost at
                once, and its ``update`` and ``destroy`` are refused. ``None``,
                the default, never expires, which is right for one process.
            refresh_lock_wait: How long ``with_refresh_lock`` waits for a lock
                another call holds before it raises :class:`TimeoutError`.
                ``None``, the default, waits until it is released or expires.
            clock: The clock leases are measured on.

        Raises:
            ValueError: When a duration is not positive or passes 2^31 - 1
                milliseconds.

        """
        self._lease_duration = _timer("refresh_lease", refresh_lease)
        self._lock_wait = _timer("refresh_lock_wait", refresh_lock_wait)
        self._clock = clock
        self._sessions: dict[str, SessionData] = {}
        self._leases: dict[str, _Lease] = {}
        self._waiters: dict[str, set[asyncio.Event]] = {}

    async def create(self, data: SessionData, /) -> str:
        """Store the session under a fresh random id and return the id."""
        session_id = str(uuid.uuid4())
        self._sessions[session_id] = data
        return session_id

    async def read(self, cookie_value: str, /) -> SessionData | None:
        """Return the session with this id, or ``None``."""
        return self._sessions.get(cookie_value)

    async def update(self, cookie_value: str, data: SessionData, /) -> str:
        """Replace the session's data in place; the id is unchanged.

        Raises:
            InvalidGrantError: When no session has this id.

        """
        if cookie_value not in self._sessions:
            raise InvalidGrantError("session is no longer active")
        self._sessions[cookie_value] = data
        return cookie_value

    async def destroy(self, cookie_value: str, /) -> None:
        """Remove the session with this id."""
        self._sessions.pop(cookie_value, None)

    async def with_refresh_lock(
        self, cookie_value: str, refresh: Callable[[RefreshLease], Awaitable[_T]], /
    ) -> _T:
        """Run ``refresh`` once no other call holds the session's lock.

        Calls for other sessions run alongside. ``refresh`` gets a
        :class:`RefreshLease` that writes and destroys the session only while
        this call holds the lock.

        Raises:
            TimeoutError: When the lock stays held past ``refresh_lock_wait``.

        """
        lease = await self._acquire(cookie_value)
        renewal = (
            asyncio.ensure_future(self._renew(cookie_value, lease, self._lease_duration))
            if self._lease_duration is not None
            else None
        )
        try:
            return await refresh(_MemoryRefreshLease(self, cookie_value, lease))
        finally:
            if renewal is not None:
                renewal.cancel()
            if self._leases.get(cookie_value) is lease:
                del self._leases[cookie_value]
            for event in self._waiters.get(cookie_value, ()):
                event.set()

    async def _renew(self, cookie_value: str, lease: _Lease, duration: timedelta) -> None:
        while True:
            await asyncio.sleep(duration.total_seconds() / 3)
            if not self._holds(cookie_value, lease):
                return
            lease.expires_at = self._clock.now() + duration

    async def _acquire(self, cookie_value: str) -> _Lease:
        start = self._clock.now()
        deadline = None if self._lock_wait is None else start + self._lock_wait
        while True:
            now = self._clock.now()
            held = self._leases.get(cookie_value)
            if held is None or (held.expires_at is not None and held.expires_at <= now):
                lease = _Lease(None if self._lease_duration is None else now + self._lease_duration)
                self._leases[cookie_value] = lease
                return lease
            if deadline is not None and now >= deadline:
                raise TimeoutError("timed out waiting for the session's refresh lock")
            ends = [moment for moment in (held.expires_at, deadline) if moment is not None]
            await self._lock_change(cookie_value, min(ends) - now if ends else None)

    async def _lock_change(self, cookie_value: str, wait: timedelta | None) -> None:
        event = asyncio.Event()
        waiters = self._waiters.setdefault(cookie_value, set())
        waiters.add(event)
        try:
            async with asyncio.timeout(None if wait is None else wait.total_seconds()):
                await event.wait()
        except TimeoutError:
            pass
        finally:
            waiters.discard(event)
            if not waiters and self._waiters.get(cookie_value) is waiters:
                del self._waiters[cookie_value]

    def _holds(self, cookie_value: str, lease: _Lease) -> bool:
        return self._leases.get(cookie_value) is lease and (
            lease.expires_at is None or lease.expires_at > self._clock.now()
        )

    def _destroy_if(self, cookie_value: str, lease: _Lease, refresh_token: Secret) -> bool:
        session = self._sessions.get(cookie_value)
        if (
            session is None
            or not same_secret(session.refresh_token, refresh_token)
            or not self._holds(cookie_value, lease)
        ):
            return False
        del self._sessions[cookie_value]
        return True

    async def destroy_by_logout(self, *, sub: str | None = None, sid: str | None = None) -> int:
        """Destroy the sessions a validated logout token targets and return how many.

        See :func:`matches_logout`.
        """
        doomed = [
            session_id
            for session_id, data in self._sessions.items()
            if matches_logout(data, sub=sub, sid=sid)
        ]
        for session_id in doomed:
            del self._sessions[session_id]
        return len(doomed)

    def __repr__(self) -> str:
        return f"MemorySessionStore(sessions={len(self._sessions)})"


class StoredSessionData(TypedDict):
    """A :class:`SessionData` as JSON-ready values, for a durable store.

    Secrets are exposed and times are ISO 8601.
    """

    tokens: StoredTokenBundle
    """The session's token bundle."""
    created_at: str
    """When the session was created, ISO 8601."""
    updated_at: str
    """When the session was last written, ISO 8601."""
    refresh_token: NotRequired[str]
    """The refresh token, exposed; absent when the provider issued none."""
    user: NotRequired[UserInfoClaims]
    """The user's claims, when the session has them."""
    sid: NotRequired[str]
    """The provider session id (``sid``) from the ID token, matched by back-channel logout."""
    sub: NotRequired[str]
    """The ID token's subject, matched by back-channel logout even when ``user`` was replaced."""
    iss: NotRequired[str]
    """The ID token's issuer, which a refreshed ID token must repeat."""


def stored_session_data(data: SessionData) -> StoredSessionData:
    """Return ``data`` as values a durable store can write, its secrets exposed."""
    stored: StoredSessionData = {
        "tokens": stored_token_bundle(data.tokens),
        "created_at": data.created_at.isoformat(),
        "updated_at": data.updated_at.isoformat(),
    }
    if data.refresh_token is not None:
        stored["refresh_token"] = data.refresh_token.expose()
    if data.user is not None:
        stored["user"] = data.user
    if data.sid is not None:
        stored["sid"] = data.sid.expose()
    if data.sub is not None:
        stored["sub"] = data.sub
    if data.iss is not None:
        stored["iss"] = data.iss
    return stored


def _stored_time(data: Mapping[str, object], key: str) -> datetime:
    value = data.get(key)
    if not isinstance(value, str):
        raise ValueError(f"stored session {key} is not a string")
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError(f"stored session {key} is not ISO 8601") from None
    if moment.utcoffset() is None:
        raise ValueError(f"stored session {key} has no UTC offset")
    return moment


def _stored_text(data: Mapping[str, object], key: str) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"stored session {key} is not a string")
    return value


def restore_session_data(stored: StoredSessionData) -> SessionData:
    """Rebuild a session :func:`stored_session_data` produced.

    Raises:
        ValueError: When a field is missing or has the wrong type, or a secret
            holds the placeholder a session written without
            :func:`stored_session_data` holds.

    """
    raw = cast("object", stored)
    if not isinstance(raw, Mapping):
        raise ValueError("stored session is not an object")
    data = cast("Mapping[str, object]", raw)
    user = data.get("user")
    if user is not None and not isinstance(user, dict):
        raise ValueError("stored session user is not an object")
    refresh_token = _stored_text(data, "refresh_token")
    sid = _stored_text(data, "sid")
    try:
        return SessionData(
            tokens=restore_token_bundle(cast("StoredTokenBundle", data.get("tokens"))),
            created_at=_stored_time(data, "created_at"),
            updated_at=_stored_time(data, "updated_at"),
            refresh_token=None if refresh_token is None else Secret(refresh_token),
            user=cast("dict[str, Any] | None", user),
            sid=None if sid is None else Secret(sid),
            sub=_stored_text(data, "sub"),
            iss=_stored_text(data, "iss"),
        )
    except TypeError as error:
        raise ValueError(f"stored session holds a placeholder: {error}") from None


_MAX_SEALED_SESSION_WITH_ID_TOKEN: Final = 3800


class EncryptedCookieSessionStore:
    """A stateless session store: the cookie value is the sealed session.

    - Give each secret at least 256 bits of entropy; a weak secret defeats
      the cookie's confidentiality.
    - The key is derived with HKDF-SHA-256 under this store's own label, so a
      cookie another store sealed under the same secret does not open here.
    - Never share a secret across apps or deployments, and set
      ``key_context`` to the app's client id or origin: with one secret and no
      context, a session cookie copied from one app opens in the other.
    - ``read`` accepts only what ``create`` sealed: a malformed, tampered,
      foreign or wrongly shaped cookie reads as ``None``.
    - ``destroy`` does nothing on the server. The cookie must be cleared and
      the refresh token revoked; ``max_age`` bounds how long a captured cookie
      stays useful. Choose a stateful store for real server-side revocation.

    The whole session has to fit in one cookie, which browsers only have to
    keep up to 4096 bytes. The ID token is kept while the cookie value stays
    within 3,800 characters. Past that, such as with an ID token signed with
    ML-DSA, the session keeps its claims, ``sub`` and ``iss`` but not the ID
    token, so it still fits; sign-out then sends no ``id_token_hint``, and a
    refreshed ID token is checked against the kept ``sub`` and ``iss``. An
    access token signed with ML-DSA does not fit: issue such a client opaque
    access tokens, or use a stateful store.

    Cookies interoperate with the TypeScript and Rust packages' stores given
    the same secret and key context.
    """

    __slots__ = ("_clock", "_keys", "_max_age")

    def __init__(
        self,
        *,
        secret: str | bytes | Sequence[str | bytes],
        key_context: str | None = None,
        max_age: timedelta = DEFAULT_SESSION_MAX_AGE,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create a store and derive its keys.

        Args:
            secret: The server-held secret, or an ordered rotation list. The
                first is current and seals every cookie; ``read`` tries each in
                turn, so a cookie sealed under a still-listed older secret keeps
                opening. Rotate by deploying ``[new, old]`` and drop ``old``
                once ``max_age`` has passed.
            key_context: A value unique to this app or deployment, such as its
                client id or origin, bound into every key. Recommended. Setting,
                changing or removing it signs out every session sealed before.
            max_age: How long after it was sealed a cookie stops opening. There
                is no unbounded setting: a cookie nobody can revoke must expire
                on its own. ``update`` seals a fresh stamp, so for a session the
                BFF keeps refreshing this is an inactivity window.
            clock: The clock cookie ages are measured on.

        Raises:
            TypeError: When a secret is neither str nor bytes.
            ValueError: When the secret list is empty, a secret is shorter
                than 16 bytes, ``key_context`` is empty, ill-formed or too
                long, or ``max_age`` is not positive.

        """
        secrets = secret_list(secret)
        check_key_context(key_context, SESSION_COOKIE_KEY_INFO)
        if not isinstance(max_age, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError("max_age must be a timedelta")
        if max_age <= timedelta(0):
            raise ValueError(
                f"max_age must be positive, got {max_age}. A cookie nobody can revoke "
                "has to expire on its own; pass a larger value for a longer window."
            )
        self._keys = tuple(
            derive_cookie_key(entry, SESSION_COOKIE_KEY_INFO, key_context) for entry in secrets
        )
        self._max_age = max_age
        self._clock = clock

    @property
    def max_age(self) -> timedelta:
        """How long after it was sealed a cookie stops opening."""
        return self._max_age

    async def create(self, data: SessionData, /) -> str:
        """Seal the session into the cookie value under the current secret.

        An ID token that would take the value past 3,800 characters is left
        out; the session keeps its claims.
        """
        issued_at = epoch_milliseconds(self._clock.now())
        sealed = seal_json(self._keys[0], {"issuedAt": issued_at, "data": session_to_json(data)})
        if data.tokens.id_token is None or len(sealed) <= _MAX_SEALED_SESSION_WITH_ID_TOKEN:
            return sealed
        kept = replace(data, tokens=replace(data.tokens, id_token=None))
        return seal_json(self._keys[0], {"issuedAt": issued_at, "data": session_to_json(kept)})

    async def read(self, cookie_value: str, /) -> SessionData | None:
        """Open the cookie value, trying each secret in turn.

        Returns ``None`` when it is tampered with, malformed, sealed under an
        unknown secret, another key context or by another store, not in the
        shape ``create`` seals, or sealed longer ago than ``max_age``.
        """
        for key in self._keys:
            unsealed = unseal_json(key, cookie_value)
            if unsealed is None:
                continue
            if not isinstance(unsealed, dict):
                return None
            envelope = cast("dict[str, object]", unsealed)
            data = envelope.get("data")
            if not isinstance(data, dict):
                return None
            data = cast("dict[str, object]", data)
            issued_at = parse_epoch_ms(envelope.get("issuedAt"))
            if issued_at is None:
                return None
            age_ms = epoch_milliseconds(self._clock.now()) - epoch_milliseconds(issued_at)
            if age_ms > self._max_age // timedelta(milliseconds=1):
                return None
            return session_from_json(data)
        return None

    async def update(self, cookie_value: str, data: SessionData, /) -> str:
        """Seal the data into a fresh cookie value under the current secret."""
        del cookie_value
        return await self.create(data)

    async def destroy(self, cookie_value: str, /) -> None:
        """Do nothing: the server has nothing to destroy. The caller must clear the cookie."""
        del cookie_value

    def __repr__(self) -> str:
        return f"EncryptedCookieSessionStore(keys={len(self._keys)}, max_age={self._max_age!r})"
