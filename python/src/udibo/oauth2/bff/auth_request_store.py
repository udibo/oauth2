"""Where the BFF keeps a pending sign-in between the login redirect and the callback."""

from __future__ import annotations

from datetime import timedelta
from typing import Final, Protocol, cast

from udibo.oauth2.bff._cookie_keys import (
    AUTH_REQUEST_COOKIE_KEY_INFO,
    check_key_context,
    derive_cookie_key,
)
from udibo.oauth2.bff._cookie_names import (
    CookieAttributes,
    delete_cookie,
    resolve_attributes,
    resolve_cookie_name,
    set_cookie,
)
from udibo.oauth2.bff._wire import record_from_json, record_to_json
from udibo.oauth2.bff.cookies import CookieJar, CookieOptions, SameSite
from udibo.oauth2.client.storage import (
    DEFAULT_AUTH_REQUEST_TTL,
    DEFAULT_MAX_AUTH_REQUESTS,
    AuthRequestRecord,
    AuthRequestStorage,
    MemoryAuthRequestStorage,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.crypto import SealKey, seal_json, unseal_json

__all__ = [
    "DEFAULT_MAX_PENDING",
    "AuthRequestStorageFactory",
    "EncryptedCookieAuthRequestStorage",
    "MemoryAuthRequestStorageFactory",
]

DEFAULT_MAX_PENDING: Final = 3
"""How many pending sign-ins the cookie carries by default."""

_BASE_NAME: Final = "oauth2_auth_request"
# RFC 6265 §6.1 only guarantees 4096 bytes per cookie, attributes included.
_MAX_COOKIE_NAME_VALUE_BYTES: Final = 3900
_CONSEQUENCE: Final = (
    "the pending request would be lost and every callback would fail with an unknown "
    "state parameter"
)


class AuthRequestStorageFactory(Protocol):
    """Resolves the :class:`~udibo.oauth2.client.AuthRequestStorage` for one request.

    The BFF takes a factory rather than a storage because a cookie-backed
    storage reads and writes through the request's :class:`CookieJar`. Use
    :class:`EncryptedCookieAuthRequestStorage` when requests can reach more
    than one instance, :class:`MemoryAuthRequestStorageFactory` for one
    process, or implement it over storage every instance shares.

    Which one you pick is a reliability decision, not a security one: the
    BFF also binds each ``state`` to the browser that started the sign-in, in
    a cookie of its own, whichever storage holds the record.
    """

    def for_request(self, cookies: CookieJar, /) -> AuthRequestStorage:
        """Return the storage bound to the request whose cookies are ``cookies``."""
        ...


class MemoryAuthRequestStorageFactory:
    """An in-process factory over one shared memory storage.

    Every request shares one :class:`~udibo.oauth2.client.MemoryAuthRequestStorage`.
    A sign-in completes only on the process that started it. For one
    long-lived process, tests and local development; a deployment that can
    serve the login and the callback from different instances fails sign-in
    with it, intermittently, with an unknown ``state``.
    """

    __slots__ = ("_storage",)

    def __init__(
        self,
        *,
        ttl: timedelta | None = DEFAULT_AUTH_REQUEST_TTL,
        max_entries: int | None = DEFAULT_MAX_AUTH_REQUESTS,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create a factory over a fresh storage with these settings.

        Raises:
            ValueError: As :class:`~udibo.oauth2.client.MemoryAuthRequestStorage` does.

        """
        self._storage = MemoryAuthRequestStorage(ttl=ttl, max_entries=max_entries, clock=clock)

    def for_request(self, cookies: CookieJar, /) -> AuthRequestStorage:
        """Return the process-wide storage; ``cookies`` is not consulted."""
        del cookies
        return self._storage


class EncryptedCookieAuthRequestStorage:
    """A stateless factory: pending sign-ins ride in a sealed cookie.

    The cookie is sealed with AES-256-GCM under a key derived from a
    server-held secret, so the login and the callback need not reach the
    same instance.

    - Give each app its own secret and set ``key_context``, such as its
      client id or origin, so a pending sign-in another app sealed does not
      open here. One secret shared with
      :class:`~udibo.oauth2.bff.EncryptedCookieSessionStore` opens neither
      store's cookies in the other: each derives its key under its own label.
    - The cookie carries up to ``max_pending`` sign-ins, so one started in
      another tab does not evict this one. The oldest are dropped beyond that,
      or when the cookie would pass what browsers store; the sign-in being
      written is never the one dropped.
    - ``take`` removes the record from the cookie it writes back but is not
      atomic: an older copy of the cookie still opens until its time to live
      passes. A replayed callback is bounded by the server's single-use code
      and PKCE.

    Cookies interoperate with the TypeScript and Rust packages' storages
    given the same secret and key context.
    """

    __slots__ = ("_attributes", "_clock", "_key", "_max_pending", "_name", "_ttl")

    def __init__(
        self,
        *,
        secret: str | bytes,
        key_context: str | None = None,
        cookie: CookieOptions | None = None,
        ttl: timedelta = DEFAULT_AUTH_REQUEST_TTL,
        max_pending: int = DEFAULT_MAX_PENDING,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create the factory and derive its key.

        Args:
            secret: The server-held secret, with at least 32 bytes of entropy.
            key_context: A value unique to this app or deployment, such as its
                client id or origin, bound into the key. Recommended.
            cookie: Cookie attribute overrides. ``SameSite`` defaults to
                ``Lax``, so the cookie survives the redirect back from the
                authorization server.
            ttl: How long a pending sign-in stays valid.
            max_pending: How many pending sign-ins the cookie carries.
            clock: The clock record ages are measured on.

        Raises:
            TypeError: When ``secret`` is neither str nor bytes.
            ValueError: When the secret is shorter than 16 bytes,
                ``key_context`` is empty, ill-formed or too long, ``ttl`` is
                not positive, ``max_pending`` is not a positive integer, or
                no browser would accept the cookie.

        """
        if not isinstance(secret, str | bytes):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError("secret must be str or bytes")
        check_key_context(key_context, AUTH_REQUEST_COOKIE_KEY_INFO)
        if not isinstance(ttl, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError("ttl must be a timedelta")
        if ttl <= timedelta(0):
            raise ValueError(f"ttl must be positive, got {ttl}")
        if isinstance(max_pending, bool) or not isinstance(max_pending, int) or max_pending < 1:  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise ValueError(f"max_pending must be a positive integer, got {max_pending!r}")
        self._attributes = resolve_attributes(cookie, SameSite.LAX)
        self._name = resolve_cookie_name(cookie, self._attributes, _BASE_NAME, _CONSEQUENCE)
        self._key = derive_cookie_key(secret, AUTH_REQUEST_COOKIE_KEY_INFO, key_context)
        self._ttl = ttl
        self._max_pending = max_pending
        self._clock = clock

    @property
    def cookie_name(self) -> str:
        """The name of the cookie the pending sign-ins ride in."""
        return self._name

    def for_request(self, cookies: CookieJar, /) -> AuthRequestStorage:
        """Return the storage bound to the request whose cookies are ``cookies``."""
        return _CookieAuthRequests(
            cookies=cookies,
            key=self._key,
            name=self._name,
            attributes=self._attributes,
            ttl=self._ttl,
            max_pending=self._max_pending,
            clock=self._clock,
        )

    def __repr__(self) -> str:
        return f"EncryptedCookieAuthRequestStorage(cookie_name={self._name!r})"


class _CookieAuthRequests:
    __slots__ = ("_attributes", "_clock", "_cookies", "_key", "_max_pending", "_name", "_ttl")

    def __init__(
        self,
        *,
        cookies: CookieJar,
        key: SealKey,
        name: str,
        attributes: CookieAttributes,
        ttl: timedelta,
        max_pending: int,
        clock: Clock,
    ) -> None:
        self._cookies = cookies
        self._key = key
        self._name = name
        self._attributes = attributes
        self._ttl = ttl
        self._max_pending = max_pending
        self._clock = clock

    def _read(self) -> dict[str, AuthRequestRecord]:
        value = self._cookies.get(self._name)
        if not value:
            return {}
        pending = unseal_json(self._key, value)
        if not isinstance(pending, dict):
            return {}
        cutoff = self._clock.now() - self._ttl
        records: dict[str, AuthRequestRecord] = {}
        for state, stored in cast("dict[str, object]", pending).items():
            record = record_from_json(stored)
            if record is not None and record.created_at > cutoff:
                records[state] = record
        return records

    def _seal(self, entries: list[tuple[str, AuthRequestRecord]]) -> str:
        return seal_json(self._key, {state: record_to_json(record) for state, record in entries})

    def _write(self, pending: dict[str, AuthRequestRecord], keep: str | None = None) -> None:
        entries = sorted(
            pending.items(),
            key=lambda entry: (entry[0] == keep, entry[1].created_at),
            reverse=True,
        )[: self._max_pending]
        if not entries:
            delete_cookie(self._cookies, self._name, self._attributes)
            return
        sealed = self._seal(entries)
        while len(entries) > 1 and len(self._name) + 1 + len(sealed) > _MAX_COOKIE_NAME_VALUE_BYTES:
            entries.pop()
            sealed = self._seal(entries)
        set_cookie(self._cookies, self._name, sealed, self._attributes, self._ttl)

    async def get(self, state: str, /) -> AuthRequestRecord | None:
        return self._read().get(state)

    async def set(self, state: str, record: AuthRequestRecord, /) -> None:
        pending = self._read()
        pending[state] = record
        self._write(pending, state)

    async def take(self, state: str, /) -> AuthRequestRecord | None:
        pending = self._read()
        record = pending.pop(state, None)
        if record is None:
            return None
        self._write(pending)
        return record

    async def delete(self, state: str, /) -> None:
        pending = self._read()
        pending.pop(state, None)
        self._write(pending)

    async def clear(self) -> None:
        delete_cookie(self._cookies, self._name, self._attributes)
