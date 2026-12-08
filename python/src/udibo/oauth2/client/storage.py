"""Where a client keeps an authorization request between redirect and callback."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, NotRequired, Protocol, TypedDict, cast

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.presence import ABSENT, RecordedMaxAge
from udibo.oauth2.secret import Secret

__all__ = [
    "DEFAULT_AUTH_REQUEST_TTL",
    "DEFAULT_MAX_AUTH_REQUESTS",
    "AuthRequestRecord",
    "AuthRequestStorage",
    "MemoryAuthRequestStorage",
    "StoredAuthRequestRecord",
    "restore_auth_request_record",
    "stored_auth_request_record",
]

DEFAULT_AUTH_REQUEST_TTL: Final = timedelta(minutes=10)
"""How long :class:`MemoryAuthRequestStorage` keeps a record before a later write prunes it."""

DEFAULT_MAX_AUTH_REQUESTS: Final = 1000
"""How many records :class:`MemoryAuthRequestStorage` holds; the oldest go first."""


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class AuthRequestRecord:
    """What a client remembers about one authorization request, keyed by its ``state``.

    Attributes:
        code_verifier: The PKCE verifier the callback redeems the code with.
        created_at: When the request started; a store may prune by it.
        return_to: Where to send the user after the callback.
        scope: The scope the request asked for.
        max_age: The ``max_age`` the request carried (see
            :data:`~udibo.oauth2.RecordedMaxAge`). A store must keep
            :data:`~udibo.oauth2.ABSENT` and ``None`` apart.
        scope_forwarded: Whether ``scope`` was sent to the server. Only an
            explicit ``False`` lifts the callback's checks, so it defaults to
            ``True`` and a stored record without it reads as ``True``.
        replaces_session: The session this sign-in replaces once it completes.

    """

    code_verifier: Secret
    created_at: datetime
    return_to: str | None = None
    scope: str | None = None
    max_age: RecordedMaxAge = ABSENT
    scope_forwarded: bool = True
    replaces_session: Secret | None = None

    def __post_init__(self) -> None:
        """Refuse a ``created_at`` without a UTC offset.

        Raises:
            ValueError: When ``created_at`` is naive.

        """
        if self.created_at.utcoffset() is None:
            raise ValueError("AuthRequestRecord.created_at must be timezone-aware")


class AuthRequestStorage(Protocol):
    """Pending authorization requests, keyed by ``state``.

    Every record must come back exactly as it was set, its secrets as
    :class:`~udibo.oauth2.Secret` and its ``max_age`` keeping
    :data:`~udibo.oauth2.ABSENT` apart from ``None``.
    """

    async def get(self, state: str, /) -> AuthRequestRecord | None:
        """Return the record for ``state``, or ``None``."""
        ...

    async def set(self, state: str, record: AuthRequestRecord, /) -> None:
        """Store ``record`` under ``state``, replacing any earlier one."""
        ...

    async def take(self, state: str, /) -> AuthRequestRecord | None:
        """Return the record for ``state`` and remove it, atomically.

        A state is single-use: of concurrent calls for one state, across every
        worker, exactly one receives the record. Compare and delete in one
        step (a ``DELETE ... RETURNING`` in SQL).
        """
        ...

    async def delete(self, state: str, /) -> None:
        """Remove the record for ``state``."""
        ...

    async def clear(self) -> None:
        """Remove every record this store owns.

        A store shared by several users removes only expired records, so it
        never cancels another user's sign-in in progress.
        """
        ...


class StoredAuthRequestRecord(TypedDict):
    """An :class:`AuthRequestRecord` as JSON-ready values, for a durable store.

    Secrets are exposed, ``created_at`` is ISO 8601, and a ``max_age`` that
    is :data:`~udibo.oauth2.ABSENT` is left out.
    """

    code_verifier: str
    created_at: str
    return_to: NotRequired[str]
    scope: NotRequired[str]
    max_age: NotRequired[int | None]
    scope_forwarded: bool
    replaces_session: NotRequired[str]


def stored_auth_request_record(record: AuthRequestRecord) -> StoredAuthRequestRecord:
    """Return ``record`` as values a durable store can write, its secrets exposed."""
    stored: StoredAuthRequestRecord = {
        "code_verifier": record.code_verifier.expose(),
        "created_at": record.created_at.isoformat(),
        "scope_forwarded": record.scope_forwarded,
    }
    if record.return_to is not None:
        stored["return_to"] = record.return_to
    if record.scope is not None:
        stored["scope"] = record.scope
    if record.max_age is not ABSENT:
        stored["max_age"] = record.max_age
    if record.replaces_session is not None:
        stored["replaces_session"] = record.replaces_session.expose()
    return stored


def _text(data: Mapping[str, object], key: str) -> str | None:
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, str):
        raise ValueError(f"stored auth request record {key} is not a string")
    return value


def restore_auth_request_record(stored: StoredAuthRequestRecord) -> AuthRequestRecord:
    """Rebuild a record :func:`stored_auth_request_record` produced.

    Raises:
        ValueError: When a field is missing or has the wrong type, so a
            corrupted row is refused rather than half-read.

    """
    raw = cast("object", stored)
    if not isinstance(raw, Mapping):
        raise ValueError("stored auth request record is not an object")
    data = cast("Mapping[str, object]", raw)
    code_verifier = _text(data, "code_verifier")
    created_text = _text(data, "created_at")
    if code_verifier is None or created_text is None:
        raise ValueError("stored auth request record needs code_verifier and created_at")
    try:
        created_at = datetime.fromisoformat(created_text)
    except ValueError:
        raise ValueError("stored auth request record created_at is not ISO 8601") from None
    if created_at.utcoffset() is None:
        raise ValueError("stored auth request record created_at has no UTC offset")
    max_age: RecordedMaxAge = ABSENT
    if "max_age" in data:
        value = data["max_age"]
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise ValueError("stored auth request record max_age is not an integer or null")
        max_age = value
    scope_forwarded = data.get("scope_forwarded", True)
    if not isinstance(scope_forwarded, bool):
        raise ValueError("stored auth request record scope_forwarded is not a boolean")
    replaces_session = _text(data, "replaces_session")
    try:
        return AuthRequestRecord(
            code_verifier=Secret(code_verifier),
            created_at=created_at,
            return_to=_text(data, "return_to"),
            scope=_text(data, "scope"),
            max_age=max_age,
            scope_forwarded=scope_forwarded,
            replaces_session=None if replaces_session is None else Secret(replaces_session),
        )
    except TypeError as error:
        raise ValueError(f"stored auth request record holds a placeholder: {error}") from None


class MemoryAuthRequestStorage:
    """Pending authorization requests in memory, for one process.

    Each write first prunes records older than ``ttl``, then drops the oldest
    beyond ``max_entries``, so abandoned sign-ins cannot grow it without limit.
    """

    __slots__ = ("_clock", "_max_entries", "_records", "_ttl")

    def __init__(
        self,
        *,
        ttl: timedelta | None = DEFAULT_AUTH_REQUEST_TTL,
        max_entries: int | None = DEFAULT_MAX_AUTH_REQUESTS,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create an empty store.

        Args:
            ttl: How old a record may get before a write prunes it; ``None`` never prunes.
            max_entries: How many records it holds; ``None`` is unbounded.
            clock: The clock record ages are measured on.

        Raises:
            ValueError: When ``ttl`` is not positive or ``max_entries`` is below 1.

        """
        if ttl is not None and ttl <= timedelta(0):
            raise ValueError("ttl must be positive, or None to never prune")
        if max_entries is not None and (isinstance(max_entries, bool) or max_entries < 1):
            raise ValueError("max_entries must be at least 1, or None for no bound")
        self._ttl = ttl
        self._max_entries = max_entries
        self._clock = clock
        self._records: OrderedDict[str, AuthRequestRecord] = OrderedDict()

    async def get(self, state: str, /) -> AuthRequestRecord | None:
        """Return the record for ``state``, or ``None``."""
        return self._records.get(state)

    async def take(self, state: str, /) -> AuthRequestRecord | None:
        """Return the record for ``state`` and remove it in one step."""
        return self._records.pop(state, None)

    async def set(self, state: str, record: AuthRequestRecord, /) -> None:
        """Store ``record``, pruning expired and overflowing records first."""
        if self._ttl is not None:
            cutoff = self._clock.now() - self._ttl
            for stale in [k for k, v in self._records.items() if v.created_at < cutoff]:
                del self._records[stale]
        self._records.pop(state, None)
        self._records[state] = record
        if self._max_entries is not None:
            while len(self._records) > self._max_entries:
                self._records.popitem(last=False)

    async def delete(self, state: str, /) -> None:
        """Remove the record for ``state``."""
        self._records.pop(state, None)

    async def clear(self) -> None:
        """Remove every record."""
        self._records.clear()
