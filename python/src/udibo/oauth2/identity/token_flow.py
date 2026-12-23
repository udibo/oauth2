"""Single-use emailed tokens: the service that issues and redeems them, and its store.

Email verification, password reset, account unlock and sign-in links share
one mechanism: mint a 32-byte random token, store only its SHA-256 hash,
hand the token to the application to deliver, then check or redeem it once.
"""

from __future__ import annotations

import copy
import enum
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Final, Protocol, TypeAlias

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.crypto import random_token, sha256_hash
from udibo.oauth2.secret import Secret, is_secret_placeholder

__all__ = [
    "CreatedToken",
    "MemoryTokenFlowStore",
    "ResolvedToken",
    "TokenFlowRecord",
    "TokenFlowService",
    "TokenFlowStore",
    "TokenPurpose",
    "TokenRefusal",
    "TokenStatus",
]

_MISSING_STORE: Final = (
    "TokenFlowService requires store. Pass a TokenFlowStore every instance shares, "
    "or MemoryTokenFlowStore for a single process, tests and local development."
)


class TokenPurpose(enum.StrEnum):
    """The purposes the identity service issues tokens for.

    A record's purpose is any string: an application may add its own.
    """

    EMAIL_VERIFICATION = "email-verification"
    PASSWORD_RESET = "password-reset"
    ACCOUNT_UNLOCK = "account-unlock"
    SIGN_IN = "signin"


@dataclass(frozen=True, slots=True)
class TokenFlowRecord:
    """One issued token, kept by the hash of its value, never the value itself.

    ``data`` must survive a JSON round trip: it carries what the flow binds
    to the token, such as the address it was sent to. Neither it nor the
    hash shows in ``repr``, and a record with ``data`` is not hashable.
    """

    token_hash: str = field(repr=False)
    """SHA-256 hex digest of the raw token; the storage key and at-rest form."""
    purpose: str
    """What the token authorizes (e.g. ``TokenPurpose.PASSWORD_RESET``)."""
    subject: str
    """The subject the token acts on (typically a user id)."""
    expires_at: datetime
    """Expiry."""
    created_at: datetime
    """Created."""
    data: Mapping[str, object] | None = field(default=None, repr=False)
    """Optional extra payload (e.g. the email being verified, a sign-in link's browser binding). A
    store must persist the whole object, every key included: identity flows enforce checks
    against keys beyond ``email``.
    """
    consumed_at: datetime | None = None
    """When consumed, or ``None`` while still usable."""


class TokenFlowStore(Protocol):
    """Token records a token flow reads and claims, shared by every instance.

    ``mark_consumed`` and ``replace_pending`` must each be atomic: a link is
    single-use, and each new link invalidates the pending ones before it.
    """

    async def save(self, record: TokenFlowRecord, /) -> None:
        """Store ``record`` under its token hash."""
        ...

    async def get(self, token_hash: str, /) -> TokenFlowRecord | None:
        """Return the record for ``token_hash``, expired or consumed, or ``None``.

        Expiry is the service's call, so a store returns an expired record
        rather than hiding it.
        """
        ...

    async def mark_consumed(self, token_hash: str, consumed_at: datetime, /) -> bool:
        """Stamp the record consumed, in one step.

        Answer ``True`` only to the call that claimed an unconsumed record;
        a losing claim changes nothing.
        """
        ...

    async def delete_by_subject(self, purpose: str, subject: str, /) -> None:
        """Drop the pair's pending records, keeping consumed ones.

        A consumed record must survive so the service can answer
        ``consumed`` rather than ``invalid``.
        """
        ...

    async def replace_pending(self, record: TokenFlowRecord, /) -> None:
        """Drop the pair's pending records and store ``record``, in one step."""
        ...


class MemoryTokenFlowStore:
    """Records in memory, for one process, tests and local development.

    Like TypeScript's, it keeps consumed records so they read as consumed,
    so it grows with every token issued.
    """

    __slots__ = ("_records",)

    def __init__(self) -> None:
        """Create an empty store."""
        self._records: dict[str, TokenFlowRecord] = {}

    async def save(self, record: TokenFlowRecord, /) -> None:
        """Store a copy of ``record``."""
        self._records[record.token_hash] = copy.deepcopy(record)

    async def get(self, token_hash: str, /) -> TokenFlowRecord | None:
        """Return a copy of the record, or ``None``."""
        record = self._records.get(token_hash)
        return None if record is None else copy.deepcopy(record)

    async def mark_consumed(self, token_hash: str, consumed_at: datetime, /) -> bool:
        """Claim the record in one step."""
        record = self._records.get(token_hash)
        if record is None or record.consumed_at is not None:
            return False
        self._records[token_hash] = replace(record, consumed_at=consumed_at)
        return True

    async def delete_by_subject(self, purpose: str, subject: str, /) -> None:
        """Drop the pair's pending records."""
        self._delete_pending(purpose, subject)

    async def replace_pending(self, record: TokenFlowRecord, /) -> None:
        """Replace the pair's pending records in one step."""
        self._delete_pending(record.purpose, record.subject)
        self._records[record.token_hash] = copy.deepcopy(record)

    def _delete_pending(self, purpose: str, subject: str) -> None:
        doomed = [
            token_hash
            for token_hash, record in self._records.items()
            if record.consumed_at is None
            and record.purpose == purpose
            and record.subject == subject
        ]
        for token_hash in doomed:
            del self._records[token_hash]


@dataclass(frozen=True, slots=True)
class CreatedToken:
    """A token to deliver, available only when it is created.

    Attributes:
        token: The token; it is never stored or recoverable.
        expires_at: When it expires.

    """

    token: Secret
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class ResolvedToken:
    """A token that checked out: what it acts on.

    Attributes:
        subject: The subject the token acts on, usually a user id.
        data: The payload given when it was created, or ``None``.

    """

    subject: str
    data: Mapping[str, object] | None = field(default=None, repr=False)


class TokenRefusal(enum.StrEnum):
    """Why :meth:`TokenFlowService.inspect` refused a token.

    ``INVALID`` covers an unknown token and one for another purpose. A
    32-byte random token cannot be enumerated, so telling ``EXPIRED`` from
    ``INVALID`` leaks nothing useful. Match on :class:`ResolvedToken`: every
    member is a non-empty string, so every member is truthy.
    """

    INVALID = "invalid"
    EXPIRED = "expired"
    CONSUMED = "consumed"


TokenStatus: TypeAlias = ResolvedToken | TokenRefusal
"""What :meth:`TokenFlowService.inspect` reports: the resolved token, or why it was refused."""


def _presented_text(token: Secret | str) -> str | None:
    text = token.expose() if isinstance(token, Secret) else token
    if not isinstance(text, str) or is_secret_placeholder(text):  # pyright: ignore[reportUnnecessaryIsInstance]
        return None
    return text


class TokenFlowService:
    """Issues, checks and redeems purpose-scoped single-use tokens over a :class:`TokenFlowStore`.

    >>> import asyncio
    >>> tokens = TokenFlowService(store=MemoryTokenFlowStore())
    >>> async def demo() -> ResolvedToken | None:
    ...     created = await tokens.create(
    ...         purpose=TokenPurpose.PASSWORD_RESET, subject="user-1", ttl=timedelta(hours=1)
    ...     )
    ...     return await tokens.consume(TokenPurpose.PASSWORD_RESET, created.token)
    >>> asyncio.run(demo())
    ResolvedToken(subject='user-1')
    """

    __slots__ = ("_clock", "_store")

    def __init__(self, *, store: TokenFlowStore, clock: Clock = SYSTEM_CLOCK) -> None:
        """Create a service.

        Args:
            store: Where token records are kept.
            clock: The clock tokens expire by.

        Raises:
            TypeError: When ``store`` is ``None``.

        """
        if store is None:  # pyright: ignore[reportUnnecessaryComparison]
            raise TypeError(_MISSING_STORE)
        self._store = store
        self._clock = clock

    async def invalidate(self, purpose: str, subject: str) -> None:
        """Drop every pending token for ``(purpose, subject)`` without redeeming one.

        For example, void outstanding sign-in links when the password is
        reset, so a link an attacker holds stops working.
        """
        await self._store.delete_by_subject(purpose, subject)

    async def create(
        self,
        *,
        purpose: str,
        subject: str,
        ttl: timedelta,
        data: Mapping[str, object] | None = None,
        invalidate_existing: bool = False,
    ) -> CreatedToken:
        """Mint a token, store its hash and return the token, once.

        Args:
            purpose: What the token authorizes.
            subject: What it acts on, usually a user id.
            ttl: How long it lives.
            data: A JSON-compatible payload to carry on the record.
            invalidate_existing: Drop the pair's pending tokens in the same
                step as saving this one, through ``replace_pending``.

        Raises:
            ValueError: When ``ttl`` is not a positive ``timedelta``.

        """
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("ttl must be a positive timedelta")
        token = random_token()
        now = self._clock.now()
        expires_at = now + ttl
        record = TokenFlowRecord(
            token_hash=sha256_hash(token),
            purpose=purpose,
            subject=subject,
            expires_at=expires_at,
            created_at=now,
            data=data,
        )
        if invalidate_existing:
            await self._store.replace_pending(record)
        else:
            await self._store.save(record)
        return CreatedToken(token=Secret(token), expires_at=expires_at)

    async def validate(self, purpose: str, token: Secret | str) -> ResolvedToken | None:
        """Check a token without redeeming it, such as to render a reset form.

        Return ``None`` for an unknown, wrong-purpose, expired or consumed
        token, without saying which.
        """
        status = await self.inspect(purpose, token)
        return status if isinstance(status, ResolvedToken) else None

    async def consume(self, purpose: str, token: Secret | str) -> ResolvedToken | None:
        """Check and redeem a token, once.

        Return ``None`` as :meth:`validate` does. Only the call whose
        ``mark_consumed`` claimed the record gets the token, so a second
        redemption, racing or not, gets ``None``.
        """
        text = _presented_text(token)
        if text is None:
            return None
        token_hash = sha256_hash(text)
        status = self._status_of(await self._store.get(token_hash), purpose)
        if not isinstance(status, ResolvedToken):
            return None
        if await self._store.mark_consumed(token_hash, self._clock.now()) is not True:
            return None
        return status

    async def inspect(self, purpose: str, token: Secret | str) -> TokenStatus:
        """Check a token without redeeming it, saying why it was refused.

        Use it when the page must tell an expired link from a bad one, such
        as a verification page that offers to resend.
        """
        text = _presented_text(token)
        if text is None:
            return TokenRefusal.INVALID
        return self._status_of(await self._store.get(sha256_hash(text)), purpose)

    def _status_of(self, record: TokenFlowRecord | None, purpose: str) -> TokenStatus:
        if record is None or record.purpose != purpose:
            return TokenRefusal.INVALID
        if record.consumed_at is not None:
            return TokenRefusal.CONSUMED
        if record.expires_at <= self._clock.now():
            return TokenRefusal.EXPIRED
        return ResolvedToken(subject=record.subject, data=record.data)
