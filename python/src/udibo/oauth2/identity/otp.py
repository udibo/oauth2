"""Emailed one-time passcodes: the service that issues and checks them, and its store.

A short numeric code can be guessed online, so unlike a token flow's links
every code carries a guess budget: each check is counted, and the code is
retired (``locked``) when the budget is spent. Codes are stored as SHA-256
hashes bound to the email and purpose and compared in constant time; the
code itself exists only in the delivery callback.
"""

from __future__ import annotations

import enum
import inspect
import secrets
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Final, Protocol, TypeAlias

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.crypto import sha256_hash, timing_safe_equal_string
from udibo.oauth2.identity._enforce import enforce_rate_limit
from udibo.oauth2.identity.protection import ProtectionMode
from udibo.oauth2.identity.rate_limit import RateLimiter
from udibo.oauth2.secret import Secret
from udibo.oauth2.text import TEXT_WHITESPACE, fold_email

__all__ = [
    "DEFAULT_OTP_DIGITS",
    "DEFAULT_OTP_MAX_ATTEMPTS",
    "DEFAULT_OTP_TTL",
    "EmailOtpService",
    "MemoryOtpStore",
    "OtpDeliver",
    "OtpRecord",
    "OtpStore",
    "RequestedOtp",
    "VerifyOtpResult",
    "otp_rate_key",
]

DEFAULT_OTP_DIGITS: Final = 6
"""How many digits an :class:`EmailOtpService` code has."""

DEFAULT_OTP_TTL: Final = timedelta(minutes=10)
"""How long an :class:`EmailOtpService` code lives."""

DEFAULT_OTP_MAX_ATTEMPTS: Final = 5
"""How many checks an :class:`EmailOtpService` code allows."""

_MAX_DIGITS: Final = 64
# uuid4 always carries version and variant bits, so the nil UUID is reserved
# for equalizing a missing-record attempt without touching a real code.
_DUMMY_ATTEMPT_ID: Final = "00000000-0000-0000-0000-000000000000"
_MISSING_STORE: Final = (
    "EmailOtpService requires store. Pass an OtpStore every instance shares, or "
    "MemoryOtpStore for a single process, tests and local development."
)


def otp_rate_key(purpose: str, email: str) -> str:
    """Return the rate-limit key a code request for ``(purpose, email)`` counts under.

    The email is folded as the service folds it, so casing variants of one
    mailbox share a window instead of each earning a fresh budget.
    """
    return f"otp:{purpose}:{fold_email(email)}"


@dataclass(frozen=True, slots=True)
class OtpRecord:
    """One issued passcode, kept by the hash of the code, never the code itself.

    ``code_hash`` is left out of ``repr``: a short code's hash in a log can
    be reversed by trying every code.
    """

    id: str
    """Opaque unique id (the store's key for attempt/consume updates)."""
    email: str
    """The email the code was issued to, case-folded by the service."""
    purpose: str
    """What the code authorizes (e.g. ``"signin"``)."""
    code_hash: str = field(repr=False)
    """Hash of the raw code (opaque to the store; the service computes it)."""
    expires_at: datetime
    """Expiry."""
    attempts: int
    """Verification attempts recorded so far — every checked attempt, counted before the code is
    compared, not only the wrong ones.
    """
    max_attempts: int
    """Attempt budget; a wrong code on the attempt that reaches it invalidates the code."""
    created_at: datetime
    """Created."""
    subject: str | None = None
    """Account id the code was issued for, when account-bound.

    Stores persist it: a code verifies only for the subject it was issued with.
    """


class OtpStore(Protocol):
    """Passcodes an OTP flow reads, counts guesses on and claims, shared by every instance.

    ``record_attempt`` and ``consume`` must each be atomic: the guess budget
    is spent by the returned count, and a code is single-use.
    """

    async def create(self, record: OtpRecord, /) -> None:
        """Store ``record`` as an active code for its (email, purpose) pair."""
        ...

    async def find_active(self, email: str, purpose: str, /) -> OtpRecord | None:
        """Return the pair's active code with the greatest ``created_at``, expired or not.

        Of codes created at the same time, the one created last wins.

        Expiry is the service's call, so a store returns an expired record
        rather than hiding it.
        """
        ...

    async def record_attempt(self, code_id: str, /) -> int:
        """Count one guess on the code, in one step; return the count, or 0 if unknown.

        Unknown ids must take the same atomic persistence path, not an
        in-process pre-check, because verification uses one to equalize
        missing-record and live-record failures.
        """
        ...

    async def consume(self, code_id: str, /) -> bool:
        """Claim an active code, in one step, and retire the pair's codes no newer than it.

        Answer ``True`` only to the call that claimed it. A failed claim
        retires nothing.
        """
        ...

    async def invalidate_by_id(self, code_id: str, /) -> None:
        """Deactivate the one code ``code_id``, such as one whose delivery failed."""
        ...

    async def invalidate(self, email: str, purpose: str, /) -> None:
        """Deactivate every active code for the pair."""
        ...


class MemoryOtpStore:
    """Codes in memory, for one process, tests and local development.

    It keeps every code a pair was sent, so overlapping requests each leave
    a code the user can enter. Like TypeScript's, it never forgets a retired
    code, so it grows with every code sent.
    """

    __slots__ = ("_active", "_records")

    def __init__(self) -> None:
        """Create an empty store."""
        self._records: dict[str, OtpRecord] = {}
        self._active: dict[str, None] = {}

    async def create(self, record: OtpRecord, /) -> None:
        """Store ``record`` as active."""
        self._records[record.id] = record
        self._active[record.id] = None

    async def find_active(self, email: str, purpose: str, /) -> OtpRecord | None:
        """Return the pair's newest active code."""
        latest: OtpRecord | None = None
        for record in self._active_for(email, purpose):
            if latest is None or record.created_at >= latest.created_at:
                latest = record
        return latest

    async def record_attempt(self, code_id: str, /) -> int:
        """Count one guess in one step."""
        record = self._records.get(code_id)
        if record is None:
            return 0
        counted = replace(record, attempts=record.attempts + 1)
        self._records[code_id] = counted
        return counted.attempts

    async def consume(self, code_id: str, /) -> bool:
        """Claim the code and retire the pair's older ones in one step."""
        claimed = self._records.get(code_id)
        if claimed is None or code_id not in self._active:
            return False
        self._active.pop(code_id, None)
        for record in self._active_for(claimed.email, claimed.purpose):
            if record.created_at <= claimed.created_at:
                self._active.pop(record.id, None)
        return True

    async def invalidate_by_id(self, code_id: str, /) -> None:
        """Deactivate the one code."""
        self._active.pop(code_id, None)

    async def invalidate(self, email: str, purpose: str, /) -> None:
        """Deactivate the pair's codes."""
        for record in self._active_for(email, purpose):
            self._active.pop(record.id, None)

    def _active_for(self, email: str, purpose: str) -> list[OtpRecord]:
        return [
            record
            for id_ in self._active
            if (record := self._records[id_]).email == email and record.purpose == purpose
        ]


OtpDeliver: TypeAlias = Callable[[Secret, datetime, str], Awaitable[None] | None]
"""Send a code: called with the code, its expiry and the stored record's id.

This is the only place the code exists; it is not stored or recoverable.
Pass the id to :meth:`EmailOtpService.invalidate_code` when a send fails.
"""


@dataclass(frozen=True, slots=True)
class RequestedOtp:
    """A code that was stored and handed to delivery.

    Attributes:
        expires_at: When the code expires.
        id: The stored record's id, for :meth:`EmailOtpService.invalidate_code`.

    """

    expires_at: datetime
    id: str


class VerifyOtpResult(enum.StrEnum):
    """The outcome of :meth:`EmailOtpService.verify`.

    ``INVALID`` covers both a wrong code and no active code, so the two
    cannot be told apart. ``LOCKED`` answers the check that spends the
    budget (and any concurrent check past it); the code is then gone and
    later checks answer ``INVALID``. Compare with ``SUCCESS``: every member
    is a non-empty string, so every member is truthy.
    """

    SUCCESS = "success"
    INVALID = "invalid"
    EXPIRED = "expired"
    LOCKED = "locked"


def _numeric_code(digits: int) -> str:
    code: list[str] = []
    while len(code) < digits:
        for byte in secrets.token_bytes(digits * 2):
            if byte < 250 and len(code) < digits:
                code.append(str(byte % 10))
    return "".join(code)


def _code_hash(email: str, purpose: str, code: str) -> str:
    return sha256_hash(f"{purpose}\n{email}\n{code}")


def _without_whitespace(code: str) -> str:
    return "".join(char for char in code if char not in TEXT_WHITESPACE)


def _check_count(name: str, value: object, maximum: int | None = None) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 1
        or (maximum is not None and value > maximum)
    ):
        bound = "" if maximum is None else f" and at most {maximum}"
        raise ValueError(f"{name} must be an int of at least 1{bound}")


class EmailOtpService:
    """Issues and checks short numeric one-time codes over an :class:`OtpStore`.

    ``purpose`` is any string, so one service can issue sign-in, step-up and
    verification codes.

    >>> import asyncio
    >>> otp = EmailOtpService(store=MemoryOtpStore())
    >>> sent = []
    >>> async def demo() -> VerifyOtpResult:
    ...     await otp.request(
    ...         email="a@example.com",
    ...         purpose="signin",
    ...         on_deliver=lambda code, expires_at, code_id: sent.append(code.expose()),
    ...     )
    ...     return await otp.verify(email="A@example.com", purpose="signin", code=sent[0])
    >>> asyncio.run(demo())
    <VerifyOtpResult.SUCCESS: 'success'>
    """

    __slots__ = (
        "_clock",
        "_digits",
        "_enforce",
        "_max_attempts",
        "_rate_limiter",
        "_store",
        "_ttl",
    )

    def __init__(
        self,
        *,
        store: OtpStore,
        digits: int = DEFAULT_OTP_DIGITS,
        ttl: timedelta = DEFAULT_OTP_TTL,
        max_attempts: int = DEFAULT_OTP_MAX_ATTEMPTS,
        rate_limiter: RateLimiter | None = None,
        protection_mode: ProtectionMode = ProtectionMode.ENFORCE,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create a service.

        Args:
            store: Where codes are kept.
            digits: How many digits a code has, 1 to 64.
            ttl: How long a code lives.
            max_attempts: How many checks a code allows before it is retired.
            rate_limiter: Throttles :meth:`request` per ``(purpose, email)``
                under :func:`otp_rate_key`. A limiter that fails refuses the
                request under enforcement and lets it through otherwise. For
                direct use of this service: the identity service throttles
                its sign-in code flow itself.
            protection_mode: Whether a throttled request is refused or only
                reported.
            clock: The clock codes expire by.

        Raises:
            TypeError: When ``store`` is ``None``.
            ValueError: When a count is not an int in range, ``ttl`` is not a
                positive ``timedelta`` or ``protection_mode`` is unknown.

        """
        if store is None:  # pyright: ignore[reportUnnecessaryComparison]
            raise TypeError(_MISSING_STORE)
        _check_count("digits", digits, _MAX_DIGITS)
        _check_count("max_attempts", max_attempts)
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("ttl must be a positive timedelta")
        self._store = store
        self._digits = digits
        self._ttl = ttl
        self._max_attempts = max_attempts
        self._rate_limiter = rate_limiter
        self._enforce = ProtectionMode(protection_mode) is ProtectionMode.ENFORCE
        self._clock = clock

    async def request(
        self,
        *,
        email: str,
        purpose: str,
        on_deliver: OtpDeliver,
        subject: str | None = None,
    ) -> RequestedOtp:
        """Retire the pair's codes, store a new one and hand it to ``on_deliver``.

        The email is folded, so its casing need not match later. A refused
        request stores and delivers nothing and leaves the active code alone.
        An error from ``on_deliver`` propagates and the stored code stays
        active: catch it and call :meth:`invalidate_code` with the id you were
        handed when a live, unsent code matters.

        Raises:
            IdentityError: ``rate_limited`` when the request is throttled.

        """
        email = fold_email(email)
        await enforce_rate_limit(
            self._rate_limiter,
            otp_rate_key(purpose, email),
            message="too many code requests",
            enforce=self._enforce,
        )
        await self._store.invalidate(email, purpose)
        code = _numeric_code(self._digits)
        now = self._clock.now()
        expires_at = now + self._ttl
        code_id = str(uuid.uuid4())
        await self._store.create(
            OtpRecord(
                id=code_id,
                email=email,
                purpose=purpose,
                code_hash=_code_hash(email, purpose, code),
                expires_at=expires_at,
                attempts=0,
                max_attempts=self._max_attempts,
                created_at=now,
                subject=subject,
            )
        )
        delivered = on_deliver(Secret(code), expires_at, code_id)
        if inspect.isawaitable(delivered):
            await delivered
        return RequestedOtp(expires_at=expires_at, id=code_id)

    async def invalidate(self, email: str, purpose: str) -> None:
        """Retire every active code for ``(email, purpose)``, such as for an abandoned flow.

        Not for a failed send: a slow failure would drop whatever code is
        active now, which may be a newer one a retry already delivered. Use
        :meth:`invalidate_code` there.
        """
        await self._store.invalidate(fold_email(email), purpose)

    async def invalidate_code(self, code_id: str) -> None:
        """Retire the one code ``code_id``, such as one whose send failed."""
        await self._store.invalidate_by_id(code_id)

    async def verify(
        self,
        *,
        email: str,
        purpose: str,
        code: str,
        subject: str | None = None,
    ) -> VerifyOtpResult:
        """Check ``code`` against the pair's newest active code, spending one guess.

        Whitespace in ``code`` is ignored and the email is folded. The
        submitted code is hashed and compared in constant time even when no
        code is active. That path records an attempt against a reserved,
        unknown id so it performs the same persistence operation as a live
        wrong code without spending a real budget. A live guess is counted
        before the compare, so at most ``max_attempts`` guesses reach it. A
        store that counts no live guess (answers below 1) gets ``INVALID``
        without a compare.
        """
        email = fold_email(email)
        submitted = _code_hash(email, purpose, _without_whitespace(code))
        record = await self._store.find_active(email, purpose)
        if record is None or record.subject != subject:
            await self._store.record_attempt(_DUMMY_ATTEMPT_ID)
            timing_safe_equal_string(submitted, submitted)
            return VerifyOtpResult.INVALID
        if record.expires_at <= self._clock.now():
            return VerifyOtpResult.EXPIRED
        return await self._spend_guess(record, email, purpose, submitted)

    async def _spend_guess(
        self, record: OtpRecord, email: str, purpose: str, submitted: str
    ) -> VerifyOtpResult:
        attempts = await self._store.record_attempt(record.id)
        if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1:  # pyright: ignore[reportUnnecessaryIsInstance]
            return VerifyOtpResult.INVALID
        if attempts > record.max_attempts:
            await self._store.invalidate(email, purpose)
            return VerifyOtpResult.LOCKED
        if timing_safe_equal_string(record.code_hash, submitted):
            claimed = await self._store.consume(record.id)
            return VerifyOtpResult.SUCCESS if claimed is True else VerifyOtpResult.INVALID
        if attempts == record.max_attempts:
            await self._store.invalidate(email, purpose)
            return VerifyOtpResult.LOCKED
        return VerifyOtpResult.INVALID
