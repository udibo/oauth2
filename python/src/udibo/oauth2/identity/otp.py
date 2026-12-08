"""Emailed one-time passcodes: the store an OTP flow keeps its codes in."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Protocol

__all__ = ["MemoryOtpStore", "OtpRecord", "OtpStore"]


@dataclass(frozen=True, slots=True)
class OtpRecord:
    """One issued passcode, kept by the hash of the code, never the code itself.

    ``code_hash`` is left out of ``repr``: a short code's hash in a log can
    be reversed by trying every code.
    """

    id: str
    email: str
    purpose: str
    code_hash: str = field(repr=False)
    expires_at: datetime
    attempts: int
    max_attempts: int
    created_at: datetime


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
        """Count one guess on the code, in one step; return the count, or 0 for an unknown id."""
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
