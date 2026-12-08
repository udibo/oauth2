"""Single-use emailed tokens: the store a token flow keeps its records in."""

from __future__ import annotations

import copy
import enum
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Protocol

__all__ = ["MemoryTokenFlowStore", "TokenFlowRecord", "TokenFlowStore", "TokenPurpose"]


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
    purpose: str
    subject: str
    expires_at: datetime
    created_at: datetime
    data: Mapping[str, object] | None = field(default=None, repr=False)
    consumed_at: datetime | None = None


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
