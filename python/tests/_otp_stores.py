"""An OTP store that keeps one code per (email, purpose), as many SQL schemas do."""

from __future__ import annotations

from dataclasses import replace

from udibo.oauth2.identity import OtpRecord


class OneCodeOtpStore:
    """Each send replaces the pair's code."""

    def __init__(self) -> None:
        self._codes: dict[tuple[str, str], OtpRecord] = {}

    async def create(self, record: OtpRecord, /) -> None:
        self._codes[record.email, record.purpose] = record

    async def find_active(self, email: str, purpose: str, /) -> OtpRecord | None:
        return self._codes.get((email, purpose))

    async def record_attempt(self, code_id: str, /) -> int:
        for key, record in self._codes.items():
            if record.id == code_id:
                self._codes[key] = replace(record, attempts=record.attempts + 1)
                return record.attempts + 1
        return 0

    async def consume(self, code_id: str, subject: str | None, /) -> bool:
        for key, record in self._codes.items():
            if record.id == code_id and record.subject == subject:
                del self._codes[key]
                return True
        return False

    async def invalidate_by_id(self, code_id: str, /) -> None:
        for key, record in self._codes.items():
            if record.id == code_id:
                del self._codes[key]
                return

    async def invalidate(self, email: str, purpose: str, /) -> None:
        self._codes.pop((email, purpose), None)
