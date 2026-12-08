"""The in-memory identity stores pass their shared contract suites."""

from __future__ import annotations

from udibo.oauth2.identity import MemoryRateLimitStore, RateLimitStore
from udibo.oauth2.testing.contract import RateLimitStoreContract


class TestMemoryRateLimitStore(RateLimitStoreContract):
    async def make_store(self) -> RateLimitStore:
        return MemoryRateLimitStore()
