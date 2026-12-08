"""The in-memory identity stores pass their shared contract suites."""

from __future__ import annotations

from udibo.oauth2.identity import (
    LockoutStore,
    MemoryLockoutStore,
    MemoryRateLimitStore,
    MemoryTokenFlowStore,
    RateLimitStore,
    TokenFlowStore,
)
from udibo.oauth2.testing.contract import (
    LockoutStoreContract,
    RateLimitStoreContract,
    TokenFlowStoreContract,
)


class TestMemoryRateLimitStore(RateLimitStoreContract):
    async def make_store(self) -> RateLimitStore:
        return MemoryRateLimitStore()


class TestMemoryLockoutStore(LockoutStoreContract):
    async def make_store(self) -> LockoutStore:
        return MemoryLockoutStore()


class TestMemoryTokenFlowStore(TokenFlowStoreContract):
    async def make_store(self) -> TokenFlowStore:
        return MemoryTokenFlowStore()
