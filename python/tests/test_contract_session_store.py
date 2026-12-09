"""The ``session-store`` contract against the package's stores.

Ported from the ``runSessionStoreContractTests`` calls in
``typescript/src/adapters/hono/bff/testing.test.ts``. TypeScript's
leaseless-lock store has no counterpart: a Python ``RefreshLockStore``
always passes a lease, and ``tests/test_contract_kit.py`` checks that the
suite fails one that passes none.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import ClassVar

from udibo.oauth2.bff import EncryptedCookieSessionStore, MemorySessionStore, SessionStore
from udibo.oauth2.clock import Clock
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.testing.contract import SessionStoreContract


class TestMemorySessionStore(SessionStoreContract):
    async def make_store(self) -> SessionStore:
        return MemorySessionStore()


class TestMemorySessionStoreWithAnExpiringLease(SessionStoreContract):
    async def make_store(self) -> SessionStore:
        return MemorySessionStore(
            refresh_lease=timedelta(seconds=1), refresh_lock_wait=timedelta(seconds=5)
        )


_ENCRYPTED_CLOCK = ManualClock(datetime(2026, 1, 1, tzinfo=UTC))


class TestEncryptedCookieSessionStore(SessionStoreContract):
    clock: ClassVar[Clock] = _ENCRYPTED_CLOCK
    destroy_clears_read: ClassVar[bool] = False

    async def make_store(self) -> SessionStore:
        return EncryptedCookieSessionStore(secret=os.urandom(32), clock=_ENCRYPTED_CLOCK)

    async def make_bounded_store(self, max_age: timedelta) -> SessionStore:
        return EncryptedCookieSessionStore(
            secret=os.urandom(32), max_age=max_age, clock=_ENCRYPTED_CLOCK
        )

    async def wait(self, duration: timedelta) -> None:
        _ENCRYPTED_CLOCK.advance(duration)
