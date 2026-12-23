"""The ``dpop-replay-store`` contract suite: ``DpopReplayStore.spend``."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import ClassVar

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.server.dpop import DpopReplayStore
from udibo.oauth2.testing.contract._base import contract_suite

__all__ = ["DpopReplayStoreContract"]


@contract_suite
class DpopReplayStoreContract:
    """The shared ``dpop-replay-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`; set :attr:`clock` to the clock the store reads.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """

    async def make_store(self) -> DpopReplayStore:
        """Return a fresh, empty store."""
        raise NotImplementedError

    def _later(self) -> datetime:
        return self.clock.now() + timedelta(seconds=60)

    async def test_spends_a_key_once(self) -> None:
        """Spends a key once [contract:dpop-replay-store/spends-key-once]."""
        store = await self.make_store()
        assert await store.spend("jkt:jti-1", self._later()) is True
        assert await store.spend("jkt:jti-1", self._later()) is False

    async def test_spends_distinct_keys_independently(self) -> None:
        """Spends distinct keys independently [contract:dpop-replay-store/spends-distinct-keys-independently]."""
        store = await self.make_store()
        assert await store.spend("jkt:jti-1", self._later()) is True
        assert await store.spend("jkt:jti-2", self._later()) is True
        assert await store.spend("other:jti-1", self._later()) is True

    async def test_lets_one_concurrent_spend_succeed(self) -> None:
        """Lets exactly one of concurrent spends of one key succeed [contract:dpop-replay-store/lets-exactly-concurrent-spends-key]."""
        store = await self.make_store()
        results = await asyncio.gather(*(store.spend("jkt:race", self._later()) for _ in range(16)))
        assert sum(result is True for result in results) == 1, (
            "a replayed proof racing the original must not also be accepted"
        )

    async def test_spends_a_key_again_once_its_record_expired(self) -> None:
        """Spends a key again once its record has expired [contract:dpop-replay-store/spends-key-again-once-record]."""
        store = await self.make_store()
        assert await store.spend("jkt:expired", self.clock.now() - timedelta(seconds=1)) is True
        assert await store.spend("jkt:expired", self._later()) is True
