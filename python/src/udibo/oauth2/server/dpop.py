"""DPoP (RFC 9449) on the server: where spent proofs are remembered.

Proof verification and nonces follow in a later release.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Final, Protocol

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock

__all__ = ["DpopReplayStore", "MemoryDpopReplayStore"]

_PRUNE_INTERVAL: Final = timedelta(seconds=1)


class DpopReplayStore(Protocol):
    """Where each DPoP proof's ``jti`` is spent, so a proof is accepted once.

    ``spend`` must insert-if-absent atomically: of concurrent calls for one
    key, exactly one answers ``True``. A shared store is needed behind a load
    balancer, or a proof replayed to another instance is accepted there.
    """

    async def spend(self, key: str, expires_at: datetime, /) -> bool:
        """Record ``key`` as spent until ``expires_at``; ``False`` when it already was."""
        ...


class MemoryDpopReplayStore:
    """Spent proofs in memory, for one process.

    Each instance keeps its own record, so a multi-instance deployment needs a
    shared :class:`DpopReplayStore`.
    """

    __slots__ = ("_clock", "_next_prune", "_spent")

    def __init__(self, *, clock: Clock = SYSTEM_CLOCK) -> None:
        """Create an empty store; ``clock`` decides when spent keys expire."""
        self._clock = clock
        self._spent: dict[str, datetime] = {}
        self._next_prune: datetime | None = None

    async def spend(self, key: str, expires_at: datetime, /) -> bool:
        """Record ``key`` as spent until ``expires_at``; ``False`` when it already was."""
        now = self._clock.now()
        if self._next_prune is None or now >= self._next_prune:
            self._next_prune = now + _PRUNE_INTERVAL
            for spent, spent_until in list(self._spent.items()):
                if spent_until <= now:
                    del self._spent[spent]
        until = self._spent.get(key)
        if until is not None and until > now:
            return False
        self._spent[key] = expires_at
        return True
