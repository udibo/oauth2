"""Pausing a store mid-operation, so a case can race another call into the gap."""

from __future__ import annotations

import asyncio
from typing import Any

__all__ = ["BarrierHold", "settled_within", "until_held"]


class BarrierHold:
    """One armed pause: the next :meth:`wait` blocks until :meth:`release` or :meth:`fail`.

    Unarmed, :meth:`wait` returns at once, so a store can await its barrier on
    every call.
    """

    __slots__ = ("_armed", "_reached", "_release")

    def __init__(self) -> None:
        self._armed = False
        self._reached: asyncio.Future[None] | None = None
        self._release: asyncio.Future[None] | None = None

    def arm(self) -> None:
        """Hold the next call that reaches the barrier."""
        loop = asyncio.get_running_loop()
        self._armed = True
        self._reached = loop.create_future()
        self._release = loop.create_future()

    async def wait(self) -> None:
        """The barrier: pause here when armed, then disarm."""
        if not self._armed or self._reached is None or self._release is None:
            return
        self._armed = False
        self._reached.set_result(None)
        await self._release

    @property
    def reached(self) -> asyncio.Future[None]:
        """Done once a call is paused at the barrier."""
        assert self._reached is not None, "arm() the hold first"
        return self._reached

    def release(self) -> None:
        """Let the held call continue."""
        if self._release is not None and not self._release.done():
            self._release.set_result(None)

    def fail(self, error: BaseException) -> None:
        """Make the held call's barrier raise ``error``, as a failed insert would."""
        if self._release is not None and not self._release.done():
            self._release.set_exception(error)


async def until_held(
    hold: BarrierHold, call: asyncio.Future[Any], method: str, option: str
) -> None:
    """Wait until ``call`` pauses at the barrier, failing if it settles first."""
    done, _ = await asyncio.wait({hold.reached, call}, return_when=asyncio.FIRST_COMPLETED)
    assert hold.reached in done, (
        f"{method} settled without awaiting the barrier; await it between the claim and the"
        f" insert, or, only if {method} never awaits between them, set {option} = False"
    )


async def settled_within(call: asyncio.Future[Any], seconds: float) -> bool:
    """Whether ``call`` settles (returns or raises) within ``seconds``, leaving it running."""
    done, _ = await asyncio.wait({call}, timeout=seconds)
    return call in done
