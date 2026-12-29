"""What every Python conformance harness shares: its clock and how it is served."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from aiohttp import web

from udibo.oauth2.testing import ManualClock

DEFAULT_CLOCK_SECONDS: Final = 1767225600
"""The default clock, 2026-01-01T00:00:00Z, per ``conformance/HARNESS.md``."""


def start_clock() -> ManualClock:
    """A clock at :data:`DEFAULT_CLOCK_SECONDS`."""
    return ManualClock(datetime.fromtimestamp(DEFAULT_CLOCK_SECONDS, UTC))


def as_int(value: object) -> int | None:
    """``value`` when it is an integer (a ``bool`` is not one), else ``None``."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def move_clock(clock: ManualClock, body: object) -> str | None:
    """Apply a ``POST /__conformance/clock`` body and return why it was refused, if it was."""
    move: dict[str, Any] = body if isinstance(body, dict) else {}  # pyright: ignore[reportUnknownVariableType]
    to, by = as_int(move.get("set")), as_int(move.get("advance"))
    if to is not None and "advance" not in move:
        clock.set(datetime.fromtimestamp(to, UTC))
        return None
    if by is not None and by > 0 and "set" not in move:
        clock.advance(timedelta(seconds=by))
        return None
    return "the body is { set: <epoch seconds> } or { advance: <positive seconds> }"


async def serve_app(
    app: web.Application,
    port: int,
    *,
    exit_with_stdin: bool,
    bound: Callable[[str], None] | None = None,
) -> None:
    """Serve ``app`` on ``127.0.0.1`` until a signal (or closed stdin) stops it.

    ``bound`` is given the origin once the port is open.
    """
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()
    origin = f"http://127.0.0.1:{runner.addresses[0][1]}"
    if bound is not None:
        bound(origin)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"Listening on {origin}", flush=True)

    if exit_with_stdin:

        def watch_stdin() -> None:
            # The raw descriptor, not sys.stdin: a thread blocked in a buffered
            # read holds its lock and aborts interpreter shutdown.
            while os.read(0, 65536):
                pass
            with contextlib.suppress(RuntimeError):  # the loop already closed
                loop.call_soon_threadsafe(stop.set)

        threading.Thread(target=watch_stdin, name="stdin-watch", daemon=True).start()
    try:
        await stop.wait()
    finally:
        await runner.cleanup()
