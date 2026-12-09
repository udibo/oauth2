"""Run the async core from synchronous code on one long-lived event loop.

The package's stores, caches and locks belong to the event loop that first
uses them, and a refresh or discovery load in flight is shared through a task
on that loop. A synchronous deployment (Flask, or Django under WSGI) must
therefore send every call to the same loop, not start a loop per request as
``asyncio.run`` or a bare ``asgiref.sync.async_to_sync`` does. A
:class:`LoopRunner` keeps that loop in a daemon thread; the Django and Flask
adapters use :func:`default_runner` unless given another.

.. code-block:: python

    from udibo.oauth2.sync import default_runner

    # At shutdown, on the loop the BFF's proxy used:
    default_runner().run(proxy.aclose())
"""

from __future__ import annotations

import asyncio
import os
import threading
from collections.abc import Coroutine
from typing import Any, TypeVar

__all__ = ["LoopRunner", "default_runner"]

T = TypeVar("T")


class LoopRunner:
    """One event loop that synchronous callers send coroutines to.

    Built without a loop, it starts its own in a daemon thread on first use.
    Built with ``loop``, it sends coroutines to that loop, which the caller
    keeps running (a test harness, or an application that already runs one).
    """

    __slots__ = ("_closed", "_lock", "_loop", "_owned", "_pid", "_thread")

    def __init__(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Use ``loop``, or start one in a daemon thread when first needed.

        Raises:
            TypeError: When ``loop`` is not an event loop.

        """
        if loop is not None and not isinstance(loop, asyncio.AbstractEventLoop):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("loop must be an asyncio event loop")
        self._loop = loop
        self._owned = loop is None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._pid = os.getpid()
        self._closed = False

    @property
    def closed(self) -> bool:
        """Whether :meth:`close` was called."""
        return self._closed

    @property
    def loop(self) -> asyncio.AbstractEventLoop:
        """The loop coroutines run on, started if this runner owns it.

        A runner that owns its loop starts a new one in a forked child, where
        the parent's loop thread does not exist.

        Raises:
            RuntimeError: When the runner was closed.

        """
        with self._lock:
            if self._closed:
                raise RuntimeError("the LoopRunner is closed")
            if self._owned and self._pid != os.getpid():
                self._loop, self._thread, self._pid = None, None, os.getpid()
            if self._loop is None:
                self._start()
            assert self._loop is not None
            if self._loop.is_closed():
                raise RuntimeError("the LoopRunner is closed")
            return self._loop

    def _start(self) -> None:
        loop = asyncio.new_event_loop()
        started = threading.Event()

        def serve() -> None:
            asyncio.set_event_loop(loop)
            loop.call_soon(started.set)
            loop.run_forever()

        thread = threading.Thread(target=serve, name="udibo-oauth2-loop", daemon=True)
        thread.start()
        started.wait()
        self._loop, self._thread = loop, thread

    def run(self, coroutine: Coroutine[Any, Any, T], /) -> T:
        """Run ``coroutine`` on the loop and wait for its result in this thread.

        If the waiting thread is interrupted, the coroutine is cancelled.

        Raises:
            RuntimeError: When called on the runner's own loop, where waiting
                would never end, or after :meth:`close`.

        """
        loop = self._target(coroutine)
        future = asyncio.run_coroutine_threadsafe(coroutine, loop)
        try:
            return future.result()
        except BaseException:
            future.cancel()
            raise

    async def run_async(self, coroutine: Coroutine[Any, Any, T], /) -> T:
        """Await ``coroutine`` on the runner's loop from code running on another loop.

        On the runner's own loop it is awaited directly. Cancelling the
        caller cancels the coroutine.

        Raises:
            RuntimeError: After :meth:`close`.

        """
        try:
            loop = self.loop
        except RuntimeError:
            coroutine.close()
            raise
        if asyncio.get_running_loop() is loop:
            return await coroutine
        return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(coroutine, loop))

    def _target(self, coroutine: Coroutine[Any, Any, Any]) -> asyncio.AbstractEventLoop:
        try:
            loop = self.loop
        except RuntimeError:
            coroutine.close()
            raise
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            return loop
        coroutine.close()
        if running is loop:
            raise RuntimeError("LoopRunner.run() was called on its own loop; await instead")
        raise RuntimeError("LoopRunner.run() blocks; from async code use run_async()")

    def close(self) -> None:
        """Stop and close the loop this runner started; a given loop is left alone.

        Tasks still pending on the loop are cancelled. Later calls raise
        :class:`RuntimeError`.

        Raises:
            RuntimeError: When called on the runner's own loop, where waiting
                for it to stop would never end.

        """
        with self._lock:
            loop, thread = self._loop, self._thread
            if loop is not None and thread is threading.current_thread():
                raise RuntimeError("LoopRunner.close() was called on its own loop")
            self._closed = True
            if not self._owned or loop is None or thread is None or loop.is_closed():
                return

            async def drain() -> None:
                current = asyncio.current_task()
                pending = [task for task in asyncio.all_tasks() if task is not current]
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                await loop.shutdown_asyncgens()

            asyncio.run_coroutine_threadsafe(drain(), loop).result()
            loop.call_soon_threadsafe(loop.stop)
            thread.join()
            loop.close()


_default: LoopRunner | None = None
_default_lock = threading.Lock()


def default_runner() -> LoopRunner:
    """The process's shared :class:`LoopRunner`, created on first use.

    A forked child (a pre-forking server's worker) gets a new one, since the
    parent's loop thread does not exist there; so does a process whose
    runner was closed.
    """
    global _default  # noqa: PLW0603 - one runner per process
    with _default_lock:
        if _default is None or _default.closed:
            _default = LoopRunner()
        return _default


def _forget_default() -> None:
    global _default, _default_lock  # noqa: PLW0603 - reset in a forked child
    _default = None
    _default_lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_default)
