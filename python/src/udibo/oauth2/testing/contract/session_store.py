"""The ``session-store`` contract suite: a BFF's ``SessionStore``."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import timedelta
from typing import Any, ClassVar, Final, Protocol, TypeVar, cast

import pytest

from udibo.oauth2.bff.session_store import (
    RefreshLease,
    RefreshLockStore,
    SessionData,
    SessionStore,
    session_store_max_age,
    supports_refresh_lock,
)
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.errors import InvalidGrantError
from udibo.oauth2.secret import Secret
from udibo.oauth2.testing.contract._base import contract_suite, secret_text, store_time

__all__ = ["SessionStoreContract"]

_T = TypeVar("_T")

BOUND: Final = timedelta(seconds=1)
"""The maximum session age the bounded cases build a store with."""

_LOCK_WAIT: Final = 2.0
_LOCK_CONTENTION: Final = 0.1


class _LockingStore(SessionStore, RefreshLockStore, Protocol):
    """A session store with the refresh lock."""


async def _settles_within(awaitable: Awaitable[_T], message: str) -> _T:
    """Await ``awaitable``, failing with ``message`` when the suite's own deadline passes.

    A ``TimeoutError`` the store raises itself propagates as it is.
    """
    deadline = asyncio.timeout(_LOCK_WAIT)
    try:
        async with deadline:
            return await awaitable
    except TimeoutError:
        if deadline.expired():
            raise AssertionError(message) from None
        raise


async def _lease_refuses(awaitable: Awaitable[_T]) -> _T:
    return await _settles_within(
        awaitable, "a lease waited for the lock instead of acting or refusing at once"
    )


class _Calls:
    """The concurrent calls one case starts, ended however the case ends.

    On exit every event is set, so a call blocked on one can finish, and any
    call still running is cancelled and awaited, so ``close_store`` never runs
    beside one.
    """

    def __init__(self) -> None:
        self._tasks: list[asyncio.Task[Any]] = []
        self._events: list[asyncio.Event] = []

    def event(self) -> asyncio.Event:
        event = asyncio.Event()
        self._events.append(event)
        return event

    def start(self, awaitable: Awaitable[_T]) -> asyncio.Task[_T]:
        async def run() -> _T:
            return await awaitable

        task = asyncio.ensure_future(run())
        self._tasks.append(task)
        return task

    async def __aenter__(self) -> _Calls:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        for event in self._events:
            event.set()
        await asyncio.sleep(0)
        for task in self._tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)


def _required(lease: RefreshLease | None) -> RefreshLease:
    assert lease is not None, "with_refresh_lock passed a lease to one refresh and none to another"
    return lease


async def _refusal(awaitable: Awaitable[object]) -> BaseException:
    try:
        await awaitable
    except Exception as error:  # noqa: BLE001 - the case checks the type
        return error
    raise AssertionError("expected the lease to refuse")


@contract_suite
class SessionStoreContract:
    """The shared ``session-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`. Class variables and hooks describe the store:

    - :attr:`destroy_clears_read` is ``False`` for a stateless store (such as
      :class:`~udibo.oauth2.bff.EncryptedCookieSessionStore`) that cannot
      tell a destroyed session from one that never existed.
    - Implement :meth:`make_bounded_store` whenever the store enforces a
      maximum session age. A store that advertises one (``max_age``) without
      it fails: the BFF trusts the advertised bound when it checks the
      session cookie's lifetime.
    - :attr:`clock` stamps the sessions the suite writes. When :meth:`wait`
      moves a test clock instead of sleeping, make it the clock the bounded
      store measures age on.

    A store implementing :class:`~udibo.oauth2.bff.RefreshLockStore` also runs
    the lock and lease cases; they are skipped for a store without it. They
    use one store object, so they prove the lock's behavior, not that
    separate instances share it, and that a lease stops acting once its call
    releases the lock or another call holds it, not that it stops when the
    lock expires: test those yourself. The suite does not check that a
    stateful store's ``update`` refuses a missing or destroyed session.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock that stamps the sessions the suite writes."""
    destroy_clears_read: ClassVar[bool] = True
    """``False`` for a stateless store that cannot tell a destroyed session from one that never
    existed.
    """

    async def make_store(self) -> SessionStore:
        """Return a fresh, empty store."""
        raise NotImplementedError

    async def make_bounded_store(self, max_age: timedelta) -> SessionStore:
        """Return a fresh store that stops reading a session older than ``max_age``.

        Leave it un-overridden when the store enforces no age bound: the
        bounded cases then skip.
        """
        raise NotImplementedError

    async def close_store(self, store: SessionStore) -> None:
        """Close a store :meth:`make_store` or :meth:`make_bounded_store` returned."""

    async def wait(self, duration: timedelta) -> None:
        """Let ``duration`` pass for the store; sleeps unless a test clock moves instead."""
        await asyncio.sleep(duration.total_seconds())

    def _supplies_bounded_store(self) -> bool:
        return type(self).make_bounded_store is not SessionStoreContract.make_bounded_store

    def _session(self, **overrides: Any) -> SessionData:
        now = store_time(self.clock)
        data = SessionData(
            tokens=TokenBundle(
                access_token=Secret("access-1"),
                access_token_expires_at=now + timedelta(minutes=1),
            ),
            refresh_token=Secret("refresh-1"),
            user={"sub": "u1"},
            created_at=now,
            updated_at=now,
        )
        return replace(data, **overrides)

    def _refreshed(self) -> SessionData:
        session = self._session()
        return replace(
            session,
            tokens=replace(session.tokens, access_token=Secret("access-2")),
            refresh_token=Secret("refresh-2"),
        )

    @asynccontextmanager
    async def _store(self) -> AsyncGenerator[SessionStore]:
        store = await self.make_store()
        try:
            yield store
        finally:
            await self.close_store(store)

    @asynccontextmanager
    async def _bounded(self) -> AsyncGenerator[SessionStore]:
        if not self._supplies_bounded_store():
            pytest.skip("make_bounded_store is not implemented")
        store = await self.make_bounded_store(BOUND)
        try:
            yield store
        finally:
            await self.close_store(store)

    @asynccontextmanager
    async def _locking(self) -> AsyncGenerator[_LockingStore]:
        async with self._store() as store:
            if not supports_refresh_lock(store):
                pytest.skip("the store does not implement with_refresh_lock")
            yield cast("_LockingStore", store)

    @staticmethod
    async def _lease_of(store: _LockingStore, value: str) -> RefreshLease:
        async def keep(lease: RefreshLease) -> RefreshLease:
            return lease

        lease: RefreshLease | None = await store.with_refresh_lock(value, keep)
        assert lease is not None, (
            "with_refresh_lock passed the refresh no lease, so a holder that stalls past an"
            " expiring lock can still write and destroy the session another holder refreshed"
        )
        return lease

    @staticmethod
    async def _refresh_token(store: SessionStore, value: str) -> str | None:
        found = await store.read(value)
        if found is None or found.refresh_token is None:
            return None
        return secret_text(found.refresh_token, "SessionData.refresh_token")

    async def test_create_returns_a_non_empty_cookie_value(self) -> None:
        """Create answers a non-empty cookie value [contract:session-store/create-returns-non-empty-cookie]."""
        async with self._store() as store:
            value = await store.create(self._session())
            assert isinstance(value, str)
            assert value

    async def test_read_returns_none_for_an_unknown_cookie_value(self) -> None:
        """Read answers None for an unknown value [contract:session-store/read-returns-null-unknown-cookie]."""
        async with self._store() as store:
            assert await store.read("no-such-session") is None

    async def test_create_and_read_round_trip_the_session(self) -> None:
        """Create then read round-trips the session [contract:session-store/create-read-round-trips-session]."""
        async with self._store() as store:
            original = self._session()
            found = await store.read(await store.create(original))
            assert found is not None, "read should return data for a created session"
            assert secret_text(found.tokens.access_token, "TokenBundle.access_token") == (
                "access-1"
            )
            assert found.refresh_token is not None
            assert secret_text(found.refresh_token, "SessionData.refresh_token") == "refresh-1"
            assert found.user == original.user

    async def test_preserves_created_at(self) -> None:
        """Keeps created_at, which carries the session's absolute age [contract:session-store/preserves-createdat-which-carries-sessions]."""
        async with self._store() as store:
            original = self._session()
            found = await store.read(await store.create(original))
            assert found is not None, "read should return data for a created session"
            assert found.created_at == original.created_at, (
                "a store that drops created_at silently opts its sessions out of the BFF's"
                " session_max_age, so they never age out"
            )

    async def test_update_shows_on_the_next_read(self) -> None:
        """Update shows on the next read [contract:session-store/update-reflects-changes-subsequent-read]."""
        async with self._store() as store:
            value = await store.create(self._session())
            updated = self._session(user={"sub": "u1", "role": "admin"})
            found = await store.read(await store.update(value, updated))
            assert found is not None
            assert found.user == {"sub": "u1", "role": "admin"}

    async def test_destroy_removes_the_session(self) -> None:
        """Destroy removes the session [contract:session-store/destroy-removes-session]."""
        if not self.destroy_clears_read:
            pytest.skip("destroy_clears_read is False: the store is stateless")
        async with self._store() as store:
            value = await store.create(self._session())
            await store.destroy(value)
            assert await store.read(value) is None

    async def test_never_advertises_a_max_age_it_does_not_prove(self) -> None:
        """Advertises no max age without proving it [contract:session-store/never-advertises-max-age-without]."""
        async with self._store() as store:
            advertised = session_store_max_age(store)
            assert advertised is None or self._supplies_bounded_store(), (
                f"this store advertises max_age={advertised}, which the BFF trusts when it"
                " refuses a session cookie that would outlive the session. Implement"
                " make_bounded_store so the contract can prove the bound is real."
            )

    async def test_lock_runs_one_refresh_of_a_session_at_a_time(self) -> None:
        """Runs one refresh of a session at a time [contract:session-store/withrefreshlock-runs-refresh-session-time]."""
        async with self._locking() as locking, _Calls() as calls:
            value = await locking.create(self._session())
            first_started = calls.event()
            release_first = calls.event()
            order: list[str] = []

            async def first_refresh(_lease: RefreshLease) -> str:
                order.append("first started")
                first_started.set()
                await release_first.wait()
                order.append("first settled")
                return "first"

            async def second_refresh(_lease: RefreshLease) -> str:
                order.append("second started")
                return "second"

            first = calls.start(locking.with_refresh_lock(value, first_refresh))
            await _settles_within(
                first_started.wait(),
                "with_refresh_lock never ran a refresh on a session nobody else holds",
            )
            second = calls.start(locking.with_refresh_lock(value, second_refresh))
            await asyncio.sleep(_LOCK_CONTENTION)
            assert order == ["first started"], (
                "a second refresh of one session started while the first still held the lock,"
                " so both would spend the same refresh token"
            )
            release_first.set()
            results = await _settles_within(
                asyncio.gather(first, second),
                "the second refresh never ran after the first released the lock",
            )
            assert list(results) == ["first", "second"]
            assert order == ["first started", "first settled", "second started"]

    async def test_lock_does_not_hold_up_another_session(self) -> None:
        """Does not hold up another session's refresh [contract:session-store/withrefreshlock-does-not-hold-up]."""
        async with self._locking() as locking, _Calls() as calls:
            held = await locking.create(self._session())
            other = await locking.create(self._session())
            holding = calls.event()
            release = calls.event()

            async def hold(_lease: RefreshLease) -> None:
                holding.set()
                await release.wait()

            async def answer(_lease: RefreshLease) -> str:
                return "other"

            holder = calls.start(locking.with_refresh_lock(held, hold))
            await _settles_within(holding.wait(), "the first call never took its lock")
            result = await _settles_within(
                locking.with_refresh_lock(other, answer),
                "a refresh of one session waited on another session's lock",
            )
            assert result == "other"
            release.set()
            await _settles_within(holder, "the held refresh never settled")

    async def test_lock_lets_the_refresh_read_and_update(self) -> None:
        """Lets the refresh read and update its session [contract:session-store/withrefreshlock-lets-refresh-read-update]."""
        async with self._locking() as locking:
            value = await locking.create(self._session())

            async def refresh(_lease: RefreshLease) -> SessionData | None:
                return await locking.read(await locking.update(value, self._refreshed()))

            found = await _settles_within(
                locking.with_refresh_lock(value, refresh),
                "read or update blocked inside with_refresh_lock: the BFF reads and writes the"
                " session while it holds the lock, so it would deadlock",
            )
            assert found is not None
            assert secret_text(found.tokens.access_token, "TokenBundle.access_token") == (
                "access-2"
            )
            assert found.refresh_token is not None
            assert secret_text(found.refresh_token, "SessionData.refresh_token") == "refresh-2"

    async def test_lock_lets_the_refresh_destroy(self) -> None:
        """Lets the refresh destroy its session [contract:session-store/withrefreshlock-lets-refresh-destroy-session]."""
        async with self._locking() as locking:
            value = await locking.create(self._session())

            async def refresh(_lease: RefreshLease) -> None:
                await locking.destroy(value)

            await _settles_within(
                locking.with_refresh_lock(value, refresh),
                "destroy blocked inside with_refresh_lock: the BFF destroys the session it locks"
                " when the authorization server refuses the refresh, so it would deadlock",
            )

    async def test_lock_runs_a_waiting_refresh_after_the_holder_raised(self) -> None:
        """Runs a waiting refresh after the holder raised [contract:session-store/withrefreshlock-runs-refresh-was-waiting]."""
        async with self._locking() as locking, _Calls() as calls:
            value = await locking.create(self._session())
            failure = RuntimeError("token endpoint unreachable")
            started = calls.event()
            release = calls.event()

            async def failing(_lease: RefreshLease) -> str:
                started.set()
                await release.wait()
                raise failure

            async def waiting_refresh(_lease: RefreshLease) -> str:
                return "waiting"

            first = calls.start(locking.with_refresh_lock(value, failing))
            await _settles_within(started.wait(), "the first call never took the lock")
            waiting = calls.start(locking.with_refresh_lock(value, waiting_refresh))
            await asyncio.sleep(_LOCK_CONTENTION)
            release.set()
            with pytest.raises(RuntimeError) as raised:
                await _settles_within(first, "the raising refresh never settled")
            assert raised.value is failure
            outcome = await _settles_within(
                asyncio.gather(waiting, return_exceptions=True),
                "a refresh queued behind one that raised never ran, so every request waiting"
                " on that session hangs",
            )
            assert list(outcome) == ["waiting"], (
                "a refresh queued behind one that raised must run, not inherit its error"
            )

    async def test_lock_is_released_when_the_refresh_raises(self) -> None:
        """Releases the lock when the refresh raises [contract:session-store/withrefreshlock-releases-lock-refresh-throws]."""
        async with self._locking() as locking:
            value = await locking.create(self._session())
            failure = RuntimeError("token endpoint unreachable")

            async def failing(_lease: RefreshLease) -> None:
                raise failure

            async def following(_lease: RefreshLease) -> str:
                return "next"

            with pytest.raises(RuntimeError) as raised:
                await _settles_within(
                    locking.with_refresh_lock(value, failing), "the refresh never settled"
                )
            assert raised.value is failure
            assert (
                await _settles_within(
                    locking.with_refresh_lock(value, following),
                    "a refresh that raised kept the lock, so the session can never refresh again",
                )
                == "next"
            )

    # The lease cases take ``RefreshLease | None`` so a store that passes no
    # lease fails with a message rather than an AttributeError.

    async def test_lease_writes_while_the_lock_is_held(self) -> None:
        """Passes a lease that writes while the lock is held [contract:session-store/withrefreshlock-passes-lease-writes-session]."""
        async with self._locking() as locking:
            value = await locking.create(self._session())
            await self._lease_of(locking, value)

            async def write(lease: RefreshLease | None) -> str:
                return await _required(lease).update(self._refreshed())

            following = await _settles_within(
                locking.with_refresh_lock(value, write),
                "a lease's update blocked on the lock its own call holds",
            )
            assert await self._refresh_token(locking, following) == "refresh-2"

    async def test_lease_refuses_once_its_call_settled(self) -> None:
        """A lease refuses once its call settled [contract:session-store/withrefreshlocks-lease-refuses-write-or]."""
        async with self._locking() as locking:
            value = await locking.create(self._session())
            former = await self._lease_of(locking, value)

            error = await _lease_refuses(_refusal(former.update(self._refreshed())))
            assert isinstance(error, InvalidGrantError), (
                "a holder whose lock was released wrote the session, so a holder that stalled"
                " past its lock would overwrite the next holder's refresh"
            )
            assert await _lease_refuses(former.destroy(Secret("refresh-1"))) is False, (
                "a holder whose lock was released destroyed the session"
            )
            assert await self._refresh_token(locking, value) == "refresh-1"

    async def test_lease_cannot_act_while_a_later_call_holds_the_lock(self) -> None:
        """A lease cannot act under a later holder [contract:session-store/withrefreshlocks-lease-cannot-act-later]."""
        async with self._locking() as locking, _Calls() as calls:
            value = await locking.create(self._session())
            former = await self._lease_of(locking, value)
            holding = calls.event()
            release = calls.event()

            async def hold(lease: RefreshLease | None) -> str:
                current = _required(lease)
                holding.set()
                await release.wait()
                return await current.update(self._refreshed())

            holder = calls.start(locking.with_refresh_lock(value, hold))
            await _settles_within(holding.wait(), "the second call never took the lock")
            refused_write = await _lease_refuses(_refusal(former.update(self._session())))
            refused_destroy = await _lease_refuses(former.destroy(Secret("refresh-1")))
            release.set()
            await _settles_within(holder, "the holder's refresh never settled")

            assert isinstance(refused_write, InvalidGrantError)
            assert refused_destroy is False
            assert await self._refresh_token(locking, value) == "refresh-2", (
                "the current holder's write must stand"
            )

    async def test_lease_destroys_only_while_it_stores_the_refresh_token(self) -> None:
        """A lease destroys only for the stored refresh token [contract:session-store/withrefreshlocks-lease-destroys-session-only]."""
        async with self._locking() as locking:
            value = await locking.create(self._session())
            await self._lease_of(locking, value)

            async def destroy(lease: RefreshLease | None) -> list[bool]:
                current = _required(lease)
                return [
                    await current.destroy(Secret("refresh-0")),
                    (await locking.read(value)) is not None,
                    await current.destroy(Secret("refresh-1")),
                ]

            results = await _settles_within(
                locking.with_refresh_lock(value, destroy),
                "a lease's destroy blocked on the lock its own call holds",
            )
            assert results == [False, True, True], (
                "a destroy for a refresh token the session no longer stores would end a"
                " session a peer has just refreshed"
            )
            assert await locking.read(value) is None

    async def test_lease_never_restores_a_destroyed_session(self) -> None:
        """A lease never restores a destroyed session [contract:session-store/withrefreshlocks-lease-never-restores-destroyed]."""
        async with self._locking() as locking:
            value = await locking.create(self._session())
            await self._lease_of(locking, value)

            async def restore(lease: RefreshLease | None) -> BaseException:
                await locking.destroy(value)
                return await _refusal(_required(lease).update(self._refreshed()))

            error = await _settles_within(
                locking.with_refresh_lock(value, restore),
                "a lease's update blocked on the lock its own call holds",
            )
            assert isinstance(error, InvalidGrantError)
            assert await locking.read(value) is None

    async def test_reports_the_max_age_it_was_built_with(self) -> None:
        """Reports the max age it was built with [contract:session-store/reports-max-age-was-built]."""
        async with self._bounded() as bounded:
            assert session_store_max_age(bounded) == BOUND, (
                "a store that hides its bound gets no lifetime check from the BFF"
            )

    async def test_stops_reading_a_session_older_than_its_max_age(self) -> None:
        """Stops reading a session past its max age [contract:session-store/stops-reading-session-older-than]."""
        async with self._bounded() as bounded:
            value = await bounded.create(self._session())
            assert await bounded.read(value) is not None, (
                "a session created moments ago must still read"
            )
            await self.wait(BOUND + timedelta(milliseconds=500))
            assert await bounded.read(value) is None, (
                "a session past the store's own bound must stop reading, or a captured cookie"
                " outlives the window the bound promises"
            )
