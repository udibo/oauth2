"""The ``auth-request-storage`` contract suite: ``AuthRequestStorage``."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal, TypeVar

import pytest

from udibo.oauth2.client.storage import AuthRequestRecord, AuthRequestStorage
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.secret import Secret
from udibo.oauth2.testing.contract._base import (
    CONCURRENT_CALLERS,
    contract_suite,
    race,
    secret_text,
)

__all__ = ["AuthRequestStorageContract"]

_T = TypeVar("_T")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _assert_same(
    found: AuthRequestRecord | None, stored: AuthRequestRecord, message: str = ""
) -> None:
    """Fail unless ``found`` is ``stored`` field for field, secrets as Secrets."""
    assert found is not None, message or "the record must be found"
    assert isinstance(found, AuthRequestRecord), "a store must return an AuthRequestRecord"
    assert secret_text(found.code_verifier, "AuthRequestRecord.code_verifier") == (
        stored.code_verifier.expose()
    ), message
    if stored.replaces_session is None:
        assert found.replaces_session is None, message
    else:
        assert secret_text(found.replaces_session, "AuthRequestRecord.replaces_session") == (
            stored.replaces_session.expose()
        ), message
    assert found.created_at == stored.created_at, message
    assert found.return_to == stored.return_to, message
    assert found.scope == stored.scope, message
    assert found.max_age is stored.max_age or (
        type(found.max_age) is type(stored.max_age) and found.max_age == stored.max_age
    ), message or "max_age must come back as set: ABSENT, None and a number are all distinct"
    assert found.scope_forwarded is stored.scope_forwarded, message


@contract_suite
class AuthRequestStorageContract:
    """The shared ``auth-request-storage`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`. Class variables describe the store:

    - :attr:`clear_scope` is ``"all"`` when ``clear`` removes every record,
      or ``"scoped"`` for a store shared by several users, whose ``clear``
      removes only expired records.
    - :attr:`atomic_take` is ``True`` unless ``take`` cannot be atomic; a
      store that sets it ``False`` skips the race cases and leaves the gap
      uncovered.

    Implement :meth:`open_handle` (and :meth:`close_handle`) to run the
    independent-handle cases. A store must keep ``created_at`` to at least
    the millisecond.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """
    atomic_take: ClassVar[bool] = True
    """``True`` unless ``take`` cannot be atomic; ``False`` skips the race cases and names the gap.
    """
    clear_scope: ClassVar[Literal["all", "scoped"]] = "all"
    """``"all"`` when ``clear`` removes every record, ``"scoped"`` when it removes only expired
    ones.
    """

    async def make_store(self) -> AuthRequestStorage:
        """Return a fresh, empty store."""
        raise NotImplementedError

    async def open_handle(self, store: AuthRequestStorage) -> AuthRequestStorage:
        """Open another handle on the store ``store`` uses."""
        raise NotImplementedError

    async def close_handle(self, store: AuthRequestStorage) -> None:
        """Close a store :meth:`make_store` or :meth:`open_handle` returned."""

    def _record(self, **overrides: Any) -> AuthRequestRecord:
        record = AuthRequestRecord(
            code_verifier=Secret("verifier-1"),
            return_to="/dashboard",
            scope="openid profile",
            max_age=300,
            scope_forwarded=True,
            replaces_session=Secret("session-1"),
            created_at=self._now(),
        )
        return replace(record, **overrides)

    def _now(self) -> datetime:
        """The clock's time to whole milliseconds, the precision a store must keep."""
        now = self.clock.now()
        return now.replace(microsecond=now.microsecond // 1000 * 1000)

    @asynccontextmanager
    async def _store(self) -> AsyncGenerator[AuthRequestStorage]:
        store = await self.make_store()
        try:
            yield store
        finally:
            await self.close_handle(store)

    async def _verifier(self, store: AuthRequestStorage, state: str) -> str:
        found = await store.get(state)
        assert found is not None
        return secret_text(found.code_verifier, "AuthRequestRecord.code_verifier")

    async def test_get_returns_none_for_an_unknown_state(self) -> None:
        """Returns None for an unknown state [contract:auth-request-storage/set-get-delete/returns-null-unknown-state]."""
        async with self._store() as store:
            assert await store.get("no-such-state") is None

    async def test_round_trips_every_field(self) -> None:
        """Round-trips every field of a stored record [contract:auth-request-storage/set-get-delete/round-trips-every-field-stored]."""
        async with self._store() as store:
            stored = self._record()
            await store.set("state-1", stored)
            _assert_same(await store.get("state-1"), stored)

    async def test_keeps_a_recorded_max_age_of_none(self) -> None:
        """Returns a recorded max_age of None as None, not as ABSENT [contract:auth-request-storage/set-get-delete/returns-recorded-maxage-null-null]."""
        async with self._store() as store:
            stored = self._record(max_age=None, scope_forwarded=False)
            await store.set("state-1", stored)
            found = await store.get("state-1")
            assert found is not None
            assert found.max_age is None, (
                "None records a sign-in that carried no max_age; ABSENT makes the callback fall"
                " back to its own pinned max_age"
            )
            _assert_same(found, stored)

    async def test_keeps_states_independent(self) -> None:
        """Keeps records under different states independent [contract:auth-request-storage/set-get-delete/keeps-records-under-different-states]."""
        async with self._store() as store:
            await store.set("state-1", self._record(code_verifier=Secret("verifier-1")))
            await store.set("state-2", self._record(code_verifier=Secret("verifier-2")))
            assert await self._verifier(store, "state-1") == "verifier-1"
            assert await self._verifier(store, "state-2") == "verifier-2"

    async def test_deletes_one_record(self) -> None:
        """Deletes one record and leaves the others [contract:auth-request-storage/set-get-delete/deletes-record-leaves-others]."""
        async with self._store() as store:
            await store.set("state-1", self._record())
            await store.set("state-2", self._record())
            await store.delete("state-1")
            assert await store.get("state-1") is None
            assert await store.get("state-2") is not None, "delete must remove only the named state"

    async def test_clears_every_record(self) -> None:
        """Clears every record [contract:auth-request-storage/set-get-delete/clears-every-record]."""
        if self.clear_scope != "all":
            pytest.skip('clear removes only expired records (clear_scope is "scoped")')
        async with self._store() as store:
            await store.set("state-1", self._record())
            await store.set("state-2", self._record())
            await store.clear()
            assert await store.get("state-1") is None
            assert await store.get("state-2") is None

    async def test_scoped_clear_leaves_records_in_progress(self) -> None:
        """Leaves every in-progress record in place (clear_scope "scoped") [contract:auth-request-storage/set-get-delete/leaves-every-progress-record-place]."""
        if self.clear_scope != "scoped":
            pytest.skip('clear removes every record (clear_scope is "all")')
        async with self._store() as store:
            first = self._record(code_verifier=Secret("verifier-1"))
            second = self._record(code_verifier=Secret("verifier-2"))
            await store.set("state-1", first)
            await store.set("state-2", second)
            await store.clear()
            message = (
                "clear() on a shared store must not cancel another user's sign-in that is still"
                " in progress"
            )
            _assert_same(await store.get("state-2"), second, message)
            _assert_same(await store.take("state-1"), first, message)

    async def test_scoped_clear_removes_expired_records(self) -> None:
        """Removes a record past any lifetime (clear_scope "scoped") [contract:auth-request-storage/set-get-delete/removes-record-past-any-lifetime]."""
        if self.clear_scope != "scoped":
            pytest.skip('clear removes every record (clear_scope is "all")')
        async with self._store() as store:
            await store.set("expired", self._record(created_at=_EPOCH))
            await store.clear()
            assert await store.get("expired") is None, (
                "a scoped clear() must still remove expired records"
            )

    async def test_take_is_implemented(self) -> None:
        """Is implemented [contract:auth-request-storage/take/implemented]."""
        async with self._store() as store:
            assert callable(getattr(store, "take", None)), (
                "take is required: the client claims each record with it. Implement it"
                " atomically, or set atomic_take = False to record that it cannot be."
            )

    async def test_take_returns_and_removes_the_record(self) -> None:
        """Returns the record and removes it [contract:auth-request-storage/take/returns-record-removes]."""
        async with self._store() as store:
            stored = self._record()
            await store.set("state-1", stored)
            _assert_same(await store.take("state-1"), stored)
            assert await store.get("state-1") is None, "a taken record must not be readable again"
            assert await store.take("state-1") is None

    async def test_take_returns_none_for_an_unknown_state(self) -> None:
        """Returns None for an unknown state [contract:auth-request-storage/take/returns-null-unknown-state]."""
        async with self._store() as store:
            assert await store.take("no-such-state") is None

    def _require_atomic_take(self) -> None:
        if not self.atomic_take:
            pytest.skip("take is not atomic (atomic_take is False)")

    async def test_take_hands_a_record_to_one_caller(self) -> None:
        """Hands one record to exactly one of the concurrent takes [contract:auth-request-storage/take/hands-record-exactly-n-concurrent]."""
        self._require_atomic_take()
        async with self._store() as store:
            stored = self._record()
            await store.set("state-1", stored)

            async def take(_: int) -> AuthRequestRecord | None:
                return await store.take("state-1")

            winners = [result for result in await race(take) if result is not None]
            assert len(winners) == 1, (
                "a state is single-use: callbacks racing on it must not each receive the PKCE"
                " verifier"
            )
            _assert_same(winners[0], stored)
            assert await store.get("state-1") is None

    async def test_take_hands_each_record_to_its_own_taker(self) -> None:
        """Hands each record to its own taker when two states are taken concurrently [contract:auth-request-storage/take/hands-each-record-own-taker]."""
        self._require_atomic_take()
        async with self._store() as store:
            await store.set("state-1", self._record(code_verifier=Secret("verifier-1")))
            await store.set("state-2", self._record(code_verifier=Secret("verifier-2")))
            first, second = await asyncio.gather(store.take("state-1"), store.take("state-2"))
            assert first is not None
            assert second is not None
            assert secret_text(first.code_verifier, "code_verifier") == "verifier-1"
            assert secret_text(second.code_verifier, "code_verifier") == "verifier-2"

    async def test_take_not_atomic(self) -> None:
        """Names the gap of a store whose take is not atomic; never passes [contract:auth-request-storage/take-not-implemented-two-callbacks]."""
        if self.atomic_take:
            pytest.skip("take is atomic, as it should be")
        pytest.skip(
            "take is not atomic: two callbacks racing on one state can both redeem it"
            " (atomic_take is False)"
        )

    # Independent handles

    def _runs_handles(self) -> bool:
        return type(self).open_handle is not AuthRequestStorageContract.open_handle

    def _require_handles(self) -> None:
        if not self._runs_handles():
            pytest.skip("open_handle is not implemented")

    async def _with_handles(
        self,
        store: AuthRequestStorage,
        count: int,
        use: Callable[[list[AuthRequestStorage]], Awaitable[_T]],
    ) -> _T:
        handles: list[AuthRequestStorage] = []
        try:
            while len(handles) < count:
                handles.append(await self.open_handle(store))
            return await use(handles)
        finally:
            await asyncio.gather(*(self.close_handle(handle) for handle in handles))

    async def _write_through_closed_handle(
        self, store: AuthRequestStorage, record: AuthRequestRecord
    ) -> None:
        async def write(handles: list[AuthRequestStorage]) -> None:
            await handles[0].set("state-1", record)

        await self._with_handles(store, 1, write)

    async def test_independent_handles_not_covered(self) -> None:
        """Not run across independent handles (open_handle is not implemented) [contract:auth-request-storage/independent-handles-not-covered]."""
        if self._runs_handles():
            pytest.skip("the independent-handle cases run")
        pytest.skip("a record's survival and single redemption across workers is not covered")

    async def test_keeps_a_record_after_its_writer_closes(self) -> None:
        """Keeps a record written through one handle after that handle closes [contract:auth-request-storage/independent-handles/keeps-record-after-writer-closes]."""
        self._require_handles()
        async with self._store() as store:
            stored = self._record()
            await self._write_through_closed_handle(store, stored)

            async def read(handles: list[AuthRequestStorage]) -> AuthRequestRecord | None:
                return await handles[0].get("state-1")

            _assert_same(
                await self._with_handles(store, 1, read),
                stored,
                "a record must outlive the worker connection that wrote it",
            )

    async def test_hands_a_record_to_one_of_several_handles(self) -> None:
        """Hands a record to exactly one of the independent handles taking it at once [contract:auth-request-storage/independent-handles/hands-record-exactly-n-handles]."""
        self._require_handles()
        self._require_atomic_take()
        async with self._store() as store:
            stored = self._record()
            await self._write_through_closed_handle(store, stored)

            async def take_all(handles: list[AuthRequestStorage]) -> list[AuthRequestRecord | None]:
                return list(await asyncio.gather(*(handle.take("state-1") for handle in handles)))

            results = await self._with_handles(store, CONCURRENT_CALLERS, take_all)
            winners = [result for result in results if result is not None]
            assert len(winners) == 1, (
                "workers with their own connections taking one state at once must not each"
                " receive the PKCE verifier"
            )
            _assert_same(winners[0], stored)

            async def read(handles: list[AuthRequestStorage]) -> AuthRequestRecord | None:
                return await handles[0].get("state-1")

            assert await self._with_handles(store, 1, read) is None, (
                "a taken record must be gone for every handle"
            )
