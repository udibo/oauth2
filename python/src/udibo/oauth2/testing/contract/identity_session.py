"""The ``revocable-session-service`` and ``listable-session-service`` contract suites."""

from __future__ import annotations

import asyncio
import dataclasses
import enum
from datetime import timedelta
from typing import ClassVar, Generic, Protocol, TypeVar

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.identity.session import (
    ListableSessionService,
    RevocableSessionService,
    SessionSummary,
)
from udibo.oauth2.testing.contract._base import CONCURRENT_CALLERS, contract_suite, store_time

__all__ = [
    "IdentitySessionContractState",
    "ListableSessionServiceContract",
    "RevocableSessionServiceContract",
]


class _RevocableListable(RevocableSessionService, ListableSessionService, Protocol):
    """A session service that both revokes and lists."""


S = TypeVar("S", bound=RevocableSessionService)


class IdentitySessionContractState(enum.StrEnum):
    """The state a session suite's ``add_session`` stores a session in."""

    LIVE = "live"
    """Usable."""
    REVOKED = "revoked"
    """Signed out."""
    EXPIRED = "expired"
    """Past its absolute lifetime."""
    IDLE_TIMED_OUT = "idle-timed-out"
    """Unused for longer than the idle timeout."""


class _SessionSuite(Generic[S]):
    clock: ClassVar[Clock] = SYSTEM_CLOCK
    user_id: ClassVar[str] = "user-1"
    other_user_id: ClassVar[str] = "user-2"

    async def make_service(self) -> S:
        """Return a fresh service with no sessions."""
        raise NotImplementedError

    def session_id(self, sequence: int) -> str:
        """Return the id of session number ``sequence``: distinct ids for each number."""
        return f"session-{sequence}"

    async def add_session(
        self,
        service: S,
        user_id: str,
        summary: SessionSummary,
        state: IdentitySessionContractState,
    ) -> None:
        """Store a session of ``user_id`` described by ``summary``, in ``state``."""
        raise NotImplementedError

    async def is_live(self, service: S, session_id: str) -> bool:
        """Whether the session is still live."""
        raise NotImplementedError

    async def _setup(self) -> S:
        assert self.user_id != self.other_user_id, "session fixture owners must be distinct"
        return await self.make_service()

    def _summary(self, sequence: int, last_seen_ago: timedelta | None = None) -> SessionSummary:
        now = store_time(self.clock)
        return SessionSummary(
            id=self.session_id(sequence),
            created_at=now - timedelta(minutes=1),
            last_seen_at=now - (timedelta(seconds=30) if last_seen_ago is None else last_seen_ago),
        )

    async def _add_live(self, service: S, user_id: str, sequence: int) -> None:
        await self.add_session(
            service, user_id, self._summary(sequence), IdentitySessionContractState.LIVE
        )

    async def _liveness(self, service: S, *sequences: int) -> list[bool]:
        return [await self.is_live(service, self.session_id(sequence)) for sequence in sequences]


@contract_suite
class RevocableSessionServiceContract(_SessionSuite[RevocableSessionService]):
    """The shared ``revocable-session-service`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_service`, :meth:`add_session` and :meth:`is_live`.
    Override :attr:`user_id`, :attr:`other_user_id` and :meth:`session_id`
    when the service only takes ids of its own format, such as UUIDs. The race
    case starts concurrent calls on one event loop, so it catches a
    read-then-write service but cannot prove every interleaving.
    """

    async def _seed(self, service: RevocableSessionService) -> None:
        for sequence in (1, 2, 3):
            await self._add_live(service, self.user_id, sequence)
        await self._add_live(service, self.other_user_id, 4)

    async def test_reports_zero_without_sessions(self) -> None:
        """Reports zero for users without sessions [contract:revocable-session-service/reports-zero-users-without-sessions]."""
        service = await self._setup()
        assert _count(await service.revoke_all_by_user(self.user_id)) == 0
        assert _count(await service.revoke_others(self.user_id, self.session_id(99))) == 0

    async def test_revoke_all_ends_every_session_of_the_user_once(self) -> None:
        """Revokes all of the selected user's sessions immediately and only once [contract:revocable-session-service/revokes-all-selected-users-sessions]."""
        service = await self._setup()
        await self._seed(service)
        assert _count(await service.revoke_all_by_user(self.user_id)) == 3
        assert await self._liveness(service, 1, 2, 3) == [False, False, False], (
            "revokes all of the selected user's sessions immediately"
        )
        assert await self.is_live(service, self.session_id(4)) is True, (
            "revoking one user's sessions must leave another user's live"
        )
        assert _count(await service.revoke_all_by_user(self.user_id)) == 0

    async def test_revoke_others_keeps_only_the_current_session(self) -> None:
        """Keeps only the selected current session and preserves another user's sessions [contract:revocable-session-service/keeps-only-selected-current-session]."""
        service = await self._setup()
        await self._seed(service)
        assert _count(await service.revoke_others(self.user_id, self.session_id(2))) == 2
        assert await self._liveness(service, 1, 3, 2, 4) == [False, False, True, True]
        assert _count(await service.revoke_others(self.user_id, self.session_id(2))) == 0

    async def test_foreign_kept_session_exempts_nothing(self) -> None:
        """A foreign kept session cannot exempt the selected user's sessions [contract:revocable-session-service/foreign-keepsessionid-cannot-exempt-selected]."""
        service = await self._setup()
        await self._seed(service)
        assert _count(await service.revoke_others(self.user_id, self.session_id(4))) == 3
        assert await self._liveness(service, 1, 2, 3, 4) == [False, False, False, True]

    async def test_concurrent_revocations_count_each_session_once(self) -> None:
        """Does not double-count concurrent revocations [contract:revocable-session-service/does-not-double-count-concurrent]."""
        service = await self._setup()
        await self._seed(service)
        counts = await asyncio.gather(
            *(service.revoke_all_by_user(self.user_id) for _ in range(CONCURRENT_CALLERS))
        )
        for count in counts:
            _count(count)
        assert sum(counts) == 3, "concurrent revocation counts must not count a live session twice"
        assert await self._liveness(service, 1, 2, 3, 4) == [False, False, False, True]


@contract_suite
class ListableSessionServiceContract(_SessionSuite[_RevocableListable]):
    """The shared ``listable-session-service`` cases. Subclass it as a pytest test class.

    The service both revokes and lists sessions. Implement and override as
    for :class:`RevocableSessionServiceContract`. Ended sessions may be kept
    or deleted: the cases only require that they are not listed. A row may
    leave out ``user_agent`` and ``location``; when it has them they must be
    the stored values.
    """

    async def _listed(self, service: _RevocableListable, user_id: str) -> list[str]:
        return [row.id for row in await service.list_by_user(user_id)]

    async def test_lists_nothing_without_live_sessions(self) -> None:
        """Returns an empty list for a user without live sessions [contract:listable-session-service/returns-empty-list-user-without]."""
        service = await self._setup()
        assert await service.list_by_user(self.user_id) == []

    async def test_lists_the_owners_live_sessions_most_recent_first(self) -> None:
        """Lists only the owner's live sessions in most-recently-active order [contract:listable-session-service/lists-only-owners-live-sessions]."""
        service = await self._setup()
        oldest = self._summary(1)
        newest = dataclasses.replace(
            self._summary(2, timedelta(seconds=1)),
            user_agent="contract-browser",
            location="Example City, US",
        )
        middle = self._summary(3, timedelta(seconds=2))
        for value in (oldest, newest, middle):
            await self.add_session(service, self.user_id, value, IdentitySessionContractState.LIVE)
        ended = (
            IdentitySessionContractState.REVOKED,
            IdentitySessionContractState.EXPIRED,
            IdentitySessionContractState.IDLE_TIMED_OUT,
        )
        for index, state in enumerate(ended):
            await self.add_session(service, self.user_id, self._summary(index + 5), state)
        await self._add_live(service, self.other_user_id, 4)
        rows = await service.list_by_user(self.user_id)
        assert [row.id for row in rows] == [
            self.session_id(2),
            self.session_id(3),
            self.session_id(1),
        ], "lists must exclude foreign and ended sessions and sort by last activity"
        for row, expected in zip(rows, (newest, middle, oldest), strict=True):
            assert row.created_at == expected.created_at
            assert row.last_seen_at == expected.last_seen_at
            _assert_no_secrets(row)
            if row.user_agent is not None:
                assert row.user_agent == expected.user_agent
            if row.location is not None:
                assert row.location == expected.location
        assert await self._listed(service, self.other_user_id) == [self.session_id(4)]

    async def test_revoked_sessions_leave_the_list_at_once(self) -> None:
        """Removes revoked sessions from the authoritative list immediately [contract:listable-session-service/removes-revoked-sessions-from-authoritative]."""
        service = await self._setup()
        await self._add_live(service, self.user_id, 1)
        await self._add_live(service, self.user_id, 2)
        await self._add_live(service, self.other_user_id, 4)
        assert _count(await service.revoke_others(self.user_id, self.session_id(1))) == 1
        assert await self._listed(service, self.user_id) == [self.session_id(1)]
        assert await self.is_live(service, self.session_id(2)) is False
        assert _count(await service.revoke_all_by_user(self.user_id)) == 1
        assert await service.list_by_user(self.user_id) == []
        assert await self._listed(service, self.other_user_id) == [self.session_id(4)]


def _assert_no_secrets(row: object) -> None:
    assert type(row) is SessionSummary, (
        "session summaries must not expose secret/hash or token material: list plain"
        " SessionSummary rows, not a subclass that can carry more"
    )


def _count(value: object) -> object:
    assert type(value) is int, "a count must be an int, not a bool or another number"
    return value
