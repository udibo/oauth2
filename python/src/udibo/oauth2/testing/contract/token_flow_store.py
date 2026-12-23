"""The ``token-flow-store`` contract suite: ``TokenFlowStore``."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import replace
from datetime import datetime, timedelta
from typing import ClassVar

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.identity.token_flow import TokenFlowRecord, TokenFlowStore
from udibo.oauth2.testing.contract._base import CONCURRENT_CALLERS, contract_suite, race, store_time

__all__ = ["TokenFlowStoreContract"]

_PURPOSE = "password-reset"
_OTHER_PURPOSE = "email-verification"
_DATA = {
    "email": "user@example.com",
    "binding": "a-sign-in-link-binding",
    "nested": {"list": [1, "two"]},
}


@contract_suite
class TokenFlowStoreContract:
    """The shared ``token-flow-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`. Token hashes are unique per test, so the
    stores may share one database.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """
    subject: ClassVar[str] = "user-1"
    """The subject the suite's tokens are for."""
    other_subject: ClassVar[str] = "user-2"
    """A second subject, distinct from ``subject``."""

    async def make_store(self) -> TokenFlowStore:
        """Return a store; it need not be empty."""
        raise NotImplementedError

    async def _setup(self) -> tuple[TokenFlowStore, str]:
        return await self.make_store(), uuid.uuid4().hex

    def _record(
        self,
        token_hash: str,
        *,
        subject: str | None = None,
        purpose: str = _PURPOSE,
        expires_in: timedelta = timedelta(minutes=1),
    ) -> TokenFlowRecord:
        now = store_time(self.clock)
        return TokenFlowRecord(
            token_hash=token_hash,
            purpose=purpose,
            subject=self.subject if subject is None else subject,
            expires_at=now + expires_in,
            created_at=now,
        )

    @staticmethod
    def _assert_round_trip(fetched: TokenFlowRecord | None, saved: TokenFlowRecord) -> None:
        assert fetched is not None, "a saved record must be readable back"
        assert fetched.token_hash == saved.token_hash
        assert fetched.purpose == saved.purpose
        assert fetched.subject == saved.subject
        assert fetched.data == saved.data, (
            "the service binds links through data: a dropped binding turns a browser-bound link"
            " into an unbound one"
        )
        assert fetched.expires_at == saved.expires_at
        assert fetched.created_at == saved.created_at
        assert fetched.consumed_at is None

    async def _consumed_at(self, store: TokenFlowStore, token_hash: str) -> datetime | None:
        record = await store.get(token_hash)
        return None if record is None else record.consumed_at

    # save / get

    async def test_get_answers_none_for_an_unknown_hash(self) -> None:
        """Returns nothing for an unknown token hash [contract:token-flow-store/save-get/returns-null-unknown-token-hash]."""
        store, run = await self._setup()
        assert await store.get(f"hash-unknown-{run}") is None

    async def test_round_trips_every_field(self) -> None:
        """Round-trips every field of a saved record [contract:token-flow-store/save-get/round-trips-every-field-saved]."""
        store, run = await self._setup()
        saved = replace(self._record(f"hash-1-{run}"), data=_DATA)
        await store.save(saved)
        self._assert_round_trip(await store.get(saved.token_hash), saved)

    async def test_returns_an_expired_record(self) -> None:
        """Returns an expired record rather than hiding it [contract:token-flow-store/save-get/returns-expired-record-rather-than]."""
        store, run = await self._setup()
        saved = self._record(f"hash-expired-{run}", expires_in=timedelta(seconds=-1))
        await store.save(saved)
        assert await store.get(saved.token_hash) is not None, (
            "expiry is the service's call: it reports `expired` distinctly from `invalid`, which"
            " it cannot do if the store swallows the row"
        )

    async def test_keeps_different_hashes_apart(self) -> None:
        """Keeps records with different hashes independent [contract:token-flow-store/save-get/keeps-records-different-hashes-independent]."""
        store, run = await self._setup()
        first, second = f"hash-1-{run}", f"hash-2-{run}"
        await store.save(self._record(first))
        await store.save(self._record(second))
        for token_hash in (first, second):
            record = await store.get(token_hash)
            assert record is not None
            assert record.token_hash == token_hash

    # mark_consumed

    async def test_mark_consumed_claims_and_stamps(self) -> None:
        """Claims a live record and stamps it [contract:token-flow-store/markconsumed/claims-live-record-stamps]."""
        store, run = await self._setup()
        token_hash = f"hash-1-{run}"
        await store.save(self._record(token_hash))
        consumed_at = store_time(self.clock)
        assert await store.mark_consumed(token_hash, consumed_at) is True
        assert await self._consumed_at(store, token_hash) == consumed_at

    async def test_mark_consumed_refuses_a_second_claim(self) -> None:
        """Refuses a record already consumed, keeping the first stamp [contract:token-flow-store/markconsumed/refuses-record-already-consumed-keeping]."""
        store, run = await self._setup()
        token_hash = f"hash-1-{run}"
        await store.save(self._record(token_hash))
        first = store_time(self.clock)
        await store.mark_consumed(token_hash, first)
        assert await store.mark_consumed(token_hash, first + timedelta(seconds=5)) is False
        assert await self._consumed_at(store, token_hash) == first, (
            "a losing claim must not overwrite the winner's record"
        )

    async def test_mark_consumed_refuses_an_unknown_hash(self) -> None:
        """Refuses an unknown token hash [contract:token-flow-store/markconsumed/refuses-unknown-token-hash]."""
        store, run = await self._setup()
        assert await store.mark_consumed(f"hash-unknown-{run}", store_time(self.clock)) is False

    async def test_mark_consumed_claims_once_among_racers(self) -> None:
        """Claims a token for exactly one of N concurrent redemptions [contract:token-flow-store/markconsumed/claims-token-exactly-n-concurrent]."""
        store, run = await self._setup()
        token_hash = f"hash-1-{run}"
        await store.save(self._record(token_hash))
        now = store_time(self.clock)
        results = await race(
            lambda caller: store.mark_consumed(token_hash, now + timedelta(milliseconds=caller))
        )
        assert results.count(True) == 1, (
            "a link is single-use: requests racing one link must not each be told they claimed it"
        )

    async def test_mark_consumed_claims_two_different_tokens(self) -> None:
        """Claims both tokens when two different ones are redeemed concurrently [contract:token-flow-store/markconsumed/claims-both-tokens-two-different]."""
        store, run = await self._setup()
        first, second = f"hash-1-{run}", f"hash-2-{run}"
        await store.save(self._record(first))
        await store.save(self._record(second))
        now = store_time(self.clock)
        results = await asyncio.gather(
            store.mark_consumed(first, now), store.mark_consumed(second, now)
        )
        assert list(results) == [True, True]
        assert await self._consumed_at(store, first) is not None, (
            "neither stamp may be lost to the other's stale read"
        )
        assert await self._consumed_at(store, second) is not None, (
            "neither stamp may be lost to the other's stale read"
        )

    # replace_pending

    async def test_replace_pending_round_trips_every_field(self) -> None:
        """Round-trips every field of the new record [contract:token-flow-store/replacepending/round-trips-every-field-new]."""
        store, run = await self._setup()
        await store.save(self._record(f"hash-old-{run}"))
        now = store_time(self.clock)
        replacement = replace(
            self._record(f"hash-new-{run}"),
            expires_at=now + timedelta(minutes=2),
            created_at=now - timedelta(seconds=1),
            data=_DATA,
        )
        await store.replace_pending(replacement)
        self._assert_round_trip(await store.get(replacement.token_hash), replacement)

    async def test_replace_pending_replaces_the_pairs_pending_records(self) -> None:
        """Replaces the pair's pending records with the new one [contract:token-flow-store/replacepending/replaces-pairs-pending-records-new]."""
        store, run = await self._setup()
        old, new = f"hash-old-{run}", f"hash-new-{run}"
        await store.save(self._record(old))
        await store.replace_pending(self._record(new))
        assert await store.get(old) is None
        assert await store.get(new) is not None

    async def test_replace_pending_keeps_consumed_and_other_records(self) -> None:
        """Keeps consumed records, other subjects and other purposes [contract:token-flow-store/replacepending/keeps-consumed-records-other-subjects]."""
        store, run = await self._setup()
        used = f"hash-used-{run}"
        await store.save(self._record(used))
        assert await store.mark_consumed(used, store_time(self.clock)) is True
        other_subject, other_purpose = f"hash-other-subject-{run}", f"hash-other-purpose-{run}"
        await store.save(self._record(other_subject, subject=self.other_subject))
        await store.save(self._record(other_purpose, purpose=_OTHER_PURPOSE))
        await store.replace_pending(self._record(f"hash-new-{run}"))
        assert await self._consumed_at(store, used) is not None, (
            "a consumed record must survive so inspect() can answer `consumed`"
        )
        assert await store.get(other_subject) is not None
        assert await store.get(other_purpose) is not None

    async def test_replace_pending_leaves_one_pending_among_racers(self) -> None:
        """Leaves exactly one of N concurrent replacements pending [contract:token-flow-store/replacepending/leaves-exactly-n-concurrent-replacements]."""
        store, run = await self._setup()
        await race(lambda caller: store.replace_pending(self._record(f"hash-racer-{caller}-{run}")))
        pending = 0
        for caller in range(CONCURRENT_CALLERS):
            stored = await store.get(f"hash-racer-{caller}-{run}")
            if stored is not None and stored.consumed_at is None:
                pending += 1
        assert pending == 1, (
            "each replacement invalidates the others: interleaved deletes and inserts leave"
            " several live links to one mailbox"
        )

    # delete_by_subject

    async def test_delete_by_subject_drops_the_pairs_pending_tokens(self) -> None:
        """Drops the pending tokens for one (purpose, subject) [contract:token-flow-store/deletebysubject/drops-pending-tokens]."""
        store, run = await self._setup()
        first, second = f"hash-1-{run}", f"hash-2-{run}"
        await store.save(self._record(first))
        await store.save(self._record(second))
        await store.delete_by_subject(_PURPOSE, self.subject)
        assert await store.get(first) is None
        assert await store.get(second) is None

    async def test_delete_by_subject_leaves_other_pairs(self) -> None:
        """Leaves other subjects and other purposes alone [contract:token-flow-store/deletebysubject/leaves-other-subjects-other-purposes]."""
        store, run = await self._setup()
        mine = f"hash-mine-{run}"
        other_subject, other_purpose = f"hash-other-subject-{run}", f"hash-other-purpose-{run}"
        await store.save(self._record(mine))
        await store.save(self._record(other_subject, subject=self.other_subject))
        await store.save(self._record(other_purpose, purpose=_OTHER_PURPOSE))
        await store.delete_by_subject(_PURPOSE, self.subject)
        assert await store.get(mine) is None
        assert await store.get(other_subject) is not None, "another subject's token must survive"
        assert await store.get(other_purpose) is not None, (
            "the same subject's token for another purpose must survive"
        )

    async def test_delete_by_subject_is_a_no_op_without_tokens(self) -> None:
        """Is a no-op when the pair has no tokens [contract:token-flow-store/deletebysubject/no-op-pair-has-no]."""
        store, run = await self._setup()
        token_hash = f"hash-1-{run}"
        await store.save(self._record(token_hash))
        await store.delete_by_subject(_PURPOSE, self.other_subject)
        assert await store.get(token_hash) is not None

    async def test_delete_by_subject_keeps_a_consumed_record(self) -> None:
        """Keeps an already-consumed record so it still reads as consumed [contract:token-flow-store/deletebysubject/keeps-already-consumed-record-so]."""
        store, run = await self._setup()
        used, pending = f"hash-used-{run}", f"hash-pending-{run}"
        await store.save(self._record(used))
        await store.save(self._record(pending))
        assert await store.mark_consumed(used, store_time(self.clock)) is True
        await store.delete_by_subject(_PURPOSE, self.subject)
        assert await store.get(pending) is None, "the pending token must be dropped"
        record = await store.get(used)
        assert record is not None, (
            "a consumed record must survive so inspect() can answer `consumed` rather than the"
            " generic `invalid`"
        )
        assert record.consumed_at is not None, (
            "the surviving record must still carry its consumed_at stamp"
        )
