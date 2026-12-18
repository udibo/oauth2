"""The ``otp-store`` contract suite: ``OtpStore``."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import replace
from datetime import datetime, timedelta
from typing import ClassVar

import pytest

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.identity.otp import EmailOtpService, OtpRecord, OtpStore, VerifyOtpResult
from udibo.oauth2.secret import Secret
from udibo.oauth2.testing.contract._base import contract_suite, race, store_time

__all__ = ["OtpStoreContract"]

_EMAIL = "user@example.com"
_OTHER_EMAIL = "other@example.com"
_THIRD_EMAIL = "third@example.com"
_PURPOSE = "signin"
_OTHER_PURPOSE = "step-up"
_THIRD_PURPOSE = "email-change"
_SECOND = timedelta(seconds=1)


@contract_suite
class OtpStoreContract:
    """The shared ``otp-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`. A store that keeps one code per (email,
    purpose), replacing it on each send, sets :attr:`one_active_code`: it
    then runs the cases for that design instead of the overlapping-code ones.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """
    one_active_code: ClassVar[bool] = False
    """Whether the store keeps one code per email and purpose, replacing it on each send."""

    async def make_store(self) -> OtpStore:
        """Return a fresh, empty store."""
        raise NotImplementedError

    def _record(
        self,
        *,
        email: str = _EMAIL,
        purpose: str = _PURPOSE,
        created_in: timedelta = timedelta(0),
        expires_in: timedelta = timedelta(minutes=10),
        code_hash: str = "hash",
        max_attempts: int = 5,
    ) -> OtpRecord:
        now = store_time(self.clock)
        return OtpRecord(
            id=str(uuid.uuid4()),
            email=email,
            purpose=purpose,
            code_hash=code_hash,
            expires_at=now + expires_in,
            attempts=0,
            max_attempts=max_attempts,
            created_at=now + created_in,
        )

    async def _active_id(
        self, store: OtpStore, email: str = _EMAIL, purpose: str = _PURPOSE
    ) -> str | None:
        found = await store.find_active(email, purpose)
        return None if found is None else found.id

    def _many_codes(self) -> None:
        if self.one_active_code:
            pytest.skip("a store keeping one code per pair runs the one-code case instead")

    def _one_code(self) -> None:
        if not self.one_active_code:
            pytest.skip("runs for a store keeping one code per pair (one_active_code)")

    # create / find_active

    async def test_find_active_answers_none_without_a_code(self) -> None:
        """Returns nothing when the pair has no code [contract:otp-store/create-findactive/returns-null-pair-has-no]."""
        store = await self.make_store()
        assert await store.find_active(_EMAIL, _PURPOSE) is None

    async def test_round_trips_every_field(self) -> None:
        """Round-trips every field of a created record [contract:otp-store/create-findactive/round-trips-every-field-created]."""
        store = await self.make_store()
        created = self._record(code_hash="hash-1", max_attempts=3)
        await store.create(created)
        found = await store.find_active(_EMAIL, _PURPOSE)
        assert found is not None, "a created record must be findable"
        assert found.id == created.id
        assert found.email == created.email
        assert found.purpose == created.purpose
        assert found.code_hash == created.code_hash
        assert found.expires_at == created.expires_at
        assert found.attempts == 0
        assert found.max_attempts == 3

    async def test_finds_the_most_recently_created_code(self) -> None:
        """Returns the most recently created active record [contract:otp-store/create-findactive/returns-most-recently-created-active]."""
        store = await self.make_store()
        older = self._record(created_in=-_SECOND, code_hash="old")
        newer = self._record(code_hash="new")
        await store.create(older)
        await store.create(newer)
        assert await self._active_id(store) == newer.id, "a re-send supersedes the code before it"

    async def test_one_code_replaces_the_pairs_code(self) -> None:
        """Replaces the pair's active code (one_active_code) [contract:otp-store/create-findactive/replaces-pairs-active-code]."""
        self._one_code()
        store = await self.make_store()
        older = self._record(created_in=-_SECOND, code_hash="old")
        newer = self._record(code_hash="new")
        other = self._record(purpose=_OTHER_PURPOSE)
        await store.create(older)
        await store.create(other)
        await store.create(newer)
        assert await store.consume(older.id, None) is False, (
            "one_active_code declares that a new code replaces the pair's code; this store kept"
            " the older one active"
        )
        assert await self._active_id(store) == newer.id
        assert await self._active_id(store, purpose=_OTHER_PURPOSE) == other.id

    async def test_one_code_finds_the_code_created_last(self) -> None:
        """A one-code store returns the code created last, whatever its created_at [contract:otp-store/create-findactive/store-keeping-code-per-pair]."""
        self._one_code()
        store = await self.make_store()
        first = self._record(created_in=_SECOND)
        last = self._record()
        await store.create(first)
        await store.create(last)
        assert await self._active_id(store) == last.id, (
            "there is no other code to order the last one against"
        )
        assert await store.consume(first.id, None) is False

    async def test_finds_the_greatest_created_at_not_the_last_inserted(self) -> None:
        """Returns the greatest created_at, not the last inserted [contract:otp-store/create-findactive/returns-greatest-createdat-not-last]."""
        self._many_codes()
        store = await self.make_store()
        higher = self._record()
        lower = self._record(created_in=-_SECOND)
        await store.create(higher)
        await store.create(lower)
        assert await self._active_id(store) == higher.id, (
            "verify consumes the record find_active returns and consume retires records created"
            " no later than it; ordering by insertion under clock drift leaves the other code"
            " redeemable"
        )

    async def test_finds_an_expired_code(self) -> None:
        """Returns an expired record rather than hiding it [contract:otp-store/create-findactive/returns-expired-record-rather-than]."""
        store = await self.make_store()
        await store.create(self._record(expires_in=-_SECOND))
        assert await store.find_active(_EMAIL, _PURPOSE) is not None, (
            "expiry is the service's call: it reports `expired` distinctly from `invalid`, which"
            " it cannot do if the store swallows the row"
        )

    async def test_scopes_lookups_by_email_and_purpose(self) -> None:
        """Scopes lookups by email and by purpose [contract:otp-store/create-findactive/scopes-lookups-email-purpose]."""
        store = await self.make_store()
        await store.create(self._record())
        assert await store.find_active(_OTHER_EMAIL, _PURPOSE) is None
        assert await store.find_active(_EMAIL, _OTHER_PURPOSE) is None

    # consume

    async def test_consume_claims_once_among_racers(self) -> None:
        """Claims an active code for exactly one of N concurrent consumers [contract:otp-store/consume/claims-active-code-exactly-n]."""
        store = await self.make_store()
        created = self._record()
        await store.create(created)
        results = await race(lambda _: store.consume(created.id, None))
        assert results.count(True) == 1, (
            "a code is single-use: consumers racing one code must not each be told they claimed it"
        )
        assert await store.consume(str(uuid.uuid4()), None) is False

    async def test_consume_takes_the_code_out_of_the_active_set(self) -> None:
        """Takes the record out of the active set [contract:otp-store/consume/takes-record-out-active-set]."""
        store = await self.make_store()
        created = self._record()
        await store.create(created)
        await store.consume(created.id, None)
        assert await store.find_active(_EMAIL, _PURPOSE) is None

    async def test_consume_retires_every_older_code(self) -> None:
        """Retires every older active code for the pair [contract:otp-store/consume/retires-every-older-active-code]."""
        store = await self.make_store()
        oldest = self._record(created_in=-2 * _SECOND)
        older = self._record(created_in=-_SECOND)
        newest = self._record()
        for record in (oldest, older, newest):
            await store.create(record)
        assert await store.consume(newest.id, None) is True
        assert await store.find_active(_EMAIL, _PURPOSE) is None, (
            "a sign-in with the newest code must end the older codes' window; otherwise each"
            " stays redeemable until it expires"
        )
        assert await store.consume(older.id, None) is False
        assert await store.consume(oldest.id, None) is False

    async def test_consume_leaves_a_newer_code_active(self) -> None:
        """Leaves a code newer than the claimed one active [contract:otp-store/consume/leaves-code-newer-than-claimed]."""
        self._many_codes()
        store = await self.make_store()
        claimed = self._record(created_in=-_SECOND)
        newer = self._record()
        await store.create(claimed)
        await store.create(newer)
        assert await store.consume(claimed.id, None) is True
        assert await self._active_id(store) == newer.id, (
            "a code a concurrent request minted after the claimed one is not older than it and"
            " must survive"
        )

    async def test_consume_retires_nothing_when_the_claim_fails(self) -> None:
        """Retires nothing when the claim fails [contract:otp-store/consume/retires-nothing-claim-fails]."""
        self._many_codes()
        store = await self.make_store()
        older = self._record(created_in=-_SECOND)
        discarded = self._record()
        await store.create(older)
        await store.create(discarded)
        await store.invalidate_by_id(discarded.id)
        assert await store.consume(discarded.id, None) is False
        assert await self._active_id(store) == older.id, (
            "only a successful claim retires older codes; a stale or repeated consume must leave"
            " the delivered code usable"
        )

    async def test_one_code_consume_claims_only_the_current_code(self) -> None:
        """A one-code store has no code beside the claimed one: a replaced code reads as invalid [contract:otp-store/consume/store-keeping-code-per-pair]."""
        self._one_code()
        store = await self.make_store()
        replaced = self._record()
        current = self._record(created_in=_SECOND)
        await store.create(replaced)
        await store.create(current)
        assert await store.consume(replaced.id, None) is False, (
            "a re-send replaces the code a sign-in is verifying, so that sign-in reports invalid"
        )
        assert await store.consume(current.id, None) is True
        assert await store.find_active(_EMAIL, _PURPOSE) is None

    async def test_consume_leaves_other_pairs_active(self) -> None:
        """Leaves other emails and other purposes active [contract:otp-store/consume/leaves-other-emails-other-purposes]."""
        store = await self.make_store()
        claimed = self._record()
        others = [
            self._record(email=_OTHER_EMAIL, created_in=-_SECOND),
            self._record(email=_THIRD_EMAIL, created_in=_SECOND),
            self._record(purpose=_OTHER_PURPOSE, created_in=-_SECOND),
            self._record(purpose=_THIRD_PURPOSE, created_in=_SECOND),
        ]
        for other in others:
            await store.create(other)
        await store.create(claimed)
        assert await store.consume(claimed.id, None) is True
        for other in others:
            assert await self._active_id(store, other.email, other.purpose) == other.id, (
                "a claim retires only the claimed pair's older codes; a code for another email or"
                " purpose, older or newer, stays active"
            )

    async def test_consume_ignores_an_unknown_id(self) -> None:
        """Is a no-op for an unknown id [contract:otp-store/consume/no-op-unknown-id]."""
        store = await self.make_store()
        created = self._record()
        await store.create(created)
        await store.consume(str(uuid.uuid4()), None)
        assert await self._active_id(store) == created.id

    # invalidate_by_id

    async def test_invalidate_by_id_deactivates_only_that_code(self) -> None:
        """Deactivates only the named record [contract:otp-store/invalidatebyid/deactivates-only-named-record]."""
        self._many_codes()
        store = await self.make_store()
        undelivered = self._record()
        previous = self._record(created_in=-_SECOND)
        await store.create(previous)
        await store.create(undelivered)
        await store.invalidate_by_id(undelivered.id)
        assert await self._active_id(store) == previous.id, (
            "discarding an undeliverable code must not take a concurrent request's code with it"
        )

    async def test_one_code_invalidate_by_id_leaves_no_code(self) -> None:
        """A one-code store has no older code to keep when a later send fails [contract:otp-store/invalidatebyid/store-keeping-code-per-pair]."""
        self._one_code()
        store = await self.make_store()
        replaced = self._record()
        failed = self._record(created_in=_SECOND)
        await store.create(replaced)
        await store.create(failed)
        await store.invalidate_by_id(failed.id)
        assert await store.find_active(_EMAIL, _PURPOSE) is None, (
            "discarding the failed send leaves no code the user can enter"
        )
        assert await store.consume(replaced.id, None) is False
        assert await store.consume(failed.id, None) is False

    async def test_invalidate_by_id_leaves_a_newer_code(self) -> None:
        """Leaves a newer code active [contract:otp-store/invalidatebyid/leaves-newer-code-active]."""
        store = await self.make_store()
        older = self._record(created_in=-_SECOND)
        newer = self._record()
        await store.create(older)
        await store.create(newer)
        await store.invalidate_by_id(older.id)
        assert await self._active_id(store) == newer.id, (
            "a slow failed send discards its own code, never the code a retry has since delivered"
        )

    async def test_invalidate_by_id_ignores_an_unknown_id(self) -> None:
        """Is a no-op for an unknown id [contract:otp-store/invalidatebyid/no-op-unknown-id]."""
        store = await self.make_store()
        created = self._record()
        await store.create(created)
        await store.invalidate_by_id(str(uuid.uuid4()))
        assert await self._active_id(store) == created.id

    # invalidate

    async def test_invalidate_deactivates_the_pairs_codes(self) -> None:
        """Deactivates every active code for the pair [contract:otp-store/invalidate/deactivates-every-active-code-pair]."""
        store = await self.make_store()
        await store.create(self._record(created_in=-_SECOND))
        await store.create(self._record())
        await store.invalidate(_EMAIL, _PURPOSE)
        assert await store.find_active(_EMAIL, _PURPOSE) is None

    async def test_invalidate_leaves_other_pairs(self) -> None:
        """Leaves other emails and other purposes alone [contract:otp-store/invalidate/leaves-other-emails-other-purposes]."""
        store = await self.make_store()
        await store.create(self._record())
        await store.create(self._record(email=_OTHER_EMAIL))
        await store.create(self._record(purpose=_OTHER_PURPOSE))
        await store.invalidate(_EMAIL, _PURPOSE)
        assert await store.find_active(_OTHER_EMAIL, _PURPOSE) is not None
        assert await store.find_active(_EMAIL, _OTHER_PURPOSE) is not None

    async def test_invalidate_is_a_no_op_without_codes(self) -> None:
        """Is a no-op when the pair has no active code [contract:otp-store/invalidate/no-op-pair-has-no]."""
        store = await self.make_store()
        await store.invalidate(_EMAIL, _PURPOSE)
        assert await store.find_active(_EMAIL, _PURPOSE) is None

    # record_attempt

    async def test_record_attempt_answers_the_new_count(self) -> None:
        """Returns the count after the increment [contract:otp-store/recordattempt/returns-count-after-increment]."""
        store = await self.make_store()
        created = self._record()
        await store.create(created)
        assert [await store.record_attempt(created.id) for _ in range(3)] == [1, 2, 3]

    async def test_record_attempt_answers_zero_for_an_unknown_id(self) -> None:
        """Returns 0 for an unknown id [contract:otp-store/recordattempt/returns-0-unknown-id]."""
        store = await self.make_store()
        assert await store.record_attempt(str(uuid.uuid4())) == 0

    async def test_record_attempt_counts_each_code_apart(self) -> None:
        """Counts each record separately [contract:otp-store/recordattempt/counts-each-record-separately]."""
        store = await self.make_store()
        mine = self._record()
        theirs = self._record(email=_OTHER_EMAIL)
        await store.create(mine)
        await store.create(theirs)
        await store.record_attempt(mine.id)
        await store.record_attempt(mine.id)
        assert await store.record_attempt(theirs.id) == 1

    async def test_record_attempt_gives_concurrent_guesses_their_own_count(self) -> None:
        """Gives every concurrent guess its own count [contract:otp-store/recordattempt/gives-every-concurrent-guess-own]."""
        store = await self.make_store()
        created = replace(self._record(), max_attempts=5)
        await store.create(created)
        counts = await asyncio.gather(*(store.record_attempt(created.id) for _ in range(5)))
        assert sorted(counts) == [1, 2, 3, 4, 5], (
            "the guess budget is spent by the returned count: concurrent guesses sharing one count"
            " spend the budget once and let the rest through"
        )

    # EmailOtpService over the store

    async def test_email_otp_service_leaves_no_older_code_redeemable(self) -> None:
        """Leaves no older code redeemable after a successful verify [contract:otp-store/emailotpservice-over-store/leaves-no-older-code-redeemable]."""
        store = await self.make_store()
        overlapping = EmailOtpService(store=_KeepOlderCodes(store), clock=self.clock)
        codes: dict[str, str] = {}

        def deliver(code: Secret, _expires_at: datetime, code_id: str) -> None:
            codes[code_id] = code.expose()

        for _ in range(2):
            await overlapping.request(email=_EMAIL, purpose=_PURPOSE, on_deliver=deliver)
        newest = await store.find_active(_EMAIL, _PURPOSE)
        assert newest is not None, "a requested code must be findable"
        newest_code = codes.get(newest.id)
        older_code = next((code for code_id, code in codes.items() if code_id != newest.id), None)
        assert newest_code is not None
        assert older_code is not None
        service = EmailOtpService(store=store, clock=self.clock)
        assert (
            await service.verify(email=_EMAIL, purpose=_PURPOSE, code=newest_code)
            is VerifyOtpResult.SUCCESS
        )
        assert (
            await service.verify(email=_EMAIL, purpose=_PURPOSE, code=older_code)
            is VerifyOtpResult.INVALID
        ), (
            "two overlapping requests left two codes; signing in with the newest must not leave"
            " the older one redeemable"
        )


class _KeepOlderCodes:
    """Passes every call through but ``invalidate``, so two requests leave two codes."""

    __slots__ = ("_store",)

    def __init__(self, store: OtpStore) -> None:
        self._store = store

    async def create(self, record: OtpRecord, /) -> None:
        await self._store.create(record)

    async def find_active(self, email: str, purpose: str, /) -> OtpRecord | None:
        return await self._store.find_active(email, purpose)

    async def record_attempt(self, code_id: str, /) -> int:
        return await self._store.record_attempt(code_id)

    async def consume(self, code_id: str, subject: str | None, /) -> bool:
        return await self._store.consume(code_id, subject)

    async def invalidate_by_id(self, code_id: str, /) -> None:
        await self._store.invalidate_by_id(code_id)

    async def invalidate(self, email: str, purpose: str, /) -> None:
        pass
