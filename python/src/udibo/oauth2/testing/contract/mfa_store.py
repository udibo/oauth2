"""The ``mfa-store`` contract suite: ``MfaStore``."""

from __future__ import annotations

import asyncio
from typing import ClassVar

from udibo.oauth2.identity.mfa import MfaStore, MfaTotpRecord
from udibo.oauth2.secret import Secret
from udibo.oauth2.testing.contract._base import contract_suite, race, secret_text

__all__ = ["MfaStoreContract"]

_SECRET_A = Secret("AAAAAAAAAAAAAAAA")
_SECRET_B = Secret("BBBBBBBBBBBBBBBB")
_TEXT_A = _SECRET_A.expose()
_TEXT_B = _SECRET_B.expose()


def _exposed(secret: object, field: str) -> str:
    # Activation compares a fresh Secret, so a store matching by identity fails.
    return secret_text(secret, field)


@contract_suite
class MfaStoreContract:
    """The shared ``mfa-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`. Override :attr:`user_id` and
    :attr:`other_user_id` when the store only holds users that exist.
    """

    user_id: ClassVar[str] = "user-1"
    """A user id the store accepts; override it when the store only holds users that exist."""
    other_user_id: ClassVar[str] = "user-2"
    """A second user id, distinct from ``user_id``."""

    async def make_store(self) -> MfaStore:
        """Return a fresh, empty store."""
        raise NotImplementedError

    async def _record(self, store: MfaStore, user_id: str | None = None) -> MfaTotpRecord:
        record = await store.get_totp(self.user_id if user_id is None else user_id)
        assert record is not None, "the user must have a TOTP record"
        return record

    async def _active(self, store: MfaStore, step: int) -> None:
        for user_id in (self.user_id, self.other_user_id):
            await store.set_pending_totp(user_id, _SECRET_A)
            assert await store.activate_totp(user_id, Secret(_TEXT_A), step) is True

    # get_totp / set_pending_totp

    async def test_get_totp_answers_none_without_a_record(self) -> None:
        """Returns nothing for a user with no record [contract:mfa-store/gettotp-setpendingtotp/returns-undefined-user-no-record]."""
        store = await self.make_store()
        assert await store.get_totp(self.user_id) is None

    async def test_set_pending_does_not_activate(self) -> None:
        """Stores a pending secret without activating it [contract:mfa-store/gettotp-setpendingtotp/stores-pending-secret-without-activating]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        record = await self._record(store)
        assert _exposed(record.pending_secret_base32, "pending_secret_base32") == _TEXT_A
        assert record.secret_base32 is None

    async def test_set_pending_replaces_the_previous_pending_secret(self) -> None:
        """Replaces a previous pending secret [contract:mfa-store/gettotp-setpendingtotp/replaces-previous-pending-secret]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        await store.set_pending_totp(self.user_id, _SECRET_B)
        assert (
            _exposed((await self._record(store)).pending_secret_base32, "pending_secret_base32")
            == _TEXT_B
        )

    async def test_set_pending_keeps_an_active_credential(self) -> None:
        """Keeps an active credential when a new enrollment starts [contract:mfa-store/gettotp-setpendingtotp/keeps-active-credential-new-enrollment]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        await store.activate_totp(self.user_id, Secret(_TEXT_A), 100)
        await store.set_pending_totp(self.user_id, _SECRET_B)
        record = await self._record(store)
        assert _exposed(record.secret_base32, "secret_base32") == _TEXT_A
        assert record.last_step == 100
        assert _exposed(record.pending_secret_base32, "pending_secret_base32") == _TEXT_B

    async def test_keeps_each_users_totp_record_apart(self) -> None:
        """Keeps each user's record separate [contract:mfa-store/gettotp-setpendingtotp/keeps-each-users-record-separate]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        assert await store.get_totp(self.other_user_id) is None

    # activate_totp

    async def test_activate_promotes_the_matching_pending_secret(self) -> None:
        """Promotes the matching pending secret and clears it [contract:mfa-store/activatetotp/promotes-matching-pending-secret-clears]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        assert await store.activate_totp(self.user_id, Secret(_TEXT_A), 42) is True
        record = await self._record(store)
        assert _exposed(record.secret_base32, "secret_base32") == _TEXT_A
        assert record.last_step == 42
        assert record.pending_secret_base32 is None

    async def test_activate_refuses_without_a_pending_secret(self) -> None:
        """Refuses when the user has no pending secret [contract:mfa-store/activatetotp/refuses-user-has-no-pending]."""
        store = await self.make_store()
        assert await store.activate_totp(self.user_id, Secret(_TEXT_A), 42) is False
        assert await store.get_totp(self.user_id) is None

    async def test_activate_refuses_a_replaced_secret(self) -> None:
        """Refuses a secret a newer enrollment replaced, changing nothing [contract:mfa-store/activatetotp/refuses-secret-newer-enrollment-replaced]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        await store.set_pending_totp(self.user_id, _SECRET_B)
        assert await store.activate_totp(self.user_id, Secret(_TEXT_A), 42) is False
        record = await self._record(store)
        assert record.secret_base32 is None
        assert _exposed(record.pending_secret_base32, "pending_secret_base32") == _TEXT_B

    async def test_activate_admits_one_of_concurrent_confirmations(self) -> None:
        """Activates for exactly one of N concurrent confirmations [contract:mfa-store/activatetotp/activates-exactly-n-concurrent-confirmations]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        results = await race(
            lambda caller: store.activate_totp(self.user_id, Secret(_TEXT_A), 10 + caller)
        )
        assert results.count(True) == 1, (
            "the pending secret must be claimable once: a second concurrent confirmation finds"
            " it already spent"
        )
        record = await self._record(store)
        assert _exposed(record.secret_base32, "secret_base32") == _TEXT_A
        assert record.pending_secret_base32 is None

    async def test_activate_admits_one_of_two_concurrent_enrollments(self) -> None:
        """Activates for exactly one of two concurrent enrollments [contract:mfa-store/activatetotp/activates-exactly-two-concurrent-enrollments]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_B)
        results = await asyncio.gather(
            store.activate_totp(self.user_id, Secret(_TEXT_A), 10),
            store.activate_totp(self.user_id, Secret(_TEXT_B), 20),
        )
        assert list(results).count(True) == 1
        assert _exposed((await self._record(store)).secret_base32, "secret_base32") == _TEXT_B, (
            "only the secret that was actually pending may become active"
        )

    # clear_totp

    async def test_clear_removes_the_credential_and_pending_secret(self) -> None:
        """Removes the active credential and any pending secret [contract:mfa-store/cleartotp/removes-active-credential-any-pending]."""
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        await store.activate_totp(self.user_id, Secret(_TEXT_A), 5)
        await store.set_pending_totp(self.user_id, _SECRET_B)
        await store.clear_totp(self.user_id)
        assert await store.get_totp(self.user_id) is None

    async def test_clear_is_a_no_op_without_a_record(self) -> None:
        """Is a no-op for a user with no record [contract:mfa-store/cleartotp/no-op-user-no-record]."""
        store = await self.make_store()
        await store.clear_totp(self.user_id)
        assert await store.get_totp(self.user_id) is None

    # advance_last_step

    async def _stepped(self) -> MfaStore:
        store = await self.make_store()
        await store.set_pending_totp(self.user_id, _SECRET_A)
        await store.activate_totp(self.user_id, Secret(_TEXT_A), 100)
        return store

    async def test_advance_moves_to_a_higher_step(self) -> None:
        """Advances to a higher step [contract:mfa-store/advancelaststep/advances-higher-step]."""
        store = await self._stepped()
        assert await store.advance_last_step(self.user_id, 101) is True
        assert (await self._record(store)).last_step == 101

    async def test_advance_refuses_the_spent_step(self) -> None:
        """Refuses the step already spent [contract:mfa-store/advancelaststep/refuses-step-already-spent]."""
        store = await self._stepped()
        assert await store.advance_last_step(self.user_id, 100) is False
        assert (await self._record(store)).last_step == 100

    async def test_advance_refuses_an_earlier_step(self) -> None:
        """Refuses an earlier step, leaving the guard where it was [contract:mfa-store/advancelaststep/refuses-earlier-step-leaving-guard]."""
        store = await self._stepped()
        assert await store.advance_last_step(self.user_id, 99) is False
        assert (await self._record(store)).last_step == 100

    async def test_advance_refuses_without_a_record(self) -> None:
        """Refuses for a user with no record [contract:mfa-store/advancelaststep/refuses-user-no-record]."""
        store = await self._stepped()
        assert await store.advance_last_step(self.other_user_id, 1) is False

    async def test_advance_admits_one_of_concurrent_claims(self) -> None:
        """Admits exactly one of N concurrent claims on the same step [contract:mfa-store/advancelaststep/admits-exactly-n-concurrent-claims]."""
        store = await self._stepped()
        results = await race(lambda _: store.advance_last_step(self.user_id, 101))
        assert results.count(True) == 1, (
            "a time step is spendable once: the loser must read as a replay"
        )
        assert (await self._record(store)).last_step == 101

    async def test_advance_never_regresses(self) -> None:
        """Never regresses under concurrent claims on different steps [contract:mfa-store/advancelaststep/never-regresses-under-concurrent-claims]."""
        store = await self._stepped()
        await asyncio.gather(
            store.advance_last_step(self.user_id, 105),
            store.advance_last_step(self.user_id, 101),
        )
        assert (await self._record(store)).last_step == 105, (
            "the highest accepted step must survive a concurrent lower one"
        )

    # recovery hashes

    async def test_recovery_reads_and_redeems_none_without_a_credential(self) -> None:
        """Reads none and redeems none for a user without a credential [contract:mfa-store/recovery-hashes-user/reads-none-redeems-none]."""
        store = await self.make_store()
        assert await store.get_recovery_hashes(self.other_user_id) == []
        assert await store.consume_recovery_hash(self.other_user_id, "h1") is False

    async def test_recovery_answers_an_empty_list(self) -> None:
        """Returns an empty list for a user with none [contract:mfa-store/recovery-hashes/returns-empty-list-user-none]."""
        store = await self.make_store()
        await self._active(store, 1)
        assert await store.get_recovery_hashes(self.user_id) == []

    async def test_recovery_replaces_the_set_exactly(self) -> None:
        """Replaces the stored set exactly [contract:mfa-store/recovery-hashes/replaces-stored-set-exactly]."""
        store = await self.make_store()
        await self._active(store, 1)
        await store.set_recovery_hashes(self.user_id, ["h1", "h2", "h3"])
        assert sorted(await store.get_recovery_hashes(self.user_id)) == ["h1", "h2", "h3"]
        await store.set_recovery_hashes(self.user_id, ["h4"])
        assert await store.get_recovery_hashes(self.user_id) == ["h4"]

    async def test_recovery_clears_on_an_empty_list(self) -> None:
        """Clears the set when given an empty list [contract:mfa-store/recovery-hashes/clears-set-given-empty-list]."""
        store = await self.make_store()
        await self._active(store, 1)
        await store.set_recovery_hashes(self.user_id, ["h1"])
        await store.set_recovery_hashes(self.user_id, [])
        assert await store.get_recovery_hashes(self.user_id) == []

    async def test_recovery_keeps_each_users_codes_apart(self) -> None:
        """Keeps each user's codes separate [contract:mfa-store/recovery-hashes/keeps-each-users-codes-separate]."""
        store = await self.make_store()
        await self._active(store, 1)
        await store.set_recovery_hashes(self.user_id, ["h1"])
        assert await store.get_recovery_hashes(self.other_user_id) == []
        assert await store.consume_recovery_hash(self.other_user_id, "h1") is False
        assert await store.get_recovery_hashes(self.user_id) == ["h1"]

    async def test_recovery_burns_a_consumed_hash(self) -> None:
        """Burns a consumed hash and refuses it afterwards [contract:mfa-store/recovery-hashes/burns-consumed-hash-refuses-afterwards]."""
        store = await self.make_store()
        await self._active(store, 1)
        await store.set_recovery_hashes(self.user_id, ["h1", "h2"])
        assert await store.consume_recovery_hash(self.user_id, "h1") is True
        assert await store.consume_recovery_hash(self.user_id, "h1") is False
        assert await store.get_recovery_hashes(self.user_id) == ["h2"]

    async def test_recovery_refuses_an_unknown_hash(self) -> None:
        """Refuses a hash that was never stored [contract:mfa-store/recovery-hashes/refuses-hash-was-never-stored]."""
        store = await self.make_store()
        await self._active(store, 1)
        await store.set_recovery_hashes(self.user_id, ["h1"])
        assert await store.consume_recovery_hash(self.user_id, "nope") is False
        assert await store.get_recovery_hashes(self.user_id) == ["h1"]

    async def test_recovery_burns_once_among_racers(self) -> None:
        """Burns a code for exactly one of N concurrent redemptions [contract:mfa-store/recovery-hashes/burns-code-exactly-n-concurrent]."""
        store = await self.make_store()
        await self._active(store, 1)
        await store.set_recovery_hashes(self.user_id, ["h1", "h2"])
        results = await race(lambda _: store.consume_recovery_hash(self.user_id, "h1"))
        assert results.count(True) == 1, (
            "a recovery code is single-use: requests racing one code must not each be told they"
            " redeemed it"
        )
        assert await store.get_recovery_hashes(self.user_id) == ["h2"]

    async def test_recovery_burns_two_different_codes(self) -> None:
        """Burns both codes when two different ones are redeemed concurrently [contract:mfa-store/recovery-hashes/burns-both-codes-two-different]."""
        store = await self.make_store()
        await self._active(store, 1)
        await store.set_recovery_hashes(self.user_id, ["h1", "h2", "h3"])
        results = await asyncio.gather(
            store.consume_recovery_hash(self.user_id, "h1"),
            store.consume_recovery_hash(self.user_id, "h2"),
        )
        assert list(results) == [True, True]
        assert await store.get_recovery_hashes(self.user_id) == ["h3"], (
            "neither deletion may be lost to the other's stale read"
        )
