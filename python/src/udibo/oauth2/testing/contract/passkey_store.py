"""The ``passkey-store`` and ``passkey-challenge-store`` contract suites."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import ClassVar

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.identity.passkeys.store import (
    Passkey,
    PasskeyAddResult,
    PasskeyCeremonyKind,
    PasskeyChallenge,
    PasskeyChallengeStore,
    PasskeyStore,
    PasskeyUse,
)
from udibo.oauth2.testing.contract._base import CONCURRENT_CALLERS, contract_suite, race, store_time

__all__ = ["PasskeyChallengeStoreContract", "PasskeyStoreContract"]

_ML_DSA_87_COSE_KEY_BYTES = 2600
_RP_ID = "login.example.com"
_OTHER_RP_ID = "other.example.com"


def _passkey(user_id: str, credential_id: str, rp_id: str = _RP_ID) -> Passkey:
    return Passkey(
        credential_id=credential_id,
        user_id=user_id,
        rp_id=rp_id,
        public_key=bytes([1, 2, 3, 4]),
        sign_count=0,
        transports=("internal", "hybrid"),
        aaguid="00000000-0000-0000-0000-000000000000",
        multi_device=True,
        backed_up=True,
        name="Laptop",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        last_used_at=None,
    )


@contract_suite
class PasskeyStoreContract:
    """The shared ``passkey-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`. Override :attr:`user_id` and
    :attr:`other_user_id` when the store only holds users that exist.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """
    user_id: ClassVar[str] = "user-1"
    """A user id the store accepts; override it when the store only holds users that exist."""
    other_user_id: ClassVar[str] = "user-2"
    """A second user id, distinct from ``user_id``."""

    async def make_store(self) -> PasskeyStore:
        """Return a fresh, empty store."""
        raise NotImplementedError

    def _use(self, previous: int, count: int, *, backed_up: bool = True) -> PasskeyUse:
        return PasskeyUse(previous, count, backed_up, store_time(self.clock))

    async def test_round_trips_every_field(self) -> None:
        """Stores and returns a passkey with its fields intact [contract:passkey-store/stores-returns-passkey-fields-intact]."""
        store = await self.make_store()
        assert await store.add_passkey(_passkey(self.user_id, "cred-a"), 25) == "added"
        assert await store.find_passkey("cred-a") == _passkey(self.user_id, "cred-a")

    async def test_keeps_a_post_quantum_sized_key(self) -> None:
        """Stores a post-quantum (ML-DSA-87) sized public key intact [contract:passkey-store/stores-post-quantum-sized-public]."""
        store = await self.make_store()
        large = replace(
            _passkey(self.user_id, "cred-pq"),
            public_key=bytes(index % 251 for index in range(_ML_DSA_87_COSE_KEY_BYTES)),
        )
        assert await store.add_passkey(large, 25) == "added"
        assert await store.find_passkey("cred-pq") == large

    async def test_lists_oldest_first_filtered_by_rp_id(self) -> None:
        """Lists a user's passkeys oldest first, filtered by RP ID [contract:passkey-store/lists-users-passkeys-oldest-first]."""
        store = await self.make_store()
        await store.add_passkey(_passkey(self.user_id, "cred-a"), 25)
        await store.add_passkey(
            replace(
                _passkey(self.user_id, "cred-b", _OTHER_RP_ID),
                created_at=datetime(2026, 1, 2, tzinfo=UTC),
            ),
            25,
        )
        await store.add_passkey(_passkey(self.other_user_id, "cred-c"), 25)
        listed = await store.list_passkeys(self.user_id)
        assert [passkey.credential_id for passkey in listed] == ["cred-a", "cred-b"]
        scoped = await store.list_passkeys(self.user_id, _RP_ID)
        assert [passkey.credential_id for passkey in scoped] == ["cred-a"]

    async def test_refuses_a_registered_credential_id(self) -> None:
        """Refuses a credential id that is already registered [contract:passkey-store/refuses-credential-id-already-registered]."""
        store = await self.make_store()
        await store.add_passkey(_passkey(self.user_id, "cred-a"), 25)
        assert await store.add_passkey(_passkey(self.other_user_id, "cred-a"), 25) == "duplicate"
        found = await store.find_passkey("cred-a")
        assert found is not None
        assert found.user_id == self.user_id

    async def test_credential_ids_are_unique_across_relying_parties(self) -> None:
        """Treats a credential id as unique across relying parties [contract:passkey-store/treats-credential-id-unique-across]."""
        store = await self.make_store()
        await store.add_passkey(_passkey(self.user_id, "cred-a", _RP_ID), 25)
        assert (
            await store.add_passkey(_passkey(self.other_user_id, "cred-a", _OTHER_RP_ID), 25)
            == "duplicate"
        )
        found = await store.find_passkey("cred-a")
        assert found is not None
        assert found.rp_id == _RP_ID

    async def test_refuses_a_use_of_a_removed_passkey(self) -> None:
        """Refuses to record a use of a removed passkey [contract:passkey-store/refuses-record-use-removed-passkey]."""
        store = await self.make_store()
        await store.add_passkey(_passkey(self.user_id, "cred-a"), 25)
        await store.remove_passkey(self.user_id, "cred-a")
        assert await store.record_use("cred-a", self._use(0, 1)) is False

    async def test_refuses_a_passkey_over_the_limit(self) -> None:
        """Refuses a passkey over the per-user limit [contract:passkey-store/refuses-passkey-over-per-user]."""
        store = await self.make_store()
        await store.add_passkey(_passkey(self.user_id, "cred-a"), 2)
        await store.add_passkey(_passkey(self.user_id, "cred-b"), 2)
        assert await store.add_passkey(_passkey(self.user_id, "cred-c"), 2) == "limit_reached"
        assert await store.add_passkey(_passkey(self.other_user_id, "cred-d"), 2) == "added"

    async def test_holds_the_limit_under_concurrent_registration(self) -> None:
        """Holds the per-user limit under concurrent registration [contract:passkey-store/holds-per-user-limit-under]."""
        store = await self.make_store()
        results = await race(
            lambda caller: store.add_passkey(_passkey(self.user_id, f"cred-{caller}"), 3)
        )
        assert results.count(PasskeyAddResult.ADDED) == 3
        assert len(await store.list_passkeys(self.user_id)) == 3

    async def test_adds_once_when_a_credential_races_itself(self) -> None:
        """Adds one passkey when the same credential races itself [contract:passkey-store/adds-passkey-same-credential-races]."""
        store = await self.make_store()
        results = await race(lambda _: store.add_passkey(_passkey(self.user_id, "cred-a"), 25))
        assert results.count(PasskeyAddResult.ADDED) == 1
        assert results.count(PasskeyAddResult.DUPLICATE) == CONCURRENT_CALLERS - 1

    async def test_records_a_use_only_at_the_matching_count(self) -> None:
        """Records a use only while the sign count still matches [contract:passkey-store/records-use-only-sign-count]."""
        store = await self.make_store()
        await store.add_passkey(_passkey(self.user_id, "cred-a"), 25)
        used_at = datetime(2026, 2, 1, tzinfo=UTC)
        assert await store.record_use("cred-a", PasskeyUse(0, 5, False, used_at)) is True
        stored = await store.find_passkey("cred-a")
        assert stored is not None
        assert stored.sign_count == 5
        assert stored.backed_up is False
        assert stored.last_used_at == used_at
        assert await store.record_use("cred-a", PasskeyUse(0, 6, False, used_at)) is False
        stored = await store.find_passkey("cred-a")
        assert stored is not None
        assert stored.sign_count == 5

    async def test_lets_one_concurrent_use_at_a_count_win(self) -> None:
        """Lets one of several concurrent uses with the same counter win [contract:passkey-store/lets-several-concurrent-uses-same]."""
        store = await self.make_store()
        await store.add_passkey(_passkey(self.user_id, "cred-a"), 25)
        results = await race(lambda caller: store.record_use("cred-a", self._use(0, caller + 1)))
        assert results.count(True) == 1

    async def test_renames_and_removes_only_the_owners_passkey(self) -> None:
        """Renames and removes only the owner's passkey [contract:passkey-store/renames-removes-only-owners-passkey]."""
        store = await self.make_store()
        await store.add_passkey(_passkey(self.user_id, "cred-a"), 25)
        assert await store.rename_passkey(self.other_user_id, "cred-a", "Mine") is False
        assert await store.remove_passkey(self.other_user_id, "cred-a") is False
        assert await store.rename_passkey(self.user_id, "cred-a", "Phone") is True
        found = await store.find_passkey("cred-a")
        assert found is not None
        assert found.name == "Phone"
        assert await store.remove_passkey(self.user_id, "cred-a") is True
        assert await store.find_passkey("cred-a") is None
        assert await store.remove_passkey(self.user_id, "cred-a") is False


@contract_suite
class PasskeyChallengeStoreContract:
    """The shared ``passkey-challenge-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """

    async def make_store(self) -> PasskeyChallengeStore:
        """Return a fresh, empty store."""
        raise NotImplementedError

    def _challenge(self) -> PasskeyChallenge:
        return PasskeyChallenge(
            challenge="c2lnbi1tZQ",
            ceremony=PasskeyCeremonyKind.AUTHENTICATION,
            rp_id=_RP_ID,
            user_id="user-1",
            expires_at=store_time(self.clock) + timedelta(minutes=1),
        )

    async def test_returns_a_challenge_once(self) -> None:
        """Returns a stored challenge once [contract:passkey-challenge-store/returns-stored-challenge-once]."""
        store, challenge = await self.make_store(), self._challenge()
        await store.put("ceremony-1", challenge)
        assert await store.take("ceremony-1") == challenge
        assert await store.take("ceremony-1") is None

    async def test_answers_none_for_an_unknown_ceremony(self) -> None:
        """Returns nothing for an unknown ceremony [contract:passkey-challenge-store/returns-undefined-unknown-ceremony]."""
        store = await self.make_store()
        assert await store.take("missing") is None

    async def test_hands_a_challenge_to_one_concurrent_taker(self) -> None:
        """Hands a challenge to exactly one of several concurrent takers [contract:passkey-challenge-store/hands-challenge-exactly-several-concurrent]."""
        store = await self.make_store()
        await store.put("ceremony-1", self._challenge())
        results = await race(lambda _: store.take("ceremony-1"))
        assert sum(result is not None for result in results) == 1
