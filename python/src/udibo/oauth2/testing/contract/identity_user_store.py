"""The ``identity-user-store`` contract suite: ``IdentityUserStore``."""

from __future__ import annotations

import asyncio
import copy
import enum
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import ClassVar, Generic, TypeVar

import pytest

from udibo.oauth2.identity.password import PasswordCredential, PasswordHashParams
from udibo.oauth2.identity.service import (
    IdentityUser,
    IdentityUserStore,
    ReplaceCredentialBinding,
)
from udibo.oauth2.testing.contract._base import contract_suite, race

__all__ = [
    "IdentityResetStep",
    "IdentityUserContractProfile",
    "IdentityUserStoreContract",
]

U = TypeVar("U", bound=IdentityUser)

_ORIGINAL = PasswordCredential(
    hash="11" * 32,
    salt="22" * 16,
    params=PasswordHashParams(algorithm="pbkdf2-sha256", iterations=600_000),
)
_REPLACEMENT = PasswordCredential(
    hash="33" * 32,
    salt="44" * 16,
    params=PasswordHashParams(algorithm="pbkdf2-sha256", iterations=700_000),
)
_BARE_ORIGINAL = PasswordCredential(hash=_ORIGINAL.hash, salt=_ORIGINAL.salt)


def _fresh(credential: PasswordCredential) -> PasswordCredential:
    """An equal copy, so a store that compares by identity fails as it would after a database read."""
    return copy.deepcopy(credential)


_MISSING = "missing-identity-contract@example.invalid"
_CHANGED_EMAIL = "changed-identity-contract@example.invalid"
_IMPORTED = "imported-hash-one"
_OTHER_IMPORTED = "imported-hash-two"


class IdentityResetStep(enum.StrEnum):
    """The part of a password reset that :meth:`IdentityUserStoreContract.fail_next_reset` breaks."""

    CREDENTIAL = "credential"
    """Writing the new credential."""
    LEGACY = "legacy"
    """Dropping the imported hash."""
    SESSIONS = "sessions"
    """Revoking the user's sessions."""


@dataclass(frozen=True, slots=True, kw_only=True)
class IdentityUserContractProfile:
    """A profile the suite creates a user from, with the keys that find that user.

    Attributes:
        profile: What ``IdentityUserStore.create`` receives.
        identifier: The sign-in identifier ``find_by_identifier`` resolves.
        email: The email ``find_by_email`` resolves.

    """

    profile: Mapping[str, object]
    identifier: str
    email: str


@contract_suite
class IdentityUserStoreContract(Generic[U]):
    """The shared ``identity-user-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`, :meth:`make_profile` and the setup helpers,
    which reach the store's tables directly. A store that keeps imported
    password hashes sets :attr:`legacy_credentials` and implements
    :meth:`set_legacy_credential`; the imported-hash cases skip otherwise.
    Override :attr:`unknown_user_id` with an id the store accepts but does not
    hold, such as a UUID nobody was given.

    The credentials are fixed test values, not real password hashes. The race
    cases start concurrent calls on one event loop, so they catch a
    read-then-write store but cannot prove every interleaving a database
    allows. Validating and normalizing profiles stays the application's.
    """

    legacy_credentials: ClassVar[bool] = False
    """Whether the store keeps imported password hashes; ``False`` skips those cases."""
    unknown_user_id: ClassVar[str] = "unknown-identity-contract-user"
    """An id the store accepts but does not hold."""

    async def make_store(self) -> IdentityUserStore[U]:
        """Return a fresh, empty store."""
        raise NotImplementedError

    def make_profile(self, sequence: int) -> IdentityUserContractProfile:
        """Return the profile of user number ``sequence``: distinct keys for each number."""
        raise NotImplementedError

    async def remove_credential(self, store: IdentityUserStore[U], user_id: str) -> None:
        """Delete the user's native credential, as for a user imported without one."""
        raise NotImplementedError

    async def set_email(self, store: IdentityUserStore[U], user_id: str, email: str) -> None:
        """Change the user's email, leaving it unverified."""
        raise NotImplementedError

    async def is_email_verified(self, store: IdentityUserStore[U], user_id: str) -> bool:
        """Whether the user's current email is marked verified."""
        raise NotImplementedError

    async def set_legacy_credential(
        self, store: IdentityUserStore[U], user_id: str, phc: str
    ) -> None:
        """Store an imported password hash for the user."""
        raise NotImplementedError

    async def start_session(self, store: IdentityUserStore[U], user_id: str) -> str:
        """Start a live session for the user and return its id."""
        raise NotImplementedError

    async def is_session_live(self, store: IdentityUserStore[U], session_id: str) -> bool:
        """Whether the session is still live."""
        raise NotImplementedError

    async def fail_next_reset(self, store: IdentityUserStore[U], step: IdentityResetStep) -> None:
        """Make the next ``reset_credential`` raise at ``step``.

        Raise after the reset's other writes have had their chance to run
        inside its transaction, whatever order the store makes them in, so
        the case proves that none of them survives a failure at any step.
        """
        raise NotImplementedError

    async def _create(self, store: IdentityUserStore[U], sequence: int = 1) -> U:
        return await store.create(self.make_profile(sequence).profile, _fresh(_ORIGINAL))

    def _require_legacy(self) -> None:
        if not self.legacy_credentials:
            pytest.skip("runs for a store that keeps imported hashes (legacy_credentials)")

    async def _reset_setup(self, store: IdentityUserStore[U]) -> tuple[U, U, list[str], str]:
        user = await self._create(store)
        other = await self._create(store, 2)
        if self.legacy_credentials:
            await self.set_legacy_credential(store, user.id, _IMPORTED)
        sessions = [
            await self.start_session(store, user.id),
            await self.start_session(store, user.id),
        ]
        return user, other, sessions, await self.start_session(store, other.id)

    async def _liveness(self, store: IdentityUserStore[U], ids: list[str]) -> list[bool]:
        return list(await asyncio.gather(*(self.is_session_live(store, id_) for id_ in ids)))

    async def test_returns_none_for_unknown_keys(self) -> None:
        """Returns nothing for unknown lookup keys and credentials [contract:identity-user-store/returns-undefined-unknown-lookup-keys]."""
        store = await self.make_store()
        assert await store.find_by_identifier(_MISSING) is None
        assert await store.find_by_email(_MISSING) is None
        assert await store.get_credential(self.unknown_user_id) is None

    async def test_creates_distinct_users_and_resolves_their_keys(self) -> None:
        """Creates distinct users and resolves each profile's lookup keys [contract:identity-user-store/creates-distinct-users-resolves-each]."""
        store = await self.make_store()
        first = await self._create(store)
        second = await self._create(store, 2)
        assert first.id
        assert second.id
        assert first.id != second.id, "distinct users must have distinct ids"
        for sequence, user in ((1, first), (2, second)):
            profile = self.make_profile(sequence)
            found = await store.find_by_identifier(profile.identifier)
            assert found is not None
            assert found.id == user.id
            found = await store.find_by_email(profile.email)
            assert found is not None
            assert found.id == user.id
            assert await store.get_credential(user.id) == _ORIGINAL

    async def test_set_credential_replaces_every_field(self) -> None:
        """Replaces every credential field without changing another user [contract:identity-user-store/replaces-every-credential-field-without]."""
        store = await self.make_store()
        first = await self._create(store)
        second = await self._create(store, 2)
        await store.set_credential(first.id, _fresh(_REPLACEMENT))
        assert await store.get_credential(first.id) == _REPLACEMENT
        assert await store.get_credential(second.id) == _ORIGINAL
        await store.set_credential(first.id, _fresh(_BARE_ORIGINAL))
        assert await store.get_credential(first.id) == _BARE_ORIGINAL, (
            "a credential without params must read back without params"
        )

    async def test_replace_credential_compares_every_value(self) -> None:
        """Compares credential values, including every parameter and absent params [contract:identity-user-store/compares-credential-values-including-every]."""
        store = await self.make_store()
        user = await self._create(store)
        mismatches = [
            replace(_ORIGINAL, hash=_REPLACEMENT.hash),
            replace(_ORIGINAL, salt=_REPLACEMENT.salt),
            replace(_ORIGINAL, params=PasswordHashParams(algorithm="other", iterations=600_000)),
            replace(
                _ORIGINAL,
                params=PasswordHashParams(algorithm="pbkdf2-sha256", iterations=600_001),
            ),
            _BARE_ORIGINAL,
        ]
        for expected in mismatches:
            assert await store.replace_credential(user.id, expected, _fresh(_REPLACEMENT)) is False
            assert await store.get_credential(user.id) == _ORIGINAL, (
                "a failed compare-and-set must preserve the winner"
            )
        assert (
            await store.replace_credential(user.id, _fresh(_ORIGINAL), _fresh(_REPLACEMENT)) is True
        )
        assert await store.get_credential(user.id) == _REPLACEMENT
        assert (
            await store.replace_credential(user.id, _fresh(_ORIGINAL), _fresh(_ORIGINAL)) is False
        )
        assert await store.get_credential(user.id) == _REPLACEMENT, (
            "read after a lost compare-and-set must see the committed credential"
        )
        await store.set_credential(user.id, _fresh(_BARE_ORIGINAL))
        assert (
            await store.replace_credential(user.id, _fresh(_BARE_ORIGINAL), _fresh(_REPLACEMENT))
            is True
        )

    async def test_upgrades_an_absent_credential_once(self) -> None:
        """Upgrades an absent credential only once [contract:identity-user-store/upgrades-absent-credential-only-once]."""
        store = await self.make_store()
        user = await self._create(store)
        await self.remove_credential(store, user.id)
        assert await store.get_credential(user.id) is None
        results = await race(
            lambda _: store.replace_credential(user.id, None, _fresh(_REPLACEMENT))
        )
        assert results.count(True) == 1, "exactly one concurrent imported upgrade may win"
        assert await store.get_credential(user.id) == _REPLACEMENT

    async def test_one_concurrent_replacement_wins(self) -> None:
        """Allows exactly one concurrent replacement of the same credential [contract:identity-user-store/allows-exactly-concurrent-replacement-same]."""
        store = await self.make_store()
        user = await self._create(store)
        other = await self._create(store, 2)

        def candidate(caller: int) -> PasswordCredential:
            return replace(_fresh(_REPLACEMENT), hash=f"{caller + 5:02x}" * 32)

        results = await race(
            lambda caller: store.replace_credential(user.id, _fresh(_ORIGINAL), candidate(caller))
        )
        assert results.count(True) == 1, "exactly one concurrent replacement may win"
        assert await store.get_credential(user.id) == candidate(results.index(True))
        assert await store.get_credential(other.id) == _ORIGINAL

    async def test_reset_revokes_every_session_of_the_user(self) -> None:
        """Resets the credential and revokes every session of the user, and only that user [contract:identity-user-store/resets-credential-revokes-every-session]."""
        store = await self.make_store()
        user, other, sessions, other_session = await self._reset_setup(store)
        assert _count(await store.reset_credential(user.id, _fresh(_REPLACEMENT))) == 2, (
            "reset_credential must report the sessions it revoked"
        )
        assert await store.get_credential(user.id) == _REPLACEMENT
        assert await self._liveness(store, sessions) == [False, False], (
            "reset_credential revokes every session of the user"
        )
        if self.legacy_credentials:
            assert await store.get_legacy_credential(user.id) is None, (
                "reset_credential drops the imported hash"
            )
        assert await store.get_credential(other.id) == _ORIGINAL
        assert await self.is_session_live(store, other_session) is True, (
            "reset_credential must not revoke another user's sessions"
        )
        assert _count(await store.reset_credential(user.id, _fresh(_REPLACEMENT))) == 0

    @pytest.mark.parametrize("step", list(IdentityResetStep))
    async def test_failed_reset_changes_nothing(self, step: IdentityResetStep) -> None:
        """Changes nothing when the reset fails at any step [contract:identity-user-store/changes-nothing-reset-fails-step]."""
        if step is IdentityResetStep.LEGACY:
            self._require_legacy()
        store = await self.make_store()
        user, _, sessions, _ = await self._reset_setup(store)
        await self.fail_next_reset(store, step)
        with pytest.raises(Exception):  # noqa: B017, PT011  # any error the store raises
            await store.reset_credential(user.id, _fresh(_REPLACEMENT))
        assert await store.get_credential(user.id) == _ORIGINAL, (
            "a failed reset must leave the credential unchanged"
        )
        assert await self._liveness(store, sessions) == [True, True], (
            "a failed reset must leave the sessions live"
        )
        if self.legacy_credentials:
            assert await store.get_legacy_credential(user.id) == _IMPORTED, (
                "a failed reset must leave the imported hash in place"
            )

    async def test_verifies_only_the_issued_for_email(self) -> None:
        """Verifies only the issued-for email and is idempotent [contract:identity-user-store/verifies-only-issued-email-idempotent]."""
        store = await self.make_store()
        user = await self._create(store)
        other = await self._create(store, 2)
        original_email = self.make_profile(1).email
        assert await self.is_email_verified(store, user.id) is False
        await self.set_email(store, user.id, _CHANGED_EMAIL)
        await store.mark_email_verified(user.id, original_email)
        assert await self.is_email_verified(store, user.id) is False, (
            "a token for an old email must not verify the new email"
        )
        await store.mark_email_verified(user.id, _CHANGED_EMAIL)
        await store.mark_email_verified(user.id, _CHANGED_EMAIL)
        assert await self.is_email_verified(store, user.id) is True
        assert await self.is_email_verified(store, other.id) is False

    async def test_upgrades_an_imported_credential_only_while_it_stands(self) -> None:
        """Upgrades an imported credential only while its imported hash stands [contract:identity-user-store/upgrades-imported-credential-only-imported]."""
        self._require_legacy()
        store = await self.make_store()
        user = await self._create(store)
        await self.remove_credential(store, user.id)
        await self.set_legacy_credential(store, user.id, _IMPORTED)
        message = "an imported upgrade must not outlive its imported hash"
        stale = ReplaceCredentialBinding(legacy_credential=_OTHER_IMPORTED)
        assert (
            await store.replace_credential(user.id, None, _fresh(_REPLACEMENT), stale) is False
        ), message
        await store.clear_legacy_credential(user.id)
        binding = ReplaceCredentialBinding(legacy_credential=_IMPORTED)
        assert (
            await store.replace_credential(user.id, None, _fresh(_REPLACEMENT), binding) is False
        ), message
        assert await store.get_credential(user.id) is None
        await self.set_legacy_credential(store, user.id, _IMPORTED)
        assert await store.replace_credential(user.id, None, _fresh(_REPLACEMENT), binding) is True
        assert await store.get_credential(user.id) == _REPLACEMENT

    async def test_clears_the_selected_imported_credential(self) -> None:
        """Clears the selected imported credential and is idempotent [contract:identity-user-store/clears-selected-imported-credential-idempotent]."""
        self._require_legacy()
        store = await self.make_store()
        user = await self._create(store)
        other = await self._create(store, 2)
        assert await store.get_legacy_credential(user.id) is None
        await self.set_legacy_credential(store, user.id, _IMPORTED)
        await self.set_legacy_credential(store, other.id, _OTHER_IMPORTED)
        assert await store.get_legacy_credential(user.id) == _IMPORTED
        await store.clear_legacy_credential(user.id)
        await store.clear_legacy_credential(user.id)
        assert await store.get_legacy_credential(user.id) is None, (
            "clears the selected imported credential"
        )
        assert await store.get_legacy_credential(other.id) == _OTHER_IMPORTED
        assert await store.get_credential(user.id) == _ORIGINAL


def _count(value: object) -> object:
    assert type(value) is int, "a count must be an int, not a bool or another number"
    return value
