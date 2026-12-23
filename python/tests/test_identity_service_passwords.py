"""IdentityService rehashes weak credentials and upgrades imported hashes at sign-in."""

from __future__ import annotations

import asyncio
import logging

import pytest

from udibo.oauth2.identity import (
    DEFAULT_PBKDF2_ITERATIONS,
    LEGACY_PBKDF2_ITERATIONS,
    PBKDF2_SHA256,
    DeliveryHooks,
    IdentityEvent,
    PasswordCredential,
    PasswordHashParams,
    Pbkdf2PasswordHasher,
    ReplaceCredentialBinding,
    generate_salt,
    hash_password,
)
from udibo.oauth2.identity.events import (
    PasswordResetCompletedEvent,
    PasswordUpgradedEvent,
    SignInFailedEvent,
    SignInSucceededEvent,
)
from udibo.oauth2.identity.migration import Pbkdf2Verifier

from ._identity_service import (
    CountingLockout,
    MemoryUserStore,
    Sessions,
    TestUser,
    events_of,
    last_event,
    service_without_floor,
    tokens_for,
)

DEFAULT_HASHER = Pbkdf2PasswordHasher()


class FakeHashVerifier:
    """A legacy verifier for ``<prefix>$<password>`` strings that counts its calls."""

    def __init__(self, verifier_id: str, prefix: str) -> None:
        self._id = verifier_id
        self._prefix = prefix
        self.calls = 0

    @property
    def id(self) -> str:
        return self._id

    def can_verify(self, phc: str, /) -> bool:
        return phc.startswith(f"{self._prefix}$")

    async def verify(self, password: str, phc: str, /) -> bool:
        self.calls += 1
        return phc == f"{self._prefix}${password}"


class TrackedStore(MemoryUserStore):
    """Counts compare-and-set writes and the ones that won.

    With ``overlap``, a sign-in that reads the legacy credential waits until
    that many have read it, so they all read before any replaces it.
    """

    def __init__(self, *, overlap: int = 0) -> None:
        super().__init__()
        self.replace_calls = 0
        self.replace_wins = 0
        self._overlap = overlap
        self._legacy_reads = 0
        self._all_read = asyncio.Event()

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        legacy = await super().get_legacy_credential(user_id)
        if self._overlap:
            self._legacy_reads += 1
            if self._legacy_reads >= self._overlap:
                self._all_read.set()
            await asyncio.wait_for(self._all_read.wait(), timeout=5)
        return legacy

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        self.replace_calls += 1
        replaced = await super().replace_credential(user_id, expected, credential, binding)
        if replaced:
            self.replace_wins += 1
        return replaced


async def _seed_legacy_user(store: MemoryUserStore) -> tuple[TestUser, PasswordCredential]:
    salt = generate_salt()
    credential = PasswordCredential(
        salt=salt, hash=hash_password("hunter2hunter2", salt, LEGACY_PBKDF2_ITERATIONS)
    )
    return await store.create({"email": "a@b.co"}, credential), credential


# Rehash on sign-in


async def test_verifies_a_credential_without_params_at_the_original_work_factor() -> None:
    store = MemoryUserStore()
    user, _ = await _seed_legacy_user(store)
    service = service_without_floor(users=store, passwords=DEFAULT_HASHER)
    signed_in = await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert signed_in is not None
    assert signed_in.id == user.id


async def test_rehashes_a_weaker_credential_after_it_verifies() -> None:
    store = MemoryUserStore()
    user, credential = await _seed_legacy_user(store)
    service = service_without_floor(users=store, passwords=DEFAULT_HASHER)
    await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    stored = store.creds[user.id]
    assert stored.params == PasswordHashParams(
        algorithm=PBKDF2_SHA256, iterations=DEFAULT_PBKDF2_ITERATIONS
    )
    assert stored.hash != credential.hash, "the stored hash must be replaced, not re-labelled"


async def test_still_rejects_the_wrong_password_after_a_rehash() -> None:
    store = MemoryUserStore()
    await _seed_legacy_user(store)
    service = service_without_floor(users=store, passwords=DEFAULT_HASHER)
    await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert await service.sign_in(identifier="a@b.co", password="wrong-password") is None
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None


class _CountingSetStore(MemoryUserStore):
    sets = 0
    replaces = 0

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        self.sets += 1
        await super().set_credential(user_id, credential)

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        self.replaces += 1
        return await super().replace_credential(user_id, expected, credential, binding)


async def test_leaves_a_credential_at_the_current_work_factor_untouched() -> None:
    store = _CountingSetStore()
    passwords = Pbkdf2PasswordHasher(iterations=1_000)
    await store.create({"email": "a@b.co"}, await passwords.hash("hunter2hunter2"))
    service = service_without_floor(users=store, passwords=passwords)
    await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert (store.sets, store.replaces) == (0, 0)


class _LosingThenUnreadable(MemoryUserStore):
    unreadable = False

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        self.unreadable = True
        return False

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        if self.unreadable:
            raise RuntimeError("credential read unavailable")
        return await super().get_credential(user_id)


async def test_raises_an_unavailable_credential_read_after_losing_a_rehash_comparison() -> None:
    store = _LosingThenUnreadable()
    await _seed_legacy_user(store)
    events: list[IdentityEvent] = []
    lockout = CountingLockout()
    service = service_without_floor(
        users=store, passwords=DEFAULT_HASHER, lockout=lockout, on_event=events.append
    )
    with pytest.raises(RuntimeError, match="credential read unavailable"):
        await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert events == []
    assert len(lockout.failures) == 1, "an attempt that raises stays counted toward the lockout"


class _FailingReplace(MemoryUserStore):
    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        raise RuntimeError("db down")


async def test_signs_in_even_when_persisting_the_rehash_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = _FailingReplace()
    user, _ = await _seed_legacy_user(store)
    service = service_without_floor(users=store, passwords=DEFAULT_HASHER)
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        signed_in = await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert signed_in is not None
    assert signed_in.id == user.id
    assert len([r for r in caplog.records if r.levelno >= logging.ERROR]) == 1


async def test_signs_in_both_overlapping_correct_sign_ins_when_one_rehash_wins() -> None:
    store = TrackedStore()
    user, _ = await _seed_legacy_user(store)
    events: list[IdentityEvent] = []
    lockout = CountingLockout()
    service = service_without_floor(
        users=store, passwords=DEFAULT_HASHER, lockout=lockout, on_event=events.append
    )
    first, second = await asyncio.gather(
        service.sign_in(identifier="a@b.co", password="hunter2hunter2"),
        service.sign_in(identifier="a@b.co", password="hunter2hunter2"),
    )
    assert store.replace_calls == 2
    assert store.replace_wins == 1, "exactly one rehash may win the race"
    assert [getattr(first, "id", None), getattr(second, "id", None)] == [user.id, user.id]
    assert [type(e) for e in events] == [SignInSucceededEvent, SignInSucceededEvent]
    assert lockout.failures == [], "a lost rehash race is not a failed attempt"
    params = store.creds[user.id].params
    assert params is not None
    assert params.iterations == DEFAULT_PBKDF2_ITERATIONS


class _ChangingBeforeReplace(MemoryUserStore):
    def __init__(self, change: PasswordCredential | None) -> None:
        super().__init__()
        self.change = change

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        if self.change is None:
            self.creds.pop(user_id, None)
        else:
            self.creds[user_id] = self.change
        return await super().replace_credential(user_id, expected, credential, binding)


async def test_rejects_when_the_compare_and_set_misses_because_the_password_changed() -> None:
    changed = await DEFAULT_HASHER.hash("changed-pw-1234")
    store = _ChangingBeforeReplace(changed)
    user, _ = await _seed_legacy_user(store)
    events: list[IdentityEvent] = []
    lockout = CountingLockout()
    service = service_without_floor(
        users=store, passwords=DEFAULT_HASHER, lockout=lockout, on_event=events.append
    )
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is None
    assert [e.reason for e in events_of(events, SignInFailedEvent)] == ["wrong_password"]
    assert lockout.failures == [user.id]
    assert store.creds[user.id] is changed, "the miss must not write"
    assert await service.sign_in(identifier="a@b.co", password="changed-pw-1234") is not None


async def test_rejects_when_the_compare_and_set_misses_and_the_credential_is_absent() -> None:
    store = _ChangingBeforeReplace(None)
    user, _ = await _seed_legacy_user(store)
    events: list[IdentityEvent] = []
    lockout = CountingLockout()
    service = service_without_floor(
        users=store, passwords=DEFAULT_HASHER, lockout=lockout, on_event=events.append
    )
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is None, (
        "an absent credential authenticates nobody"
    )
    assert [e.reason for e in events_of(events, SignInFailedEvent)] == ["wrong_password"]
    assert events_of(events, SignInSucceededEvent) == []
    assert lockout.failures == [user.id]
    assert user.id not in store.creds, "the miss must not write"


# Upgrade on login


async def test_verifies_an_imported_hash_rehashes_and_emits() -> None:
    store = MemoryUserStore()
    user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    bcrypt = FakeHashVerifier("bcrypt", "fakebcrypt")
    events: list[IdentityEvent] = []
    service = service_without_floor(users=store, legacy_verifiers=[bcrypt], on_event=events.append)
    user = await service.sign_in(identifier="dev@b.co", password="s3cret-pw")
    assert user is not None
    assert user.id == user_id
    upgraded = store.creds[user_id]
    assert len(upgraded.hash) == 64
    assert len(upgraded.salt) == 32
    assert user_id not in store.legacy
    assert bcrypt.calls == 1
    assert [type(e) for e in events] == [PasswordUpgradedEvent, SignInSucceededEvent]
    assert last_event(events, PasswordUpgradedEvent).verifier_id == "bcrypt"


class _RemovingVerifier(FakeHashVerifier):
    def __init__(self, store: MemoryUserStore, user_id: str) -> None:
        super().__init__("bcrypt", "fakebcrypt")
        self._store = store
        self._user_id = user_id

    async def verify(self, password: str, phc: str, /) -> bool:
        self._store.legacy.pop(self._user_id, None)
        return await super().verify(password, phc)


async def test_does_not_write_back_an_imported_password_removed_during_its_verify() -> None:
    store = MemoryUserStore()
    user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    service = service_without_floor(
        users=store, legacy_verifiers=[_RemovingVerifier(store, user_id)]
    )
    user = await service.sign_in(identifier="dev@b.co", password="s3cret-pw")
    assert user_id not in store.creds, "the removal must win: no native hash of it"
    assert user is None


class _BindingRecorder(MemoryUserStore):
    def __init__(self) -> None:
        super().__init__()
        self.bindings: list[ReplaceCredentialBinding | None] = []

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        self.bindings.append(binding)
        return await super().replace_credential(user_id, expected, credential, binding)


async def test_binds_the_upgrade_write_to_the_imported_hash_it_verified() -> None:
    store = _BindingRecorder()
    store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    service = service_without_floor(
        users=store, legacy_verifiers=[FakeHashVerifier("bcrypt", "fakebcrypt")]
    )
    assert await service.sign_in(identifier="dev@b.co", password="s3cret-pw") is not None
    assert store.bindings == [ReplaceCredentialBinding(legacy_credential="fakebcrypt$s3cret-pw")]


async def test_reset_password_clears_the_imported_hash() -> None:
    store = MemoryUserStore()
    user_id = store.import_user("reset@b.co", "fakebcrypt$old-pw")
    sent: list[str] = []
    service = service_without_floor(
        users=store,
        tokens=tokens_for(),
        legacy_verifiers=[FakeHashVerifier("bcrypt", "fakebcrypt")],
        delivery=DeliveryHooks(send_password_reset=lambda m: sent.append(m.token.expose())),
    )
    await service.request_password_reset("reset@b.co")
    assert await service.reset_password(token=sent[0], password="brand-new-pw-1") is not None
    assert user_id not in store.legacy
    assert await service.sign_in(identifier="reset@b.co", password="old-pw") is None
    assert await service.sign_in(identifier="reset@b.co", password="brand-new-pw-1") is not None


async def test_raises_an_unavailable_read_after_losing_an_imported_upgrade_comparison() -> None:
    store = _LosingThenUnreadable()
    store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    events: list[IdentityEvent] = []
    lockout = CountingLockout()
    service = service_without_floor(
        users=store,
        legacy_verifiers=[FakeHashVerifier("bcrypt", "fakebcrypt")],
        lockout=lockout,
        on_event=events.append,
    )
    with pytest.raises(RuntimeError, match="credential read unavailable"):
        await service.sign_in(identifier="dev@b.co", password="s3cret-pw")
    assert events == []
    assert len(lockout.failures) == 1


async def test_signs_in_without_password_upgraded_when_the_upgrade_persist_fails() -> None:
    store = _FailingReplace()
    user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=store,
        legacy_verifiers=[FakeHashVerifier("bcrypt", "fakebcrypt")],
        on_event=events.append,
    )
    user = await service.sign_in(identifier="dev@b.co", password="s3cret-pw")
    assert user is not None
    assert user.id == user_id
    assert [type(e) for e in events] == [SignInSucceededEvent]


async def test_signs_in_both_overlapping_imported_sign_ins_and_upgrades_once() -> None:
    store = TrackedStore(overlap=2)
    user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    events: list[IdentityEvent] = []
    lockout = CountingLockout()
    service = service_without_floor(
        users=store,
        legacy_verifiers=[FakeHashVerifier("bcrypt", "fakebcrypt")],
        lockout=lockout,
        on_event=events.append,
    )
    first, second = await asyncio.gather(
        service.sign_in(identifier="dev@b.co", password="s3cret-pw"),
        service.sign_in(identifier="dev@b.co", password="s3cret-pw"),
    )
    assert store.replace_calls == 2
    assert store.replace_wins == 1, "exactly one upgrade may win the race"
    assert [getattr(first, "id", None), getattr(second, "id", None)] == [user_id, user_id]
    assert len(events_of(events, PasswordUpgradedEvent)) == 1
    assert len(events_of(events, SignInSucceededEvent)) == 2
    assert events_of(events, SignInFailedEvent) == []
    assert lockout.failures == []
    assert user_id in store.creds
    assert user_id not in store.legacy


async def test_rejects_the_imported_sign_in_when_a_different_password_was_set_meanwhile() -> None:
    changed = await Pbkdf2PasswordHasher(iterations=1_000).hash("changed-pw-1234")
    store = _ChangingBeforeReplace(changed)
    user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    events: list[IdentityEvent] = []
    lockout = CountingLockout()
    service = service_without_floor(
        users=store,
        legacy_verifiers=[FakeHashVerifier("bcrypt", "fakebcrypt")],
        lockout=lockout,
        on_event=events.append,
    )
    assert await service.sign_in(identifier="dev@b.co", password="s3cret-pw") is None
    assert [type(e) for e in events] == [SignInFailedEvent], "a failed miss upgrades nothing"
    assert [e.reason for e in events_of(events, SignInFailedEvent)] == ["wrong_password"]
    assert lockout.failures == [user_id]
    assert store.creds[user_id] is changed, "the miss must not write"
    assert store.legacy[user_id] == "fakebcrypt$s3cret-pw"


class _FailingClearLegacy(MemoryUserStore):
    async def clear_legacy_credential(self, user_id: str, /) -> None:
        raise RuntimeError("hook broke")


async def test_reset_password_completes_when_clear_legacy_credential_raises() -> None:
    store = _FailingClearLegacy()
    user_id = store.import_user("reset@b.co", "fakebcrypt$old-pw")
    sessions = Sessions()
    sent: list[str] = []
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=store,
        tokens=tokens_for(),
        sessions=sessions,
        delivery=DeliveryHooks(send_password_reset=lambda m: sent.append(m.token.expose())),
        on_event=events.append,
    )
    await service.request_password_reset("reset@b.co")
    assert await service.reset_password(token=sent[0], password="brand-new-pw-1") == user_id
    assert sessions.revoked == [user_id]
    last_event(events, PasswordResetCompletedEvent)


async def test_uses_the_native_path_on_the_next_sign_in() -> None:
    store = MemoryUserStore()
    store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    bcrypt = FakeHashVerifier("bcrypt", "fakebcrypt")
    service = service_without_floor(users=store, legacy_verifiers=[bcrypt])
    assert await service.sign_in(identifier="dev@b.co", password="s3cret-pw") is not None
    assert bcrypt.calls == 1
    assert await service.sign_in(identifier="dev@b.co", password="s3cret-pw") is not None
    assert bcrypt.calls == 1


async def test_never_consults_a_stale_legacy_hash_once_a_native_credential_exists() -> None:
    store = MemoryUserStore()
    bcrypt = FakeHashVerifier("bcrypt", "fakebcrypt")
    service = service_without_floor(users=store, legacy_verifiers=[bcrypt])
    user = await service.sign_up(password="current-native-pw", profile={"email": "dev@b.co"})
    store.legacy[user.id] = "fakebcrypt$old-legacy-pw"
    assert await service.sign_in(identifier="dev@b.co", password="old-legacy-pw") is None, (
        "the old imported password must not resurrect via the legacy path"
    )
    assert bcrypt.calls == 0
    assert await service.sign_in(identifier="dev@b.co", password="current-native-pw") is not None


async def test_a_wrong_password_does_not_upgrade_and_fails_uniformly() -> None:
    store = MemoryUserStore()
    user_id = store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=store,
        legacy_verifiers=[FakeHashVerifier("bcrypt", "fakebcrypt")],
        on_event=events.append,
    )
    assert await service.sign_in(identifier="dev@b.co", password="wrong") is None
    assert user_id not in store.creds
    assert store.legacy[user_id] == "fakebcrypt$s3cret-pw"
    assert [type(e) for e in events] == [SignInFailedEvent]


async def test_selects_the_verifier_whose_can_verify_matches_and_none_matching_fails() -> None:
    store = MemoryUserStore()
    bcrypt_id = store.import_user("b@b.co", "fakebcrypt$pw-one")
    argon_id = store.import_user("a@b.co", "fakeargon$pw-two")
    orphan_id = store.import_user("o@b.co", "unknownfmt$pw-three")
    bcrypt = FakeHashVerifier("bcrypt", "fakebcrypt")
    argon = FakeHashVerifier("argon2", "fakeargon")
    service = service_without_floor(users=store, legacy_verifiers=[bcrypt, argon])
    assert await service.sign_in(identifier="b@b.co", password="pw-one") is not None
    assert await service.sign_in(identifier="a@b.co", password="pw-two") is not None
    assert (bcrypt.calls, argon.calls) == (1, 1)
    assert bcrypt_id in store.creds
    assert argon_id in store.creds
    assert await service.sign_in(identifier="o@b.co", password="pw-three") is None
    assert orphan_id not in store.creds


async def test_verifies_and_upgrades_a_built_in_django_pbkdf2_hash() -> None:
    store = MemoryUserStore()
    user_id = store.import_user(
        "dj@b.co",
        "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
    )
    service = service_without_floor(users=store, legacy_verifiers=[Pbkdf2Verifier()])
    signed_in = await service.sign_in(identifier="dj@b.co", password="correct horse battery staple")
    assert signed_in is not None
    assert user_id in store.creds
    assert user_id not in store.legacy


async def test_without_legacy_verifiers_an_imported_only_user_has_no_usable_password() -> None:
    store = MemoryUserStore()
    store.import_user("dev@b.co", "fakebcrypt$s3cret-pw")
    service = service_without_floor(users=store)
    assert await service.sign_in(identifier="dev@b.co", password="s3cret-pw") is None


# A sign-in that rehashes or upgrades while a reset completes.
# Ported from the password cases in typescript/src/release-regressions.test.ts.


class PausingHasher:
    """Stores the password as the hash; ``hash`` of ``paused`` waits until resumed."""

    def __init__(self, paused: str) -> None:
        self.paused = paused
        self.started = asyncio.Event()
        self.resume = asyncio.Event()

    async def hash(self, password: str, /) -> PasswordCredential:
        if password == self.paused:
            self.started.set()
            await self.resume.wait()
        return PasswordCredential(hash=password, salt="salt")

    async def verify(self, password: str, credential: PasswordCredential, /) -> bool:
        return password == credential.hash

    def needs_rehash(self, _credential: PasswordCredential, /) -> bool:
        return True


@pytest.mark.parametrize("legacy", [False, True], ids=["password rehash", "legacy upgrade"])
async def test_a_sign_in_rewrite_cannot_overwrite_a_completed_password_reset(legacy: bool) -> None:
    store = MemoryUserStore()
    if legacy:
        user_id = store.import_user("race@b.co", "fakebcrypt$old-password")
    else:
        user = await store.create(
            {"email": "race@b.co"}, PasswordCredential(hash="old-password", salt="salt")
        )
        user_id = user.id
    hasher = PausingHasher("old-password")
    sent: list[str] = []
    service = service_without_floor(
        users=store,
        passwords=hasher,
        tokens=tokens_for(),
        legacy_verifiers=[FakeHashVerifier("bcrypt", "fakebcrypt")],
        delivery=DeliveryHooks(send_password_reset=lambda m: sent.append(m.token.expose())),
    )
    await service.request_password_reset("race@b.co")
    signing_in = asyncio.ensure_future(
        service.sign_in(identifier="race@b.co", password="old-password")
    )
    await asyncio.wait_for(hasher.started.wait(), timeout=5)
    try:
        assert await service.reset_password(token=sent[0], password="new-password") == user_id
    finally:
        hasher.resume.set()
    assert await signing_in is None
    assert store.creds[user_id].hash == "new-password"
    assert user_id not in store.legacy
