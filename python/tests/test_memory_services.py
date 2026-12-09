"""Refusals and edge cases of the in-memory services and the service defaults.

The contract suites cover the shared behavior; these cover what is specific to
the Python implementations, with the negative paths first.
"""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime, timedelta

import pytest

from udibo.oauth2 import AuthorizationCode, Client, DeviceAuthorization, Scope, Secret, User
from udibo.oauth2._crypto.password import (
    LEGACY_PBKDF2_ITERATIONS,
    PasswordCredential,
    PasswordHashParams,
    Pbkdf2PasswordHasher,
    generate_salt,
    hash_password,
)
from udibo.oauth2.server import (
    DeviceCodeKey,
    UserCodeKey,
    authorization_code_service_defaults,
    default_token_policy,
)
from udibo.oauth2.testing import (
    ManualClock,
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryUserService,
)

USER = User(id="u1", username="user1")
CLIENT = Client(id="c1")


class _ForgetfulUsers:
    """A user service whose users can be deleted, as an application's can."""

    def __init__(self, *users: User) -> None:
        self.users = {user.id: user for user in users}

    async def get(self, user_id: str, /) -> User | None:
        return self.users.get(user_id)

    async def get_authenticated(self, username: str, password: str, /) -> User | None:
        return None


class _ForgetfulClients:
    def __init__(self, *clients: Client) -> None:
        self.clients = {client.id: client for client in clients}

    async def get(self, client_id: str, /) -> Client | None:
        return self.clients.get(client_id)

    async def get_authenticated(
        self, client_id: str, secret: str | None = None, /
    ) -> Client | None:
        return None

    async def get_user(self, client: Client, /) -> User | None:
        return None


# MemoryUserService


async def test_user_service_refuses_a_user_without_username() -> None:
    with pytest.raises(ValueError, match="username"):
        await MemoryUserService[User]().add(User(id="u1"), "pw")


async def test_user_service_refuses_a_taken_id_or_username() -> None:
    users = MemoryUserService[User]()
    await users.add(USER, "pw")
    with pytest.raises(ValueError, match="id 'u1' already exists"):
        await users.add(User(id="u1", username="other"), "pw")
    with pytest.raises(ValueError, match="username 'user1' already exists"):
        await users.add(User(id="u2", username="user1"), "pw")


async def test_user_service_refuses_a_concurrent_add_of_the_same_user() -> None:
    users = MemoryUserService[User]()
    results = await asyncio.gather(
        users.add(USER, "a"), users.add(USER, "b"), return_exceptions=True
    )
    refused = [result for result in results if isinstance(result, ValueError)]
    assert len(refused) == 1
    # The loser is refused after hashing ("concurrently") when the two overlap,
    # or up front ("already exists") when the winner's hash finished first.
    assert re.search("added concurrently|id 'u1' already exists", str(refused[0]))
    # Either add may finish hashing first; exactly one password is stored.
    accepted = [pw for pw in ("a", "b") if await users.get_authenticated("user1", pw) is USER]
    assert len(accepted) == 1


async def test_user_service_credentials_round_trip_and_refuse_unknown_users() -> None:
    users = MemoryUserService[User]()
    await users.add(USER, "old")
    assert await users.get_credential("nobody") is None
    with pytest.raises(ValueError, match="no user"):
        await users.set_credential("nobody", await Pbkdf2PasswordHasher(iterations=1).hash("x"))
    await users.set_credential("u1", await Pbkdf2PasswordHasher(iterations=1_000).hash("new"))
    assert await users.get_authenticated("user1", "old") is None
    assert await users.get_authenticated("user1", "new") is USER
    credential = await users.get_credential("u1")
    assert credential is not None
    assert "new" not in repr(credential)
    assert credential.hash not in repr(credential)


async def test_user_service_uses_the_hasher_it_is_given() -> None:
    hasher = Pbkdf2PasswordHasher(iterations=2_000)
    users = MemoryUserService[User](passwords=hasher)
    await users.add(USER, "pw")
    credential = await users.get_credential("u1")
    assert credential is not None
    assert credential.params == PasswordHashParams(algorithm="pbkdf2-sha256", iterations=2_000)


# Pbkdf2PasswordHasher


@pytest.mark.parametrize("iterations", [0, -1, 1.5, True, "1000"])
def test_hasher_refuses_a_bad_iteration_count(iterations: object) -> None:
    with pytest.raises(ValueError, match="positive integer"):
        Pbkdf2PasswordHasher(iterations=iterations)  # type: ignore[arg-type]


async def test_hasher_never_matches_another_algorithm() -> None:
    hasher = Pbkdf2PasswordHasher(iterations=1_000)
    credential = await hasher.hash("pw")
    other = PasswordCredential(
        hash=credential.hash,
        salt=credential.salt,
        params=PasswordHashParams(algorithm="argon2id", iterations=1_000),
    )
    assert await hasher.verify("pw", credential)
    assert not await hasher.verify("wrong", credential)
    assert not await hasher.verify("pw", other)
    assert hasher.needs_rehash(other)


async def test_hasher_reads_a_legacy_credential_without_params() -> None:
    salt = generate_salt()
    legacy = PasswordCredential(
        hash=hash_password("pw", salt, LEGACY_PBKDF2_ITERATIONS), salt=salt, params=None
    )
    hasher = Pbkdf2PasswordHasher(iterations=LEGACY_PBKDF2_ITERATIONS)
    assert await hasher.verify("pw", legacy)
    assert not await hasher.verify("wrong", legacy)
    assert not hasher.needs_rehash(legacy)
    assert Pbkdf2PasswordHasher(iterations=LEGACY_PBKDF2_ITERATIONS + 1).needs_rehash(legacy)


async def test_hasher_asks_for_a_rehash_below_its_iteration_count() -> None:
    credential = await Pbkdf2PasswordHasher(iterations=1_000).hash("pw")
    assert not Pbkdf2PasswordHasher(iterations=1_000).needs_rehash(credential)
    assert Pbkdf2PasswordHasher(iterations=1_001).needs_rehash(credential)
    assert Pbkdf2PasswordHasher(iterations=1_000).iterations == 1_000


# MemoryClientService


async def test_client_service_refuses_a_taken_id_and_unknown_clients() -> None:
    clients = MemoryClientService[Client, User](user_service=MemoryUserService[User]())
    await clients.add(CLIENT, "secret")
    with pytest.raises(ValueError, match="already exists"):
        await clients.add(Client(id="c1"))
    assert await clients.get_authenticated("nobody", "secret") is None
    assert await clients.get_authenticated("nobody") is None


async def test_client_service_treats_an_empty_secret_as_public() -> None:
    clients = MemoryClientService[Client, User](user_service=MemoryUserService[User]())
    await clients.add(CLIENT, "")
    assert await clients.get_authenticated("c1") is CLIENT
    assert await clients.get_authenticated("c1", "") is CLIENT
    assert await clients.get_authenticated("c1", "anything") is None


# MemoryAuthorizationCodeService


async def _saved_code(
    codes: MemoryAuthorizationCodeService[Client, User], user: User = USER
) -> str:
    code = await codes.generate_code(CLIENT, user, None)
    await codes.save(
        AuthorizationCode(
            code=Secret(code),
            expires_at=await codes.expires_at(CLIENT, user, None),
            client=CLIENT,
            user=user,
        )
    )
    return code


async def test_code_service_finds_nothing_once_the_user_or_client_is_gone() -> None:
    users = _ForgetfulUsers(USER)
    clients = _ForgetfulClients(CLIENT)
    codes = MemoryAuthorizationCodeService[Client, User](client_service=clients, user_service=users)
    code = await _saved_code(codes)
    assert await codes.get(code) is not None
    del users.users["u1"]
    assert await codes.get(code) is None
    users.users["u1"] = USER
    del clients.clients["c1"]
    assert await codes.get(code) is None


async def test_code_service_dates_codes_by_its_clock_and_lifetime() -> None:
    clock = ManualClock()
    users = MemoryUserService[User]()
    codes = MemoryAuthorizationCodeService[Client, User](
        client_service=MemoryClientService[Client, User](user_service=users),
        user_service=users,
        lifetime=30,
        clock=clock,
    )
    assert await codes.expires_at(CLIENT, USER, None) == clock.now() + timedelta(seconds=30)


# MemoryDeviceAuthorizationService


async def _saved_device(
    devices: MemoryDeviceAuthorizationService[Client, User],
) -> DeviceAuthorization[Client, User]:
    authorization = DeviceAuthorization(
        device_code=Secret(await devices.generate_device_code(CLIENT, None)),
        user_code=Secret(await devices.generate_user_code(CLIENT, None)),
        expires_at=await devices.expires_at(CLIENT, None),
        client=CLIENT,
        interval=devices.interval,
        scope=Scope("read write"),
    )
    await devices.save(authorization)
    return authorization


async def test_device_service_finds_nothing_once_the_client_or_user_is_gone() -> None:
    users = _ForgetfulUsers(USER)
    clients = _ForgetfulClients(CLIENT)
    devices = MemoryDeviceAuthorizationService[Client, User](
        client_service=clients, user_service=users
    )
    saved = await _saved_device(devices)
    by_device = DeviceCodeKey(saved.device_code.expose())
    await devices.approve(by_device, USER)
    del users.users["u1"]
    assert await devices.get_by_device_code(saved.device_code.expose()) is None
    with pytest.raises(LookupError, match="gone"):
        await devices.update_last_polled(by_device, 5)
    users.users["u1"] = USER
    del clients.clients["c1"]
    assert await devices.get_by_user_code(saved.user_code.expose()) is None


async def test_device_service_narrows_scope_on_approval() -> None:
    devices = MemoryDeviceAuthorizationService[Client, User](
        client_service=_ForgetfulClients(CLIENT), user_service=_ForgetfulUsers(USER)
    )
    saved = await _saved_device(devices)
    approved = await devices.approve(UserCodeKey(saved.user_code.expose()), USER, Scope("read"))
    assert approved.scope == Scope("read")
    assert approved.user == USER


async def test_device_service_refuses_to_record_a_poll_for_an_unknown_code() -> None:
    devices = MemoryDeviceAuthorizationService[Client, User](
        client_service=_ForgetfulClients(CLIENT), user_service=_ForgetfulUsers(USER)
    )
    with pytest.raises(LookupError, match="not found"):
        await devices.update_last_polled(DeviceCodeKey("nope"), 5)


async def test_device_user_codes_use_the_unambiguous_alphabet() -> None:
    devices = MemoryDeviceAuthorizationService[Client, User](
        client_service=_ForgetfulClients(CLIENT), user_service=_ForgetfulUsers(USER)
    )
    for _ in range(50):
        code = await devices.generate_user_code(CLIENT, None)
        assert len(code) == 9
        assert code[4] == "-"
        assert set(code.replace("-", "")) <= set("BCDFGHJKLMNPQRSTVWXYZ23456789")


# Service defaults


async def test_default_token_policy_refuses_a_refresh_lifetime_past_the_family_cap() -> None:
    with pytest.raises(ValueError, match="must not exceed"):
        default_token_policy(refresh_token_lifetime=100, refresh_token_max_lifetime=99)


async def test_default_token_policy_leaves_families_uncapped_by_default() -> None:
    policy = default_token_policy(clock=ManualClock())
    anchor = datetime(2026, 1, 1, tzinfo=UTC)
    assert await policy.refresh_token_family_expires_at(CLIENT, USER, anchor, None) is None
    capped = default_token_policy(refresh_token_lifetime=10, refresh_token_max_lifetime=60)
    assert await capped.refresh_token_family_expires_at(CLIENT, None, anchor, None) == (
        anchor + timedelta(seconds=60)
    )


async def test_authorization_code_service_defaults() -> None:
    clock = ManualClock()
    defaults = authorization_code_service_defaults(lifetime=45, clock=clock)
    first = await defaults.generate_code(CLIENT, USER, None)
    assert first != await defaults.generate_code(CLIENT, USER, None)
    assert await defaults.expires_at(CLIENT, USER, None) == clock.now() + timedelta(seconds=45)
    standard = authorization_code_service_defaults(clock=clock)
    assert await standard.expires_at(CLIENT, USER, None) == clock.now() + timedelta(seconds=600)
