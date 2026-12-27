"""Native password policy, including explicit rollback."""

from dataclasses import replace
from unittest.mock import patch

import pytest
from argon2 import low_level

from udibo.oauth2._crypto import password as kdf
from udibo.oauth2.identity import (
    MixedPasswordHasher,
    PasswordCredential,
    PasswordHashParams,
    Pbkdf2PasswordHasher,
)

from ._identity_service import MemoryUserStore, service_without_floor


async def test_password_migration() -> None:
    with pytest.raises(ValueError, match="Conflicting"):
        MixedPasswordHasher(write_argon2id=True, migrate_from_argon2id=True)
    with pytest.raises(TypeError, match="boolean"):
        MixedPasswordHasher(**{"migrate_from_argon2id": "false"})  # type: ignore[arg-type]
    reader = MixedPasswordHasher()
    forward = MixedPasswordHasher(write_argon2id=True)
    reverse = MixedPasswordHasher(migrate_from_argon2id=True)
    password = "example-owl-123"
    old = await reader.hash(password)
    assert await forward.verify(password, old)
    assert forward.needs_rehash(old)
    argon = await forward.hash(password)
    assert await reader.verify(password, argon)
    assert not await reverse.verify("mistake", argon)
    assert not reader.needs_rehash(argon)
    assert not forward.needs_rehash(argon)
    assert reverse.needs_rehash(argon)
    assert argon.params is not None
    unsupported = replace(argon, params=replace(argon.params, settings="v=19,m=99999999,p=1"))
    assert not await reader.verify(password, unsupported)


@pytest.mark.parametrize("write", [False, True])
async def test_failed_sign_in_work(write: bool) -> None:
    users = MemoryUserStore()
    with patch.object(low_level, "hash_secret_raw", wraps=low_level.hash_secret_raw) as memory:
        hasher = MixedPasswordHasher(write_argon2id=write, iterations=8)
    service = service_without_floor(users=users, passwords=hasher)
    old = await Pbkdf2PasswordHasher(iterations=8).hash("valid")
    user = await users.create({"email": "owl@example.test"}, old)
    argon = await kdf.Argon2idPasswordHasher().hash("valid")
    for name, row in (
        ("missing", None),
        ("none", None),
        ("pb", old),
        ("low", replace(old, params=PasswordHashParams(algorithm="pbkdf2-sha256", iterations=3))),
        ("over", replace(old, params=PasswordHashParams(algorithm="pbkdf2-sha256", iterations=9))),
        ("argon", argon),
        ("invalid", replace(argon, salt="bad")),
        ("unknown", replace(old, params=PasswordHashParams(algorithm="unknown", iterations=9))),
    ):
        if row is None:
            users.creds.pop(user.id, None)
        else:
            users.creds[user.id] = row
        memory.reset_mock()
        with patch.object(kdf, "hash_password", wraps=kdf.hash_password) as pb:
            identifier = "missing@example.test" if name == "missing" else "owl@example.test"
            assert await service.sign_in(identifier=identifier, password="wrong") is None
            assert [c.args[2] for c in pb.call_args_list] == ([3, 6] if name == "low" else [8, 1])
            assert [c.args[2:5] for c in memory.call_args_list] == [
                (2, m, 1) for m in (19456, 32768, 65536)
            ]


async def test_supported_profiles_and_stored_limits() -> None:
    single = kdf.Argon2idPasswordHasher()
    forward = MixedPasswordHasher(write_argon2id=True, iterations=2)
    for memory, digest in (
        (19456, "794a6a97cb4276bbc583b3350b5e828d58b9422cf60d919f65960c202a162250"),
        (65536, "2164bd90a0b24e5c4d0aa30035d9e48fb19f49707afd8c6809ac023674b55b0e"),
    ):
        params = PasswordHashParams(
            algorithm="argon2id", iterations=2, settings=f"v=19,m={memory},p=1"
        )
        row = PasswordCredential(
            hash=digest, salt="00112233445566778899aabbccddeeff", params=params
        )
        assert await forward.verify("forest owl", row)
        assert forward.needs_rehash(row) == (memory == 19456)
        assert await single.verify("forest owl", row)
        assert single.needs_rehash(row) == (memory == 19456)
    for bad in (
        replace(row, hash="abcd"),
        replace(row, salt="Z" * 32),
        replace(row, params=replace(params, settings=None)),
    ):
        assert not await forward.verify("forest owl", bad)
        assert not await single.verify("forest owl", bad)
    pb = Pbkdf2PasswordHasher(iterations=2)
    credential = await pb.hash("valid")
    assert credential.params is not None
    assert not await pb.verify(
        "valid", replace(credential, params=replace(credential.params, settings="extra"))
    )
    with patch.object(kdf, "hash_password", return_value=credential.hash) as derive:
        for n in (10_000_000, 10_000_001):
            assert await pb.verify(
                "valid", replace(credential, params=replace(credential.params, iterations=n))
            ) == (n == 10_000_000)
            assert derive.call_args.args[2] == (n if n == 10_000_000 else 2)
    with pytest.raises(ValueError, match="budget"):
        MixedPasswordHasher(iterations=10_000_001)


def test_missing_optional_provider_is_a_configuration_error() -> None:
    with patch.dict("sys.modules", {"argon2.low_level": None}):
        with pytest.raises(ImportError, match="identity"):
            MixedPasswordHasher()
        assert Pbkdf2PasswordHasher().iterations == 600_000
