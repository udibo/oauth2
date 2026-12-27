"""Native password policy, including explicit rollback."""

from dataclasses import replace

import pytest

from udibo.oauth2.identity import MixedPasswordHasher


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
