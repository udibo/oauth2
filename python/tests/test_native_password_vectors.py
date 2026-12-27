"""Replay both native formats from each writer."""

from tests._shared import vector
from udibo.oauth2.identity import MixedPasswordHasher, PasswordCredential, PasswordHashParams


async def test_native_credentials() -> None:
    reader = MixedPasswordHasher()
    for row in vector("password-credentials.json")["cases"]:
        stored = row["credential"]
        credential = PasswordCredential(
            hash=stored["hash"],
            salt=stored["salt"],
            params=PasswordHashParams(**stored["params"]),
        )
        assert await reader.verify(row["password"], credential), row["writer"]
