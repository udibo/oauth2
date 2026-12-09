"""An in-memory user store for the example; a real app implements it over its database."""

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass

from udibo.oauth2 import User
from udibo.oauth2.identity import (
    PasswordCredential,
    PasswordHasher,
    ReplaceCredentialBinding,
)

__all__ = ["Account", "Users"]


@dataclass(frozen=True, slots=True, kw_only=True)
class Account(User):
    """The app's user. ``admin`` decides whether the user may hold the ``admin`` scope."""

    admin: bool = False


@dataclass(slots=True)
class _Row:
    account: Account
    credential: PasswordCredential | None


class Users:
    """The identity service's user store, and the authorization server's user lookup."""

    def __init__(self) -> None:
        self._rows: dict[str, _Row] = {}
        self._lock = asyncio.Lock()

    @classmethod
    async def seeded(cls, hasher: PasswordHasher, accounts: Mapping[Account, str]) -> "Users":
        """A store holding ``accounts``, each with its password."""
        users = cls()
        for account, password in accounts.items():
            users._rows[account.id] = _Row(account, await hasher.hash(password))
        return users

    # The authorization server's UserService.

    async def get(self, user_id: str, /) -> Account | None:
        row = self._rows.get(user_id)
        return row.account if row else None

    async def get_authenticated(self, username: str, password: str, /) -> Account | None:
        # Only the password grant calls this, and it is off.
        return None

    # The identity service's IdentityUserStore.

    async def create(
        self, profile: Mapping[str, object], credential: PasswordCredential, /
    ) -> Account:
        raise NotImplementedError("sign-up is not part of this example")

    async def find_by_identifier(self, identifier: str, /) -> Account | None:
        wanted = identifier.casefold()
        for row in self._rows.values():
            if (row.account.username or "").casefold() == wanted:
                return row.account
        return None

    async def find_by_email(self, email: str, /) -> Account | None:
        return None

    def email_of(self, user: Account, /) -> str | None:
        return None

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        row = self._rows.get(user_id)
        return row.credential if row else None

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        row = self._rows.get(user_id)
        if row is None:
            raise KeyError(user_id)
        row.credential = credential

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        await self.set_credential(user_id, credential)
        return 0

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        # A database does this in one UPDATE whose WHERE clause compares the
        # stored credential with `expected`.
        async with self._lock:
            row = self._rows.get(user_id)
            if row is None or row.credential != expected:
                return False
            if binding is not None and binding.legacy_credential is not None:
                return False
            row.credential = credential
            return True

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        return None

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        return None

    async def clear_legacy_credential(self, user_id: str, /) -> None:
        return None
