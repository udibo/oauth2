"""Test stores that await between their claim and their insert, as a database store does.

They wire the contract kit's barriers into the gap so the held cases can race
a second call into it. A per-code lock and a claim taken at commit keep them
correct, as a row lock and a transaction do.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import replace

from udibo.oauth2 import AuthorizationCode, Client, Secret, Token, User
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.server import CodeClaimed, CodeExchange, CodeExchanged
from udibo.oauth2.testing import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryTokenStore,
    MemoryUserService,
)
from udibo.oauth2.testing.contract import CodeExchangeBarriers, CodeExchangeServices


class CodeLocks:
    """One asyncio lock per code."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}

    @asynccontextmanager
    async def hold(self, code: str) -> AsyncGenerator[None]:
        lock = self._locks.setdefault(code, asyncio.Lock())
        async with lock:
            yield


class LockingAuthorizationCodeService(MemoryAuthorizationCodeService[Client, User]):
    def __init__(self, *, locks: CodeLocks, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.locks = locks

    async def revoke(self, code: str, /) -> bool:
        async with self.locks.hold(code):
            return await super().revoke(code)

    def claim_held(self, code: str) -> bool:
        return self._claim(sha256_hash(code))


class LockingCodeExchangeStore(MemoryTokenStore[Client, User]):
    def __init__(
        self,
        *,
        codes: LockingAuthorizationCodeService,
        barriers: CodeExchangeBarriers,
        client_service: MemoryClientService[Client, User],
        user_service: MemoryUserService[User],
    ) -> None:
        super().__init__(
            client_service=client_service,
            user_service=user_service,
            authorization_code_service=codes,
        )
        self.held_codes = codes
        self.barriers = barriers

    async def exchange_code(
        self,
        code: str,
        authorization_code: AuthorizationCode[Client, User],
        token: Token[Client, User],
        /,
    ) -> CodeExchange[Token[Client, User]]:
        async with self.held_codes.locks.hold(code):
            stored = self._prepare(replace(token, code=Secret(code)))  # pyright: ignore[reportPrivateUsage]
            if await self.held_codes.get(code) is None:
                return CodeClaimed()
            await self.barriers.after_claim()
            self._store(stored)  # pyright: ignore[reportPrivateUsage]
            self.held_codes.claim_held(code)
            return CodeExchanged(token)

    async def revoke_code(
        self,
        code: str,
        client: Client | None = None,
        code_verifier_hash: str | None = None,
        /,
    ) -> bool:
        async with self.held_codes.locks.hold(code):
            return await super().revoke_code(code, client, code_verifier_hash)


def locking_code_exchange_services(
    barriers: CodeExchangeBarriers,
) -> CodeExchangeServices[Client, User]:
    users = MemoryUserService[User]()
    clients = MemoryClientService[Client, User](user_service=users)
    codes = LockingAuthorizationCodeService(
        locks=CodeLocks(), client_service=clients, user_service=users
    )
    return CodeExchangeServices(
        user_service=users,
        client_service=clients,
        authorization_code_service=codes,
        token_store=LockingCodeExchangeStore(
            codes=codes, barriers=barriers, client_service=clients, user_service=users
        ),
    )
