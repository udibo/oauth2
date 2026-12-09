"""The in-memory identity stores pass their shared contract suites."""

from __future__ import annotations

from tests._identity_contract_fixtures import (
    ContractListableSuite,
    ContractRevocableSuite,
    ContractUserStoreSuite,
)
from tests._otp_stores import OneCodeOtpStore
from udibo.oauth2.identity import (
    LockoutStore,
    MemoryLockoutStore,
    MemoryMfaStore,
    MemoryOtpStore,
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    MemoryRateLimitStore,
    MemoryTokenFlowStore,
    MfaStore,
    OtpStore,
    PasskeyChallengeStore,
    PasskeyStore,
    RateLimitStore,
    TokenFlowStore,
)
from udibo.oauth2.testing.contract import (
    LockoutStoreContract,
    MfaStoreContract,
    OtpStoreContract,
    PasskeyChallengeStoreContract,
    PasskeyStoreContract,
    RateLimitStoreContract,
    TokenFlowStoreContract,
)


class TestMemoryRateLimitStore(RateLimitStoreContract):
    async def make_store(self) -> RateLimitStore:
        return MemoryRateLimitStore()


class TestMemoryLockoutStore(LockoutStoreContract):
    async def make_store(self) -> LockoutStore:
        return MemoryLockoutStore()


class TestMemoryTokenFlowStore(TokenFlowStoreContract):
    async def make_store(self) -> TokenFlowStore:
        return MemoryTokenFlowStore()


class TestMemoryMfaStore(MfaStoreContract):
    async def make_store(self) -> MfaStore:
        return MemoryMfaStore()


class TestMemoryOtpStore(OtpStoreContract):
    async def make_store(self) -> OtpStore:
        return MemoryOtpStore()


class TestOneCodeOtpStore(OtpStoreContract):
    one_active_code = True

    async def make_store(self) -> OtpStore:
        return OneCodeOtpStore()


class TestMemoryPasskeyStore(PasskeyStoreContract):
    async def make_store(self) -> PasskeyStore:
        return MemoryPasskeyStore()


class TestMemoryPasskeyChallengeStore(PasskeyChallengeStoreContract):
    async def make_store(self) -> PasskeyChallengeStore:
        return MemoryPasskeyChallengeStore()


class TestContractUserStore(ContractUserStoreSuite):
    legacy_credentials = True


class TestContractUserStoreWithoutImportedHashes(ContractUserStoreSuite):
    pass


class TestContractRevocableSessionService(ContractRevocableSuite):
    pass


class TestContractListableSessionService(ContractListableSuite):
    pass
