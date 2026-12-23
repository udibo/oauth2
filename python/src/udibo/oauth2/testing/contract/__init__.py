"""The shared store contract suites, as pytest test classes to subclass.

Each suite runs one test per case in ``conformance/contracts/``, marked with
``pytest.mark.contract(<id>)``. Subclass a suite as a ``Test...`` class,
implement its factory methods, and pytest runs every case against your
store::

    from udibo.oauth2.testing import MemoryClientService, MemoryUserService
    from udibo.oauth2.testing.contract import ClientServiceContract, ClientServices

    class TestClients(ClientServiceContract):
        async def make_services(self):
            users = MemoryUserService()
            return ClientServices(user_service=users, client_service=MemoryClientService(user_service=users))

        async def add_user(self, service, user, password):
            await service.add(user, password)

        async def add_client(self, service, client, secret=None, owner_user_id=None):
            await service.add(client, secret, owner_user_id)

The suites need ``pytest`` and ``pytest-asyncio`` (the ``testing`` extra).
Race cases start concurrent tasks on one event loop.
"""

from importlib.util import find_spec as _find_spec

if _find_spec("pytest") is None:  # pragma: no cover - the test environment has the extra
    raise ImportError("udibo.oauth2.testing.contract needs pytest: install udibo-oauth2[testing]")

from udibo.oauth2.testing.contract._base import CONCURRENT_CALLERS
from udibo.oauth2.testing.contract.auth_request_storage import AuthRequestStorageContract
from udibo.oauth2.testing.contract.authorization_code import (
    AuthorizationCodeServiceContract,
    AuthorizationCodeServices,
)
from udibo.oauth2.testing.contract.client import ClientServiceContract, ClientServices
from udibo.oauth2.testing.contract.code_exchange import (
    CodeExchangeBarriers,
    CodeExchangeContract,
    CodeExchangeServices,
)
from udibo.oauth2.testing.contract.device_authorization import (
    DeviceAuthorizationServiceContract,
    DeviceAuthorizationServices,
)
from udibo.oauth2.testing.contract.device_code_exchange import (
    DeviceCodeExchangeBarriers,
    DeviceCodeExchangeContract,
    DeviceCodeExchangeServices,
)
from udibo.oauth2.testing.contract.discovery_cache import DiscoveryCacheContract
from udibo.oauth2.testing.contract.dpop_replay_store import DpopReplayStoreContract
from udibo.oauth2.testing.contract.dpop_token_storage import (
    DpopTokenStorageContract,
    DpopTokenStorageServices,
)
from udibo.oauth2.testing.contract.identity_session import (
    IdentitySessionContractState,
    ListableSessionServiceContract,
    RevocableSessionServiceContract,
)
from udibo.oauth2.testing.contract.identity_user_store import (
    IdentityResetStep,
    IdentityUserContractProfile,
    IdentityUserStoreContract,
)
from udibo.oauth2.testing.contract.lockout_store import LockoutStoreContract
from udibo.oauth2.testing.contract.mfa_store import MfaStoreContract
from udibo.oauth2.testing.contract.otp_store import OtpStoreContract
from udibo.oauth2.testing.contract.passkey_store import (
    PasskeyChallengeStoreContract,
    PasskeyStoreContract,
)
from udibo.oauth2.testing.contract.rate_limit_store import RateLimitStoreContract
from udibo.oauth2.testing.contract.session_store import SessionStoreContract
from udibo.oauth2.testing.contract.tenant import (
    TenantContract,
    TenantContractClient,
    TenantContractFixture,
    TenantContractMachinePermission,
    TenantContractTokens,
)
from udibo.oauth2.testing.contract.token_exchange import (
    TokenExchangeContract,
    TokenExchangeServices,
)
from udibo.oauth2.testing.contract.token_flow_store import TokenFlowStoreContract
from udibo.oauth2.testing.contract.token_policy import TokenGeneratorContract, TokenPolicyContract
from udibo.oauth2.testing.contract.token_reader import TokenReaderContract, TokenReaderFixture
from udibo.oauth2.testing.contract.token_rotation import (
    TokenRotationBarriers,
    TokenRotationContract,
    TokenRotationServices,
)
from udibo.oauth2.testing.contract.token_store import (
    ContractTokenStore,
    TokenStoreContract,
    TokenStoreServices,
)
from udibo.oauth2.testing.contract.user import UserServiceContract

__all__ = [
    "CONCURRENT_CALLERS",
    "AuthRequestStorageContract",
    "AuthorizationCodeServiceContract",
    "AuthorizationCodeServices",
    "ClientServiceContract",
    "ClientServices",
    "CodeExchangeBarriers",
    "CodeExchangeContract",
    "CodeExchangeServices",
    "ContractTokenStore",
    "DeviceAuthorizationServiceContract",
    "DeviceAuthorizationServices",
    "DeviceCodeExchangeBarriers",
    "DeviceCodeExchangeContract",
    "DeviceCodeExchangeServices",
    "DiscoveryCacheContract",
    "DpopReplayStoreContract",
    "DpopTokenStorageContract",
    "DpopTokenStorageServices",
    "IdentityResetStep",
    "IdentitySessionContractState",
    "IdentityUserContractProfile",
    "IdentityUserStoreContract",
    "ListableSessionServiceContract",
    "LockoutStoreContract",
    "MfaStoreContract",
    "OtpStoreContract",
    "PasskeyChallengeStoreContract",
    "PasskeyStoreContract",
    "RateLimitStoreContract",
    "RevocableSessionServiceContract",
    "SessionStoreContract",
    "TenantContract",
    "TenantContractClient",
    "TenantContractFixture",
    "TenantContractMachinePermission",
    "TenantContractTokens",
    "TokenExchangeContract",
    "TokenExchangeServices",
    "TokenFlowStoreContract",
    "TokenGeneratorContract",
    "TokenPolicyContract",
    "TokenReaderContract",
    "TokenReaderFixture",
    "TokenRotationBarriers",
    "TokenRotationContract",
    "TokenRotationServices",
    "TokenStoreContract",
    "TokenStoreServices",
    "UserServiceContract",
]
