"""The in-memory services pass every shared contract suite."""

from __future__ import annotations

from datetime import timedelta
from typing import ClassVar, Literal

from tests import _sqlite_stores
from tests._locking_stores import (
    locking_code_exchange_services,
    locking_device_code_exchange_services,
    locking_rotation_services,
)
from udibo.oauth2 import Client, Secret, Token, User
from udibo.oauth2.client import (
    AuthRequestStorage,
    DiscoveryCache,
    MemoryAuthRequestStorage,
    MemoryDiscoveryCache,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.scope import Scope
from udibo.oauth2.server import (
    ClientService,
    DpopReplayStore,
    MemoryDpopReplayStore,
    TokenGenerator,
    TokenPolicy,
    TokenTypeHint,
    UserService,
    default_token_policy,
    opaque_token_generator,
)
from udibo.oauth2.testing import (
    ManualClock,
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryTokenStore,
    MemoryUserService,
)
from udibo.oauth2.testing.contract import (
    AuthorizationCodeServiceContract,
    AuthorizationCodeServices,
    AuthRequestStorageContract,
    ClientServiceContract,
    ClientServices,
    CodeExchangeBarriers,
    CodeExchangeContract,
    CodeExchangeServices,
    DeviceAuthorizationServiceContract,
    DeviceAuthorizationServices,
    DeviceCodeExchangeBarriers,
    DeviceCodeExchangeContract,
    DeviceCodeExchangeServices,
    DiscoveryCacheContract,
    DpopReplayStoreContract,
    DpopTokenStorageContract,
    DpopTokenStorageServices,
    TokenExchangeContract,
    TokenExchangeServices,
    TokenGeneratorContract,
    TokenPolicyContract,
    TokenReaderContract,
    TokenReaderFixture,
    TokenRotationBarriers,
    TokenRotationContract,
    TokenRotationServices,
    TokenStoreContract,
    TokenStoreServices,
    UserServiceContract,
)


class _MemoryRegistration:
    async def add_user(self, service: UserService[User], user: User, password: str) -> None:
        assert isinstance(service, MemoryUserService)
        await service.add(user, password)

    async def add_client(
        self,
        service: ClientService[Client, User],
        client: Client,
        secret: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        assert isinstance(service, MemoryClientService)
        await service.add(client, secret, owner_user_id)


def _services() -> tuple[MemoryUserService[User], MemoryClientService[Client, User]]:
    users = MemoryUserService[User]()
    return users, MemoryClientService[Client, User](user_service=users)


class TestMemoryUserService(_MemoryRegistration, UserServiceContract[Client, User]):
    async def make_service(self) -> UserService[User]:
        return MemoryUserService[User]()


class TestMemoryClientService(_MemoryRegistration, ClientServiceContract[Client, User]):
    async def make_services(self) -> ClientServices[Client, User]:
        users, clients = _services()
        return ClientServices(user_service=users, client_service=clients)


class TestDefaultTokenPolicy(TokenPolicyContract[Client, User]):
    async def make_policy(self) -> TokenPolicy[Client, User]:
        return default_token_policy(refresh_token_max_lifetime=timedelta(seconds=86_400 * 30))


class TestOpaqueTokenGenerator(TokenGeneratorContract[Client, User]):
    async def make_generator(self) -> TokenGenerator[Client, User]:
        return opaque_token_generator()


class TestMemoryAuthorizationCodeService(
    _MemoryRegistration, AuthorizationCodeServiceContract[Client, User]
):
    supported_resource: ClassVar[str | None] = "https://api.example.com/"
    supports_dpop_jkt: ClassVar[bool] = True
    supports_actor: ClassVar[bool] = True

    async def make_services(self) -> AuthorizationCodeServices[Client, User]:
        users, clients = _services()
        return AuthorizationCodeServices(
            user_service=users,
            client_service=clients,
            authorization_code_service=MemoryAuthorizationCodeService(
                client_service=clients, user_service=users
            ),
        )


class TestMemoryDeviceAuthorizationService(
    _MemoryRegistration, DeviceAuthorizationServiceContract[Client, User]
):
    async def make_services(self) -> DeviceAuthorizationServices[Client, User]:
        users, clients = _services()
        return DeviceAuthorizationServices(
            user_service=users,
            client_service=clients,
            device_authorization_service=MemoryDeviceAuthorizationService(
                client_service=clients, user_service=users
            ),
        )


_TOKEN_CLOCK = ManualClock()


class TestMemoryTokenStore(_MemoryRegistration, TokenStoreContract[Client, User]):
    clock: ClassVar[Clock] = _TOKEN_CLOCK
    supported_resource: ClassVar[str | None] = "https://api.example.com/"
    supported_refresh_resource: ClassVar[str | None] = "https://api.example.com/"

    async def advance(self, seconds: float) -> None:
        _TOKEN_CLOCK.advance(timedelta(seconds=seconds))

    async def make_services(self) -> TokenStoreServices[Client, User]:
        users, clients = _services()
        return TokenStoreServices(
            user_service=users,
            client_service=clients,
            token_store=MemoryTokenStore(
                client_service=clients, user_service=users, clock=_TOKEN_CLOCK
            ),
        )


class TestMemoryCodeExchange(_MemoryRegistration, CodeExchangeContract[Client, User]):
    """MemoryTokenStore claims and inserts in one synchronous step, so it cannot be held."""

    exchange_awaits_barrier: ClassVar[bool] = False
    supported_resource: ClassVar[str | None] = "https://api.example.com/"

    async def make_services(
        self, barriers: CodeExchangeBarriers
    ) -> CodeExchangeServices[Client, User]:
        users, clients = _services()
        codes = MemoryAuthorizationCodeService(client_service=clients, user_service=users)
        return CodeExchangeServices(
            user_service=users,
            client_service=clients,
            authorization_code_service=codes,
            token_store=MemoryTokenStore(
                client_service=clients, user_service=users, authorization_code_service=codes
            ),
        )


class TestLockingCodeExchange(_MemoryRegistration, CodeExchangeContract[Client, User]):
    """A store that awaits between its claim and its insert, held there by the barrier."""

    async def make_services(
        self, barriers: CodeExchangeBarriers
    ) -> CodeExchangeServices[Client, User]:
        return locking_code_exchange_services(barriers)


class TestMemoryDeviceCodeExchange(_MemoryRegistration, DeviceCodeExchangeContract[Client, User]):
    """MemoryTokenStore claims and inserts in one synchronous step, so it cannot be held."""

    exchange_awaits_barrier: ClassVar[bool] = False

    async def open_handle(
        self, services: DeviceCodeExchangeServices[Client, User]
    ) -> DeviceCodeExchangeServices[Client, User]:
        """Every worker shares one in-process store, so a handle is the store itself."""
        return services

    async def make_services(
        self, barriers: DeviceCodeExchangeBarriers
    ) -> DeviceCodeExchangeServices[Client, User]:
        users, clients = _services()
        devices = MemoryDeviceAuthorizationService(client_service=clients, user_service=users)
        return DeviceCodeExchangeServices(
            user_service=users,
            client_service=clients,
            device_authorization_service=devices,
            token_store=MemoryTokenStore(
                client_service=clients, user_service=users, device_authorization_service=devices
            ),
        )


class TestLockingDeviceCodeExchange(_MemoryRegistration, DeviceCodeExchangeContract[Client, User]):
    """A store that awaits between its claim and its insert, held there by the barrier."""

    async def make_services(
        self, barriers: DeviceCodeExchangeBarriers
    ) -> DeviceCodeExchangeServices[Client, User]:
        return locking_device_code_exchange_services(barriers)


class TestMemoryTokenRotation(_MemoryRegistration, TokenRotationContract[Client, User]):
    """MemoryTokenStore claims and inserts in one synchronous step, so it cannot be held."""

    rotate_awaits_barrier: ClassVar[bool] = False

    async def make_services(
        self, barriers: TokenRotationBarriers
    ) -> TokenRotationServices[Client, User]:
        users, clients = _services()
        return TokenRotationServices(
            user_service=users,
            client_service=clients,
            token_store=MemoryTokenStore(client_service=clients, user_service=users),
        )


class TestLockingTokenRotation(_MemoryRegistration, TokenRotationContract[Client, User]):
    """A store that awaits between its claim and its insert, held there by the barrier."""

    async def make_services(
        self, barriers: TokenRotationBarriers
    ) -> TokenRotationServices[Client, User]:
        return locking_rotation_services(barriers)


class TestMemoryTokenExchange(_MemoryRegistration, TokenExchangeContract[Client, User]):
    async def make_services(self) -> TokenExchangeServices[Client, User]:
        users, clients = _services()
        return TokenExchangeServices(
            user_service=users,
            client_service=clients,
            token_store=MemoryTokenStore(client_service=clients, user_service=users),
        )


class TestMemoryDpopTokenStorage(_MemoryRegistration, DpopTokenStorageContract[Client, User]):
    async def make_services(self) -> DpopTokenStorageServices[Client, User]:
        users, clients = _services()
        return DpopTokenStorageServices(
            user_service=users,
            client_service=clients,
            token_store=MemoryTokenStore(client_service=clients, user_service=users),
        )


class TestSqliteCodeExchange(_MemoryRegistration, CodeExchangeContract[Client, User]):
    """The sqlite reference store: every handle is its own connection to one database.

    It claims and inserts in one transaction run off the loop, so it cannot be held.
    """

    exchange_awaits_barrier: ClassVar[bool] = False
    supported_resource: ClassVar[str | None] = "https://api.example.com/"

    async def make_services(
        self, barriers: CodeExchangeBarriers
    ) -> CodeExchangeServices[Client, User]:
        return _sqlite_stores.SqliteDatabase.create().code_exchange_services()

    async def open_handle(
        self, services: CodeExchangeServices[Client, User]
    ) -> CodeExchangeServices[Client, User]:
        return _sqlite_stores.database_of(services).code_exchange_services()

    async def close_handle(self, services: CodeExchangeServices[Client, User]) -> None:
        _sqlite_stores.close(services)


class TestSqliteTokenRotation(_MemoryRegistration, TokenRotationContract[Client, User]):
    """The sqlite reference store: every handle is its own connection to one database."""

    rotate_awaits_barrier: ClassVar[bool] = False

    async def make_services(
        self, barriers: TokenRotationBarriers
    ) -> TokenRotationServices[Client, User]:
        return _sqlite_stores.SqliteDatabase.create().rotation_services()

    async def open_handle(
        self, services: TokenRotationServices[Client, User]
    ) -> TokenRotationServices[Client, User]:
        return _sqlite_stores.database_of(services).rotation_services()

    async def close_handle(self, services: TokenRotationServices[Client, User]) -> None:
        _sqlite_stores.close(services)


class TestMemoryDiscoveryCache(DiscoveryCacheContract):
    async def make_cache(self) -> DiscoveryCache:
        return MemoryDiscoveryCache()


class TestMemoryTokenReader(TokenReaderContract[Client, User]):
    """MemoryTokenStore as a reader: a saved token, plus unknown, revoked and empty ones."""

    async def make_fixture(self) -> TokenReaderFixture[Client, User]:
        users, clients = _services()
        user, client = User(id="user-1", username="user-1"), Client(id="client-1")
        await users.add(user, "pw")
        await clients.add(client)
        store = MemoryTokenStore[Client, User](client_service=clients, user_service=users)
        later = SYSTEM_CLOCK.now() + timedelta(hours=1)
        valid, revoked = "valid-access-token", "revoked-access-token"
        for value in (valid, revoked):
            await store.save(
                Token(
                    access_token=Secret(value),
                    access_token_expires_at=later,
                    client=client,
                    user=user,
                    scope=Scope("read write"),
                )
            )
        await store.revoke(revoked, TokenTypeHint.ACCESS_TOKEN)
        return TokenReaderFixture(
            reader=store,
            valid_access_token=valid,
            client_id="client-1",
            user_id="user-1",
            scope="read write",
            invalid_access_tokens=("unknown-access-token", revoked, ""),
        )


class TestMemoryAuthRequestStorage(AuthRequestStorageContract):
    async def make_store(self) -> AuthRequestStorage:
        return MemoryAuthRequestStorage()


class TestSqliteAuthRequestStorage(AuthRequestStorageContract):
    """A store shared by every user, reached through a connection per call."""

    clear_scope: ClassVar[Literal["all", "scoped"]] = "scoped"

    async def make_store(self) -> AuthRequestStorage:
        return _sqlite_stores.auth_request_storage()

    async def open_handle(self, store: AuthRequestStorage) -> AuthRequestStorage:
        return _sqlite_stores.open_auth_request_handle(store)

    async def close_handle(self, store: AuthRequestStorage) -> None:
        _sqlite_stores.close_auth_request_handle(store)


class TestMemoryDpopReplayStore(DpopReplayStoreContract):
    async def make_store(self) -> DpopReplayStore:
        return MemoryDpopReplayStore()
