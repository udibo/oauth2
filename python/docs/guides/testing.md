# Test your integration

`udibo.oauth2.testing` holds what your tests need: in-memory services, a real
authorization server reachable in-process, a clock you move by hand, a
stand-in for a Udibo Identity tenant, and the contract suites your own stores
must pass. `udibo.oauth2.bff.testing` seeds BFF sessions. Install the
`testing` extra in your dev dependencies; it brings pytest and pytest-asyncio
for the contract suites.

```sh
pip install "udibo-oauth2[testing]"
```

| Import | Adds |
| ------ | ---- |
| `udibo.oauth2.testing` | In-memory services, `create_memory_authorization_server`, `ManualClock`, `create_fake_tenant`, test passkey authenticators |
| `udibo.oauth2.testing.contract` | The contract suites, as pytest classes to subclass |
| `udibo.oauth2.bff.testing` | `create_test_session`, `create_authenticated_test_session`, `read_test_session` |

## Test protected routes without an issuer

Build your resource server over a `TokenReader` that answers from a dict, and
call the app in-process with `httpx.ASGITransport`. Your routes, scope checks
and error answers run as in production; only the token lookup is replaced.
[Protect an API](protect-an-api.md#test-it) shows the whole test.

## Run client code against a real server

`create_memory_authorization_server` builds the library's real authorization
server over the in-memory services and seeds it. Its `transport` answers the
server's requests in-process, so hand it to the code under test in place of
the default HTTP transport: no socket and no mocked responses.

```python
import asyncio

from udibo.oauth2 import Client
from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
from udibo.oauth2.testing import (
    MemoryAuthorizationServerClientSeed,
    create_memory_authorization_server,
)


async def main() -> None:
    oauth = await create_memory_authorization_server(
        clients=[
            MemoryAuthorizationServerClientSeed(
                client=Client(id="worker", grants=("client_credentials",)), secret="s"
            )
        ]
    )
    async with DirectClient(
        client_id="worker",
        client_secret="s",
        endpoints=AuthorizationServerEndpoints(token="http://localhost/oauth2/token"),
        transport=oauth.transport,
    ) as client:
        token = await client.get_client_credentials_token()
    assert token.token_type == "Bearer"


asyncio.run(main())
```

Seed users with `users=[MemoryAuthorizationServerUserSeed(...)]`, and drive
the authorization code flow with `await oauth.authorize(url)`, which signs in
the first seeded user unless you pass another.

## Test a server-side callback

If a manual token request works but browser sign-in fails, trace a fresh
sign-in from the start. A saved code is single-use and belongs to the
request that created it. Keep codes, query strings, tokens and cookies
out of test logs.

| Checkpoint | Expected result | If it fails |
| --- | --- | --- |
| Provider selection | The pending request and callback route name the same provider. | Stop before exchange if the provider differs. Check each registered redirect URI. |
| Browser return | Python receives the callback with the browser's pending state. | Check routing and cookie scope. Confirm that a different worker can retrieve the pending request. |
| Token request | The server uses the same client and redirect URI, with the saved PKCE verifier. | Compare the request parameters with the registration. Start a new sign-in after a failed attempt. |
| UserInfo | The GET succeeds and its subject matches the verified ID token. | Keep the user signed out on a mismatch. Check the issuer and which browser owns the session. |

Run the [PKCE example](add-sign-in.md#test-server-side-pkce-in-python)
to check one sign-in and a UserInfo request. Then run the
[two-provider example](adopt-with-your-current-provider.md#use-two-openid-connect-providers-in-python)
to check that the same subject at two issuers yields distinct account
keys. Both use in-process transports. Check the actual routing and
cookie settings separately in a browser against the registered origin.

## Control time

Pass a `ManualClock` as the `clock` of the server, the BFF, the client and
your services, then move it to cross an expiry without sleeping.

```python
from datetime import UTC, datetime, timedelta

from udibo.oauth2.testing import ManualClock

clock = ManualClock(datetime(2030, 1, 1, tzinfo=UTC))
clock.advance(timedelta(hours=1))
assert clock.now() == datetime(2030, 1, 1, 1, tzinfo=UTC)
```

## Seed a BFF session

`create_authenticated_test_session` mints an access token in the token store
your resource server reads, stores a session holding it, and returns the
session's `Cookie` header, so a test reaches a route `bff.protect` guards
without the sign-in round trip. `create_test_session` stores a session with
whatever tokens you give it, for routes that only read the session. Requests
with the cookie also need the CSRF header.

<!-- prelude
from typing import cast
from udibo.oauth2 import Client, User
from udibo.oauth2.asgi import ASGIApp
from udibo.oauth2.bff import Bff
from udibo.oauth2.server import TokenStore
bff = cast("Bff", None)
app = cast("ASGIApp", None)
token_store = cast("TokenStore[Client, User]", None)
-->
```python no_run
import httpx

from udibo.oauth2 import Client, Scope, User
from udibo.oauth2.bff.testing import create_authenticated_test_session


async def test_notes() -> None:
    cookie = await create_authenticated_test_session(
        bff,
        token_service=token_store,  # the store bff's resource server reads
        client=Client(id="web"),
        user=User(id="user-1"),
        scope=Scope("notes:read"),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost"
    ) as http:
        response = await http.get(
            "/api/notes",
            headers={"cookie": cookie, bff.csrf_header_name or "x-csrf": "1"},
        )
    assert response.status_code == 200
```

## Check your own stores

When you implement a service over your database, prove it with the contract
suite for its Protocol: the same cases every implementation, in every
language this project ships, must pass. Subclass the suite as a pytest
`Test...` class and implement its factory methods; each case becomes a test
marked with its id. The suites register their `contract` marker through the package's pytest
plugin, so `pytest -m contract` selects them.

Here `PgUsers` and `PgClients` stand for your own services; registering a
user or client is not part of the Protocols, so the suite asks you how.

<!-- prelude
from udibo.oauth2.testing import MemoryClientService as PgClients
from udibo.oauth2.testing import MemoryUserService as PgUsers
-->
```python no_run
from udibo.oauth2 import Client, User
from udibo.oauth2.server import ClientService, UserService
from udibo.oauth2.testing.contract import ClientServiceContract, ClientServices


class TestPgClients(ClientServiceContract[Client, User]):
    async def make_services(self) -> ClientServices[Client, User]:
        users = PgUsers[User]()
        return ClientServices(
            user_service=users, client_service=PgClients[Client, User](user_service=users)
        )

    async def add_user(self, service: UserService[User], user: User, password: str) -> None:
        assert isinstance(service, PgUsers)
        await service.add(user, password)

    async def add_client(
        self,
        service: ClientService[Client, User],
        client: Client,
        secret: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        assert isinstance(service, PgClients)
        await service.add(client, secret, owner_user_id)
```

| Service you implement | Suite |
| --------------------- | ----- |
| `ClientService`, `UserService` | `ClientServiceContract`, `UserServiceContract` |
| `TokenStore` and its parts | `TokenStoreContract`, `CodeExchangeContract`, `DeviceCodeExchangeContract`, `TokenRotationContract`, `TokenExchangeContract` |
| `AuthorizationCodeService` | `AuthorizationCodeServiceContract` |
| `DeviceAuthorizationService` | `DeviceAuthorizationServiceContract` |
| `TokenPolicy`, `TokenReader` | `TokenPolicyContract`, `TokenReaderContract` |
| DPoP replay store | `DpopReplayStoreContract` |
| BFF `SessionStore` | `SessionStoreContract` |
| Client `AuthRequestStorage`, `DiscoveryCache`, DPoP token storage | `AuthRequestStorageContract`, `DiscoveryCacheContract`, `DpopTokenStorageContract` |
| Identity stores | `IdentityUserStoreContract`, `MfaStoreContract`, `PasskeyStoreContract`, `OtpStoreContract`, and the rest in `udibo.oauth2.testing.contract` |

The repository's own `tests/` run every suite against the in-memory services,
and are complete fixtures to copy from.

## Test an app that signs in with Udibo

`FakeTenant` stands in for a Udibo Identity tenant: discovery, authorize,
token, revocation, introspection, UserInfo and JWKS, plus the permission check
and organization endpoints, with the shapes and refusals a real tenant uses.
Its `transport` answers requests to its issuer in-process; hand it to your
`DirectClient` or token reader.

```python
import asyncio

from udibo.oauth2.testing import (
    FakeTenantClient,
    FakeTenantTokenRequest,
    FakeTenantUser,
    create_fake_tenant,
)


async def main() -> None:
    tenant = await create_fake_tenant(issuer="https://tenant.example.com")
    await tenant.add_client(
        FakeTenantClient(
            id="web",
            secret="web-secret",
            redirect_uris=("http://localhost:3000/auth/callback",),
        )
    )
    await tenant.add_user(FakeTenantUser(id="user-1", username="ada"))

    # The next sign-in through the authorize endpoint is user-1.
    tenant.sign_in_as("user-1")

    # Or mint a token for testing an API directly.
    token = await tenant.issue_access_token(
        FakeTenantTokenRequest(client_id="web", user_id="user-1")
    )
    assert token


asyncio.run(main())
```

`TenantContract` runs the cases `FakeTenant` itself passes against a fixture
you point at a real tenant, so you can check that your tests' assumptions
hold there too.
