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

## Can two APIs use the same scope?

Yes. Reports and Billing can both call the permission to list records
`read`. Each API must check its own audience before it trusts that scope.
If only one registered app may call the route, check the client ID on the
verified token too. A client ID is public. Trust the issuer’s statement
about the client, never an ID supplied separately by the caller.

This test gives two apps the same user, issuer and scope. Each gets a
JWT with a single audience. Use Python 3.12 or later with
`pip install udibo-oauth2`. Save the program as `check_api.py` and run
`python check_api.py`. The fake issuer and both APIs run in one process.

```python
"""Check two API audiences, one shared scope and a per-API client policy."""

import asyncio

from udibo.oauth2 import Client, InsufficientScopeError, InvalidTokenError, User
from udibo.oauth2.http import Request
from udibo.oauth2.models import AccessTokenFormat
from udibo.oauth2.scope import Scope
from udibo.oauth2.server import (
    JwksTokenReader,
    JwtAccessTokenClaims,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.testing import (
    FakeTenantClient,
    FakeTenantTokenRequest,
    FakeTenantUser,
    create_fake_tenant,
)


def client_of(claims: JwtAccessTokenClaims) -> Client:
    """Read the client identity from verified claims."""
    name = claims.get("client_id")
    if not name:
        raise InvalidTokenError("missing client identity", status=401)
    return Client(id=name)


async def main() -> None:
    """Test API decisions using an in-process issuer."""
    tenant = await create_fake_tenant(issuer="https://issuer.example")
    await tenant.add_user(FakeTenantUser(id="42", username="ada"))
    resources = {"dashboard": "https://reports.example", "invoices": "https://billing.example"}

    async def issue(client: str, scope: str = "read") -> str:
        return await tenant.issue_access_token(
            FakeTenantTokenRequest(client_id=client, user_id="42", scope=scope)
        )

    for name, audience in resources.items():
        await tenant.add_client(
            FakeTenantClient(id=name, access_token_format=AccessTokenFormat.JWT, audience=audience)
        )

    dashboard = await issue("dashboard")
    invoices = await issue("invoices")
    export = await issue("dashboard", "export")

    async def read(audience: str, token: str, allowed: str) -> int:
        reader = JwksTokenReader[Client, User](
            issuer=tenant.issuer,
            audience=audience,
            get_client=client_of,
            transport=tenant.transport,
        )
        api = ResourceServer(services=ResourceServerServices(token_service=reader))
        request = Request(
            method="GET",
            url=audience + "/records",
            headers=(("authorization", f"Bearer {token}"),),
        )
        try:
            auth = await api.authenticate(request, Scope("read"))
        except (InvalidTokenError, InsufficientScopeError) as error:
            return api.handle_auth_error(error).status
        return 200 if auth.client.id == allowed else 403

    reports = resources["dashboard"]
    billing = resources["invoices"]
    assert await read(reports, dashboard, "dashboard") == 200
    assert await read(billing, dashboard, "invoices") == 401
    assert await read(reports, invoices, "dashboard") == 401
    assert await read(billing, invoices, "invoices") == 200
    assert await read(reports, export, "dashboard") == 403
    assert await read(reports, dashboard, "invoices") == 403
    print("Reports and billing each accepted only their intended reader.")


asyncio.run(main())
```

| Token with `read` | Reports API | Billing API |
| --- | --- | --- |
| Dashboard token for Reports | 200 | 401 |
| Invoices token for Billing | 401 | 200 |

A token for the wrong API fails the audience check even with the right
scope. The last two checks isolate different reasons for a 403. The
dashboard has only `export` in the first. In the second the dashboard has
`read`, but the route has been changed to allow only the invoices client.

In an application, configure the expected issuer, audience and allowed
client on the server. Reuse the reader for requests to that API. The
example uses a fixed audience per test client to generate the cases.
It checks your API’s decisions on issued tokens. Authorization, consent
and access to an individual record still need separate tests.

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

That helper handles the request inside the fixture. To check your URLconf,
[send the authorization request through Django](django.md#implement-an-oauth-authorization-endpoint-in-django)
and inspect the callback without following it.

## Python Requests example with OAuth 2.0 client credentials

On a trusted backend, a worker without a signed-in user can get an access
token with [client credentials](host-an-authorization-server.md#test-client-credentials-in-python).
If a person needs to sign in, [compare the user and worker requests](#can-i-establish-an-oauth-session-with-python-requests).

For the worker case, run
`python -m pip install "udibo-oauth2[testing]" "requests>=2.34"`,
save this as `reports.py` and run `python reports.py`. The issuer and
API share an in-memory token store. Requests
[prepares](https://requests.readthedocs.io/en/latest/user/advanced/#prepared-requests)
two GETs. The test passes their authorization headers directly to the
resource server. Nothing leaves your process.

```python
import asyncio
from secrets import token_urlsafe

import requests

from udibo.oauth2 import AccessDeniedError, Client, InsufficientScopeError, Scope, User
from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
from udibo.oauth2.http import Request
from udibo.oauth2.server import ResourceServer, ResourceServerServices
from udibo.oauth2.testing import (
    MemoryAuthorizationServerClientSeed,
    create_memory_authorization_server,
)


def prepare(session: requests.Session, headers: dict[str, str]) -> Request:
    url = "https://api.example.com/reports"
    outgoing = session.prepare_request(requests.Request("GET", url, headers=headers))
    assert outgoing.url == url and outgoing.method == "GET"
    assert "Cookie" not in outgoing.headers
    authorization = outgoing.headers.get("Authorization")
    if authorization is None:
        return Request(method="GET", url=url)
    assert isinstance(authorization, str)
    return Request(method="GET", url=url, headers=(("authorization", authorization),))


async def main() -> None:
    secret = token_urlsafe(32)
    issuer = await create_memory_authorization_server(
        clients=[
            MemoryAuthorizationServerClientSeed(
                client=Client(id="worker", grants=("client_credentials",)), secret=secret
            )
        ]
    )
    async with DirectClient(
        client_id="worker",
        client_secret=secret,
        endpoints=AuthorizationServerEndpoints(token="http://localhost/oauth2/token"),
        transport=issuer.transport,
    ) as client:
        token = await client.get_client_credentials_token(scope="reports:read")
    assert token.token_type == "Bearer"

    with requests.Session() as session:
        session.trust_env = False  # Ignore local .netrc credentials in this test.
        auth = {"Authorization": f"Bearer {token.access_token.expose()}"}
        report = prepare(session, auth)
        another = prepare(session, {})

    api: ResourceServer[Client, User] = ResourceServer(
        services=ResourceServerServices(token_service=issuer.services.token_service)
    )
    reader = await api.authenticate(report, Scope("reports:read"))
    assert reader.client.id == "worker" and reader.user is None
    try:
        await api.authenticate(report, Scope("reports:write"))
    except InsufficientScopeError as error:
        assert api.handle_auth_error(error).status == 403
    else:
        raise AssertionError("Unexpected write access")
    try:
        await api.authenticate(another, Scope("reports:read"))
    except AccessDeniedError as error:
        assert api.handle_auth_error(error).status == 401
    else:
        raise AssertionError("Unexpected access on the second request")
    print("Worker read allowed. Write refused. Second request needs a token.")


asyncio.run(main())
```

Expect `Worker read allowed. Write refused. Second request needs a token.`
The first GET carries a [bearer token](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1)
with read scope. Requiring write scope on the same request produces a
403. Preparing a second GET through the same session without the header
produces a 401 when the API checks it.

In a deployed worker, restrict the credential to the trusted issuer
and send each access token only to its intended API over HTTPS. Keep
the header out of logs and session defaults. For a separate API, see
[how to verify tokens](protect-an-api.md#check-jwt-access-tokens).

### Can I establish an OAuth session with Python Requests?

A [`requests.Session`](https://requests.readthedocs.io/en/latest/user/advanced/#session-objects)
can keep cookies it receives. It starts without the user's browser cookies
and does not manage PKCE or exchange a code. Following an authorization
redirect with Requests can return an HTML sign-in page instead of JSON.

Open the authorization URL in the person's browser and let your registered
callback finish the exchange. [Run the PKCE check](add-sign-in.md#test-server-side-pkce-in-python)
to see how the client sends its access token on a GET to
the issuer's UserInfo endpoint. The test checks for subject `42`.
Compare that with `reports.py` above. Its token identifies the worker,
and the next GET prepared through the same session has no authorization
header.

For a separate API, request a token for that API and the scopes it requires.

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
| BFF session | The browser that signed in sees its own user at `/auth/session`. A new browser sees a signed-out state. | [Compare the two Django clients](django.md#test-sign-in-through-django). On a 403, check the CSRF header. On a 200, inspect `isAuthenticated`. |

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

In your BFF test file, install `pip install httpx` and supply your ASGI `app`, its `bff` and the same `token_store` used by the API.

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

In your store test file, import your two adapters as `PgUsers` and `PgClients` before this block.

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
