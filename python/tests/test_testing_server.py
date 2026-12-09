"""``create_memory_authorization_server``: the cases of ``typescript/src/testing/server.test.ts``."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest

from udibo.oauth2 import Client, User
from udibo.oauth2.basic_auth import encode_basic_auth
from udibo.oauth2.client import (
    AuthorizationServerEndpoints,
    DirectClient,
    MemoryAuthRequestStorage,
    MemoryRefreshTokenStorage,
)
from udibo.oauth2.errors import OAuth2Error
from udibo.oauth2.http import Request, Response
from udibo.oauth2.scope import Scope
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizeAuthenticationRequest,
    ConsentDecision,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.testing import (
    ManualClock,
    MemoryAuthorizationServerClientSeed,
    MemoryAuthorizationServerGrants,
    MemoryAuthorizationServerHarness,
    MemoryAuthorizationServerUserSeed,
    create_memory_authorization_server,
)
from udibo.oauth2.transport import HttpLimits

FORM = "application/x-www-form-urlencoded"
LIMITS = HttpLimits()


def form(url: str, params: dict[str, str], **headers: str) -> Request:
    return Request(
        method="POST",
        url=url,
        headers=(("content-type", FORM), *headers.items()),
        body=urlencode(params).encode(),
    )


def json_of(response: Response) -> dict[str, Any]:
    return json.loads(response.body)  # type: ignore[no-any-return]


def user_seed(
    user_id: str, username: str, password: str
) -> MemoryAuthorizationServerUserSeed[User]:
    return MemoryAuthorizationServerUserSeed(
        user=User(id=user_id, username=username), password=password
    )


def client_seed(
    client: Client, secret: str | None = None, owner_user_id: str | None = None
) -> MemoryAuthorizationServerClientSeed[Client]:
    return MemoryAuthorizationServerClientSeed(
        client=client, secret=secret, owner_user_id=owner_user_id
    )


async def metadata(oauth: MemoryAuthorizationServerHarness[Any, Any]) -> dict[str, Any]:
    response = await oauth.server.handle_metadata_request(
        Request(method="GET", url="http://localhost/.well-known/oauth-authorization-server")
    )
    return json_of(response)


async def test_seeds_users_and_clients_and_dispatches_in_process() -> None:
    oauth = await create_memory_authorization_server(
        users=[user_seed("u1", "alice", "password")],
        clients=[
            client_seed(
                Client(
                    id="client-1",
                    grants=("client_credentials", "authorization_code", "refresh_token"),
                    redirect_uris=("http://app/cb",),
                ),
                "secret",
                "u1",
            )
        ],
    )
    response = await oauth.transport.send(
        form(
            "http://localhost/oauth2/token",
            {"grant_type": "client_credentials"},
            authorization=encode_basic_auth("client-1", "secret"),
        ),
        LIMITS,
    )
    assert response.status == 200
    body = json_of(response)
    assert body["token_type"] == "Bearer"
    assert isinstance(body["access_token"], str)


async def test_mints_introspects_validates_and_revokes_a_machine_token() -> None:
    oauth = await create_memory_authorization_server(
        clients=[client_seed(Client(id="m2m", grants=("client_credentials",)), "s")]
    )
    authorization = encode_basic_auth("m2m", "s")

    async def post(path: str, params: dict[str, str]) -> Response:
        return await oauth.transport.send(
            form(f"http://localhost/oauth2/{path}", params, authorization=authorization), LIMITS
        )

    token_response = await post("token", {"grant_type": "client_credentials", "scope": "read"})
    assert token_response.status == 200
    access_token = json_of(token_response)["access_token"]

    introspection = json_of(await post("introspect", {"token": access_token}))
    assert introspection["active"] is True
    assert introspection["client_id"] == "m2m"
    assert "sub" not in introspection
    assert "username" not in introspection

    resource_server: ResourceServer[Client, User] = ResourceServer(
        services=ResourceServerServices(token_service=oauth.services.token_service)
    )
    context = await resource_server.authenticate(
        Request(
            method="GET",
            url="http://api.localhost/resource",
            headers=(("authorization", f"Bearer {access_token}"),),
        ),
        Scope("read"),
    )
    assert context.client.id == "m2m"
    assert context.user is None

    assert (await post("revoke", {"token": access_token})).status == 200
    assert json_of(await post("introspect", {"token": access_token}))["active"] is False


async def test_publishes_metadata_that_reflects_the_configured_grants() -> None:
    oauth = await create_memory_authorization_server(
        grants=MemoryAuthorizationServerGrants(authorization_code=True, client_credentials=False)
    )
    response = await oauth.transport.send(
        Request(method="GET", url="http://localhost/.well-known/oauth-authorization-server"), LIMITS
    )
    assert response.status == 200
    body = json_of(response)
    assert body["issuer"] == "http://localhost"
    assert "authorization_code" in body["grant_types_supported"]
    assert "client_credentials" not in body["grant_types_supported"]


async def test_serves_a_direct_client_through_its_transport() -> None:
    oauth = await create_memory_authorization_server(
        users=[user_seed("service-user", "m2m-owner", "irrelevant")],
        clients=[
            client_seed(Client(id="m2m", grants=("client_credentials",)), "shh", "service-user")
        ],
    )
    async with DirectClient(
        client_id="m2m",
        client_secret="shh",
        endpoints=AuthorizationServerEndpoints(token="http://localhost/oauth2/token"),
        transport=oauth.transport,
    ) as client:
        tokens = await client.get_client_credentials_token()
    assert isinstance(tokens.access_token.expose(), str)


async def test_add_user_and_add_client_seed_mid_test() -> None:
    oauth = await create_memory_authorization_server()
    await oauth.add_user(User(id="u9", username="late"), "pw")
    await oauth.add_client(Client(id="late-client", grants=("client_credentials",)), "s")
    seeded_user = await oauth.services.user_service.get("u9")
    assert seeded_user is not None
    assert seeded_user.username == "late"
    seeded_client = await oauth.services.client_service.get("late-client")
    assert seeded_client is not None
    assert seeded_client.id == "late-client"


async def test_the_transport_refuses_the_authorization_endpoint() -> None:
    oauth = await create_memory_authorization_server()
    with pytest.raises(ValueError, match="cannot dispatch the authorization endpoint"):
        await oauth.transport.send(
            Request(
                method="GET",
                url="http://localhost/oauth2/authorize?response_type=code&client_id=x&state=s",
            ),
            LIMITS,
        )


async def test_the_transport_refuses_an_origin_the_server_does_not_serve() -> None:
    oauth = await create_memory_authorization_server()
    with pytest.raises(
        ValueError, match=r"http://evil\.test is not an origin this authorization server serves"
    ):
        await oauth.transport.send(
            form("http://evil.test/oauth2/token", {"grant_type": "client_credentials"}), LIMITS
        )
    with pytest.raises(ValueError, match="is not an origin this authorization server serves"):
        await oauth.transport.send(
            Request(method="GET", url="http://evil.test/.well-known/openid-configuration"), LIMITS
        )


@pytest.mark.parametrize("refresh_token", [True, False])
async def test_issues_a_password_grant_refresh_token_only_with_the_refresh_grant(
    *, refresh_token: bool
) -> None:
    oauth = await create_memory_authorization_server(
        grants=MemoryAuthorizationServerGrants(password=True, refresh_token=refresh_token),
        users=[user_seed("u1", "alice", "pw")],
        clients=[
            client_seed(
                Client(
                    id="app",
                    grants=("password", *(("refresh_token",) if refresh_token else ())),
                ),
                "s",
            )
        ],
    )
    response = await oauth.transport.send(
        form(
            "http://localhost/oauth2/token",
            {"grant_type": "password", "username": "alice", "password": "pw"},
            authorization=encode_basic_auth("app", "s"),
        ),
        LIMITS,
    )
    assert response.status == 200
    assert isinstance(json_of(response).get("refresh_token"), str) is refresh_token


def _spa_harness_seeds() -> dict[str, Any]:
    return {
        "users": [user_seed("u1", "alice", "pw")],
        "clients": [
            client_seed(
                Client(
                    id="spa",
                    grants=("authorization_code", "refresh_token"),
                    redirect_uris=("http://app/cb",),
                )
            )
        ],
    }


def _spa_client(oauth: MemoryAuthorizationServerHarness[Any, Any]) -> DirectClient:
    return DirectClient(
        auth_request_storage=MemoryAuthRequestStorage(),
        refresh_token_storage=MemoryRefreshTokenStorage(),
        client_id="spa",
        redirect_uri="http://app/cb",
        endpoints=AuthorizationServerEndpoints(
            authorization="http://localhost/oauth2/authorize",
            token="http://localhost/oauth2/token",
        ),
        id_token_keys={"keys": []},
        expected_issuer="http://localhost",
        transport=oauth.transport,
    )


async def test_authorize_drives_the_authorize_leg_and_yields_a_redeemable_code() -> None:
    oauth = await create_memory_authorization_server(**_spa_harness_seeds())
    async with _spa_client(oauth) as client:
        begin = await client.login(scope="read")
        redirect = await oauth.authorize(begin.url)
        assert redirect.status == 302
        callback = redirect.header("location") or ""
        assert "code" in dict(parse_qsl(urlsplit(callback).query))
        result = await client.handle_authorization_callback(urlsplit(callback).query)
    assert isinstance(result.tokens.access_token.expose(), str)


async def test_authorize_signs_in_as_a_chosen_user_or_through_callbacks() -> None:
    oauth = await create_memory_authorization_server(**_spa_harness_seeds())
    await oauth.add_user(User(id="u2", username="bob"), "pw")
    seen: list[str] = []

    async def authenticate(
        _request: Request, _authentication: AuthorizeAuthenticationRequest[Client], /
    ) -> AuthenticatedUser[User]:
        seen.append("authenticate")
        return AuthenticatedUser(user=User(id="u2", username="bob"))

    async def deny(
        _client: Client,
        _scope: Scope | None,
        _user: User,
        _authentication: AuthorizeAuthenticationRequest[Client],
        /,
    ) -> ConsentDecision:
        seen.append("consent")
        return ConsentDecision(approved=False)

    async with _spa_client(oauth) as client:
        begin = await client.login(scope="read")
        as_bob = await oauth.authorize(begin.url, user=User(id="u2", username="bob"))
        assert as_bob.status == 302
        begin = await client.login(scope="read")
        denied = await oauth.authorize(
            begin.url, authenticate_user=authenticate, handle_consent=deny
        )
        assert dict(parse_qsl(urlsplit(denied.header("location") or "").query))["error"] == (
            "access_denied"
        )
    assert seen == ["authenticate", "consent"]


async def test_authorize_with_no_user_says_what_to_seed() -> None:
    oauth = await create_memory_authorization_server(clients=_spa_harness_seeds()["clients"])
    async with _spa_client(oauth) as client:
        begin = await client.login(scope="read")
        with pytest.raises(LookupError, match="no user to authenticate as"):
            await oauth.authorize(begin.url)


async def test_add_user_makes_the_first_user_the_default() -> None:
    oauth = await create_memory_authorization_server(clients=_spa_harness_seeds()["clients"])
    await oauth.add_user(User(id="u1", username="alice"), "pw")
    await oauth.add_user(User(id="u2", username="bob"), "pw")
    async with _spa_client(oauth) as client:
        begin = await client.login(scope="read")
        redirect = await oauth.authorize(begin.url)
        result = await client.handle_authorization_callback(
            urlsplit(redirect.header("location") or "").query
        )
    token = await oauth.services.token_service.get_token(result.tokens.access_token.expose())
    assert token is not None
    assert token.user is not None
    assert token.user.id == "u1"


async def test_serves_device_authorization_with_the_default_verification_uri() -> None:
    oauth = await create_memory_authorization_server(
        clients=[
            client_seed(
                Client(id="device-client", grants=("urn:ietf:params:oauth:grant-type:device_code",))
            )
        ]
    )
    response = await oauth.transport.send(
        form("http://localhost/oauth2/device_authorization", {"client_id": "device-client"}),
        LIMITS,
    )
    assert response.status == 200
    body = json_of(response)
    assert isinstance(body["device_code"], str)
    assert body["verification_uri"] == "http://localhost/device"


async def test_does_not_advertise_device_authorization_with_the_grant_off() -> None:
    oauth = await create_memory_authorization_server(
        grants=MemoryAuthorizationServerGrants(device_code=False)
    )
    assert "device_authorization_endpoint" not in await metadata(oauth)


async def test_advertises_an_explicit_device_endpoint_with_the_grant_off() -> None:
    oauth = await create_memory_authorization_server(
        grants=MemoryAuthorizationServerGrants(device_code=False),
        endpoints={"device_authorization": "http://localhost/custom/device"},
    )
    assert (await metadata(oauth))["device_authorization_endpoint"] == (
        "http://localhost/custom/device"
    )


async def test_advertises_the_default_device_endpoint_with_the_grant_on() -> None:
    oauth = await create_memory_authorization_server()
    assert (await metadata(oauth))["device_authorization_endpoint"] == (
        "http://localhost/oauth2/device_authorization"
    )


async def test_an_endpoint_set_to_none_falls_back_to_the_server_default() -> None:
    oauth = await create_memory_authorization_server(
        endpoints={"revocation": None, "token": "http://localhost/custom/token"},
        scopes_supported=["read"],
    )
    body = await metadata(oauth)
    assert body["revocation_endpoint"] == "http://localhost/revoke"
    assert body["token_endpoint"] == "http://localhost/custom/token"
    assert body["scopes_supported"] == ["read"]


async def test_refuses_an_unknown_endpoint_name() -> None:
    with pytest.raises(ValueError, match="unknown endpoints"):
        await create_memory_authorization_server(endpoints={"deviceAuthorization": None})  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


async def test_uses_the_clock_it_is_given_for_expiry() -> None:
    clock = ManualClock()
    oauth = await create_memory_authorization_server(
        clock=clock,
        clients=[client_seed(Client(id="m2m", grants=("client_credentials",)), "s")],
        realm="tests",
    )
    response = await oauth.transport.send(
        form(
            "http://localhost/oauth2/token",
            {"grant_type": "client_credentials"},
            authorization=encode_basic_auth("m2m", "s"),
        ),
        LIMITS,
    )
    access_token = json_of(response)["access_token"]
    stored = await oauth.services.token_service.get_token(access_token)
    assert stored is not None
    assert stored.access_token_expires_at is not None
    assert stored.access_token_expires_at > clock.now()

    async def active() -> object:
        answer = await oauth.transport.send(
            form(
                "http://localhost/oauth2/introspect",
                {"token": access_token},
                authorization=encode_basic_auth("m2m", "s"),
            ),
            LIMITS,
        )
        return json_of(answer)["active"]

    assert await active() is True
    clock.advance(timedelta(hours=2))
    assert await active() is False


async def test_refuses_an_empty_endpoint_url() -> None:
    with pytest.raises(ValueError, match=r"endpoints \['revocation'\] are empty"):
        await create_memory_authorization_server(endpoints={"revocation": ""})


async def test_refuses_the_password_grant_by_default() -> None:
    oauth = await create_memory_authorization_server(
        users=[user_seed("u1", "alice", "pw")],
        clients=[client_seed(Client(id="ropc", grants=("password",)), "s")],
    )
    assert "password" not in (await metadata(oauth))["grant_types_supported"]
    response = await oauth.transport.send(
        form(
            "http://localhost/oauth2/token",
            {"grant_type": "password", "username": "alice", "password": "pw"},
            authorization=encode_basic_auth("ropc", "s"),
        ),
        LIMITS,
    )
    assert response.status == 400
    assert json_of(response)["error"] == "unsupported_grant_type"


async def test_serves_the_password_grant_when_enabled() -> None:
    oauth = await create_memory_authorization_server(
        grants=MemoryAuthorizationServerGrants(password=True),
        users=[user_seed("u1", "alice", "pw")],
        clients=[client_seed(Client(id="ropc", grants=("password",)), "s")],
    )
    response = await oauth.transport.send(
        form(
            "http://localhost/oauth2/token",
            {"grant_type": "password", "username": "alice", "password": "pw"},
            authorization=encode_basic_auth("ropc", "s"),
        ),
        LIMITS,
    )
    assert response.status == 200


async def test_authorize_refuses_a_request_without_a_code_challenge() -> None:
    oauth = await create_memory_authorization_server(**_spa_harness_seeds())
    query = urlencode(
        {
            "response_type": "code",
            "client_id": "spa",
            "redirect_uri": "http://app/cb",
            "scope": "read",
            "state": "s",
        }
    )
    redirect = await oauth.authorize(f"http://localhost/oauth2/authorize?{query}")
    params = dict(parse_qsl(urlsplit(redirect.header("location") or "").query))
    assert params["error"] == "invalid_request"
    assert "code" not in params


async def test_authorize_refuses_user_with_authenticate_user() -> None:
    oauth = await create_memory_authorization_server(**_spa_harness_seeds())

    async def authenticate(
        _request: Request, _authentication: AuthorizeAuthenticationRequest[Client], /
    ) -> AuthenticatedUser[User]:
        raise AssertionError

    with pytest.raises(ValueError, match="not both"):
        await oauth.authorize(
            "http://localhost/oauth2/authorize",
            user=User(id="u1", username="alice"),
            authenticate_user=authenticate,
        )


async def test_the_first_seeded_user_stays_the_default() -> None:
    oauth = await create_memory_authorization_server(
        users=[user_seed("u1", "alice", "pw"), user_seed("u2", "bob", "pw")],
        clients=_spa_harness_seeds()["clients"],
    )
    await oauth.add_user(User(id="u3", username="carol"), "pw")
    async with _spa_client(oauth) as client:
        begin = await client.login(scope="read")
        redirect = await oauth.authorize(begin.url)
        result = await client.handle_authorization_callback(
            urlsplit(redirect.header("location") or "").query
        )
    token = await oauth.services.token_service.get_token(result.tokens.access_token.expose())
    assert token is not None
    assert token.user is not None
    assert token.user.id == "u1"


async def test_an_authorization_code_expires_on_the_given_clock() -> None:
    clock = ManualClock()
    oauth = await create_memory_authorization_server(clock=clock, **_spa_harness_seeds())
    async with _spa_client(oauth) as client:
        begin = await client.login(scope="read")
        redirect = await oauth.authorize(begin.url)
        clock.advance(timedelta(minutes=11))
        with pytest.raises(OAuth2Error) as raised:
            await client.handle_authorization_callback(
                urlsplit(redirect.header("location") or "").query
            )
    assert raised.value.code == "invalid_grant"


async def test_a_device_code_expires_on_the_given_clock() -> None:
    clock = ManualClock()
    oauth = await create_memory_authorization_server(
        clock=clock,
        clients=[
            client_seed(
                Client(id="device-client", grants=("urn:ietf:params:oauth:grant-type:device_code",))
            )
        ],
    )
    started = await oauth.transport.send(
        form("http://localhost/oauth2/device_authorization", {"client_id": "device-client"}),
        LIMITS,
    )
    device_code = json_of(started)["device_code"]
    clock.advance(timedelta(hours=1))
    response = await oauth.transport.send(
        form(
            "http://localhost/oauth2/token",
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": device_code,
                "client_id": "device-client",
            },
        ),
        LIMITS,
    )
    assert response.status == 400
    assert json_of(response)["error"] == "expired_token"


async def test_refuses_an_endpoint_url_that_is_not_a_string() -> None:
    with pytest.raises(TypeError, match="endpoint token must be a URL string or None"):
        await create_memory_authorization_server(endpoints={"token": 1})  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
