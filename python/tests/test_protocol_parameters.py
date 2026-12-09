"""Ported from ``typescript/src/server/protocol-parameters.test.ts``.

The TypeScript file runs each case on the core server and on the Hono
adapter; the adapter runs arrive with the Python framework adapters.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from typing import Any, cast

import pytest

from udibo.oauth2 import Client, Secret, Token, User
from udibo.oauth2.errors import InvalidRequestError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthenticatedClient,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    DeviceAuthorizationGrant,
    PasswordGrant,
    RefreshTokenGrant,
    TokenRequest,
    TokenRequestBinding,
)
from udibo.oauth2.testing import MemoryDeviceAuthorizationService

from ._server_fixtures import (
    PassThrough,
    basic_auth_header,
    body_of,
    create_test_services,
    form_request,
    header,
)

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
CUSTOM_GRANT = "urn:example:custom"
CLIENT = Client(
    id="fixture-client",
    grants=(
        "client_credentials",
        "authorization_code",
        "refresh_token",
        "password",
        DEVICE_GRANT,
        CUSTOM_GRANT,
    ),
)
ENDPOINTS = ("token", "revocation", "introspection", "device")
EXTENSIONS = ("resource", "audience", "custom")


def counted(target: object, names: tuple[str, ...], calls: list[str]) -> Any:
    """``target`` with each method in ``names`` recording its calls."""
    overrides: dict[str, object] = {}
    for name in names:
        original = cast("Callable[..., Awaitable[Any]]", getattr(target, name))

        def wrap(
            original: Callable[..., Awaitable[Any]] = original, name: str = name
        ) -> Callable[..., Awaitable[Any]]:
            async def recorded(*args: Any, **kwargs: Any) -> Any:
                calls.append(name)
                return await original(*args, **kwargs)

            return recorded

        overrides[name] = wrap()
    return PassThrough(target, **overrides)


class CustomGrant:
    """An extension grant that records its extension parameters."""

    grant_type = CUSTOM_GRANT
    issues_id_token = False
    issued_token_type = None
    singleton_parameters: tuple[str, ...] = ()
    required_services: dict[str, tuple[str, ...]] = {}  # noqa: RUF012 - read-only

    def __init__(self, inner: ClientCredentialsGrant[Client, User]) -> None:
        self._inner = inner
        self.extensions: dict[str, list[str]] = {}

    async def authenticate_client(
        self, token_request: TokenRequest, services: Any, /
    ) -> AuthenticatedClient[Client]:
        return await self._inner.authenticate_client(token_request, services)

    async def token(
        self,
        token_request: TokenRequest,
        services: Any,
        client: AuthenticatedClient[Client],
        binding: TokenRequestBinding | None,
        /,
    ) -> Token[Client, Any]:
        self.extensions = {name: token_request.body.get_all(name) for name in EXTENSIONS}
        return await self._inner.token(token_request, services, client, binding)


@dataclass
class Fixture:
    server: AuthorizationServer[Client, User]
    token_service: Any
    custom: CustomGrant
    calls: list[str]

    async def send(
        self, endpoint: str, fields: list[tuple[str, str]], headers: dict[str, str] | None = None
    ) -> Response:
        request = form_request(f"http://localhost/{endpoint}", fields, headers)
        handler = {
            "token": self.server.handle_token_request,
            "revocation": self.server.handle_revocation_request,
            "introspection": self.server.handle_introspection_request,
            "device": self.server.handle_device_authorization_request,
        }[endpoint]
        return await handler(request)

    def assert_no_work(self) -> None:
        assert self.calls == []


async def create_fixture(**options: Any) -> Fixture:
    test = create_test_services()
    devices: MemoryDeviceAuthorizationService[Client, User] = MemoryDeviceAuthorizationService(
        client_service=test.client_service, user_service=test.user_service, clock=test.clock
    )
    await test.client_service.add(CLIENT, "fixture-secret")
    await test.token_service.save(Token(client=CLIENT, access_token=Secret("fixture-token")))
    calls: list[str] = []
    services = test.services(
        client_service=counted(test.client_service, ("get_authenticated", "get"), calls),
        token_service=counted(
            test.token_service, ("get_token", "get_refresh_token", "save", "revoke"), calls
        ),
        user_service=test.user_service,
        authorization_code_service=counted(test.authorization_code_service, ("get",), calls),
        device_authorization_service=counted(devices, ("get_by_device_code", "save"), calls),
    )
    client_credentials: ClientCredentialsGrant[Client, User] = ClientCredentialsGrant(
        clock=test.clock
    )
    custom = CustomGrant(client_credentials)
    grant_methods = ("authenticate_client", "token")

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        calls.append("resolve")
        return AuthorizationServerContext(
            services=services,
            issuer="https://auth.example.com",
            verification_uri="https://auth.example.com/device",
        )

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        clock=test.clock,
        grants=AuthorizationServerGrants(
            client_credentials=counted(client_credentials, grant_methods, calls),
            authorization_code=counted(
                AuthorizationCodeGrant(clock=test.clock), grant_methods, calls
            ),
            refresh_token=counted(RefreshTokenGrant(clock=test.clock), grant_methods, calls),
            password=counted(PasswordGrant(clock=test.clock), grant_methods, calls),
            device_code=counted(DeviceAuthorizationGrant(clock=test.clock), grant_methods, calls),
            extra=(counted(custom, grant_methods, calls),),
        ),
        **options,
    )
    return Fixture(server=server, token_service=test.token_service, custom=custom, calls=calls)


class Fields:
    """Ordered form fields with URLSearchParams' set, append and delete."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self.pairs = pairs

    def get(self, name: str) -> str:
        return next(value for key, value in self.pairs if key == name)

    def set(self, name: str, value: str) -> None:
        if any(key == name for key, _ in self.pairs):
            index = next(i for i, (key, _) in enumerate(self.pairs) if key == name)
            self.delete(name)
            self.pairs.insert(index, (name, value))
        else:
            self.pairs.append((name, value))

    def append(self, name: str, value: str) -> None:
        self.pairs.append((name, value))

    def delete(self, name: str) -> None:
        self.pairs = [(key, value) for key, value in self.pairs if key != name]


def fields_for(endpoint: str, grant_type: str = "client_credentials") -> Fields:
    fields = Fields([("client_id", "fixture-client"), ("client_secret", "fixture-secret")])
    if endpoint == "token":
        for name, value in {
            "grant_type": grant_type,
            "scope": "read",
            "code": "fixture-code",
            "redirect_uri": "https://example.com/callback",
            "code_verifier": "A" * 43,
            "refresh_token": "fixture-refresh",
            "username": "fixture-user",
            "password": "fixture-password",
            "device_code": "fixture-device",
        }.items():
            fields.set(name, value)
    elif endpoint == "device":
        fields.set("scope", "read")
    else:
        fields.set("token", "fixture-token")
        fields.set("token_type_hint", "access_token")
    return fields


def assert_refusal(response: Response) -> None:
    assert response.status == 400
    assert header(response, "cache-control") == "no-store"
    assert header(response, "pragma") == "no-cache"
    assert header(response, "www-authenticate") is None
    body = body_of(response)
    assert body["error"] == "invalid_request"
    assert header(response, "content-type") == "application/json;charset=UTF-8"
    text = json.dumps(body)
    assert "fixture-secret" not in text
    assert "conflicting-value" not in text
    assert "status" not in body


CASES: list[tuple[str, str | None, tuple[str, ...]]] = [
    ("token", "client_credentials", ("grant_type", "client_id", "client_secret", "scope")),
    ("token", "authorization_code", ("code", "redirect_uri", "code_verifier")),
    ("token", "refresh_token", ("refresh_token", "scope")),
    ("token", "password", ("username", "password", "scope")),
    ("token", DEVICE_GRANT, ("device_code",)),
    ("revocation", None, ("client_id", "client_secret", "token", "token_type_hint")),
    ("introspection", None, ("client_id", "client_secret", "token", "token_type_hint")),
    ("device", None, ("client_id", "client_secret", "scope")),
]


def _singleton_cases() -> Iterator[Any]:
    for endpoint, grant_type, parameters in CASES:
        for parameter in parameters:
            for repetition in ("identical", "conflicting"):
                yield pytest.param(
                    endpoint,
                    grant_type,
                    parameter,
                    repetition,
                    id=f"{repetition}-{parameter}-{endpoint}-{grant_type or ''}",
                )


class TestSingletonProtocolFormParameters:
    @pytest.mark.parametrize(
        ("endpoint", "grant_type", "parameter", "repetition"), list(_singleton_cases())
    )
    async def test_refuses_a_repeated_parameter_before_context_authentication_or_storage(
        self, endpoint: str, grant_type: str | None, parameter: str, repetition: str
    ) -> None:
        fixture = await create_fixture()
        fields = fields_for(endpoint, grant_type or "client_credentials")
        fields.append(
            parameter, fields.get(parameter) if repetition == "identical" else "conflicting-value"
        )
        assert_refusal(await fixture.send(endpoint, fields.pairs))
        fixture.assert_no_work()
        token = await fixture.token_service.get_token("fixture-token")
        assert token is not None
        assert token.access_token.expose() == "fixture-token"

    @pytest.mark.parametrize("endpoint", ENDPOINTS)
    @pytest.mark.parametrize("secret", ["fixture-secret", "invalid-secret"])
    async def test_refuses_repeated_client_id_before_basic_authentication(
        self, endpoint: str, secret: str
    ) -> None:
        fixture = await create_fixture()
        fields = fields_for(endpoint)
        fields.append("client_id", "fixture-client")
        assert_refusal(
            await fixture.send(endpoint, fields.pairs, basic_auth_header("fixture-client", secret))
        )
        fixture.assert_no_work()

    @pytest.mark.parametrize("endpoint", ENDPOINTS)
    async def test_preserves_repeated_unknown_and_resource_audience_fields(
        self, endpoint: str
    ) -> None:
        fixture = await create_fixture()
        fields = fields_for(endpoint)
        for parameter in EXTENSIONS:
            fields.append(parameter, "first")
            fields.append(parameter, "second")
        response = await fixture.send(endpoint, fields.pairs)
        assert response.status == 200, response.body

    @pytest.mark.parametrize("endpoint", ENDPOINTS)
    async def test_preserves_valid_singleton_requests(self, endpoint: str) -> None:
        fixture = await create_fixture()
        response = await fixture.send(endpoint, fields_for(endpoint).pairs)
        assert response.status == 200, response.body
        assert "resolve" in fixture.calls  # the observers see real work

    @pytest.mark.parametrize("endpoint", ENDPOINTS)
    async def test_keeps_the_rfc_6749_format_on_malformed_forms_under_problem_details(
        self, endpoint: str
    ) -> None:
        fixture = await create_fixture(error_format="problem-details")
        fields = fields_for(endpoint)
        fields.append("client_id", "fixture-client")
        assert_refusal(await fixture.send(endpoint, fields.pairs))
        fixture.assert_no_work()

    async def test_keeps_unrelated_and_multivalue_extension_parameters_on_client_credentials(
        self,
    ) -> None:
        fixture = await create_fixture()
        fields = fields_for("token")
        fields.delete("client_secret")
        for parameter in (*EXTENSIONS, "code", "token_type_hint"):
            fields.delete(parameter)
            fields.append(parameter, "first")
            fields.append(parameter, "second")
        response = await fixture.send(
            "token", fields.pairs, basic_auth_header("fixture-client", "fixture-secret")
        )
        assert response.status == 200, response.body

    async def test_passes_repeated_extension_values_intact_to_a_custom_grant(self) -> None:
        fixture = await create_fixture()
        fields = fields_for("token", CUSTOM_GRANT)
        for parameter in EXTENSIONS:
            fields.append(parameter, "first")
            fields.append(parameter, "second")
        response = await fixture.send("token", fields.pairs)
        assert response.status == 200, response.body
        assert fixture.custom.extensions == {name: ["first", "second"] for name in EXTENSIONS}

    async def test_prepares_the_original_invalid_request_error_before_a_throw_on_error_refusal(
        self,
    ) -> None:
        fixture = await create_fixture(throw_on_error=True)
        fields = fields_for("token")
        fields.append("grant_type", "client_credentials")
        with pytest.raises(InvalidRequestError) as caught:
            await fixture.send("token", fields.pairs)
        headers = dict(caught.value.headers)
        assert headers["cache-control"] == "no-store"
        assert headers["pragma"] == "no-cache"
        fixture.assert_no_work()
