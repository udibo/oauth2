"""Ported from ``typescript/src/server/endpoint-error-format.test.ts``.

The Hono runs arrive with the framework adapters.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import pytest

from udibo.oauth2 import Client, User
from udibo.oauth2.errors import (
    InsufficientScopeError,
    InvalidRequestError,
    InvalidTokenError,
    OAuth2Error,
)
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    EndSessionResult,
    SigningKey,
)
from udibo.oauth2.testing import MemoryDeviceAuthorizationService

from ._server_fixtures import (
    basic_auth_header,
    body_of,
    create_test_services,
    form_request,
    get_request,
    header,
    returning,
)

ORIGIN = "https://auth.example.com"
CLIENT_ID = "fixture-client"
ERROR_FORMATS = ("oauth2", "problem-details")
RFC_MEMBERS = {"error", "error_description", "error_uri"}
NO_STORE = {"cache-control": "no-store", "pragma": "no-cache"}
BASIC_CHALLENGE = {**NO_STORE, "www-authenticate": 'Basic realm="Service"'}

Server = AuthorizationServer[Client, User]


async def deny(_request: Request, _authentication: object) -> None:
    return None


HANDLERS: dict[str, Callable[[Server, Request], Awaitable[Response]]] = {
    "/token": lambda server, request: server.handle_token_request(request),
    "/revoke": lambda server, request: server.handle_revocation_request(request),
    "/introspect": lambda server, request: server.handle_introspection_request(request),
    "/device_authorization": lambda server, request: server.handle_device_authorization_request(
        request
    ),
    "/authorize": lambda server, request: server.handle_authorize_request(request, deny),
    "/end_session": lambda server, request: server.handle_end_session_request(request),
    "/.well-known/oauth-authorization-server": lambda server, request: (
        server.handle_metadata_request(request)
    ),
    "/.well-known/openid-configuration": lambda server, request: (
        server.handle_oidc_metadata_request(request)
    ),
    "/jwks": lambda server, request: server.handle_jwks_request(request),
    "/userinfo": lambda server, request: server.handle_userinfo_request(request),
}


class FailingSigningKeys:
    async def get_signing_key(self, alg: object = None, /) -> SigningKey:
        raise RuntimeError("key store unreachable")

    async def get_public_jwks(self) -> dict[str, list[dict[str, str]]]:
        raise RuntimeError("key store unreachable")


@dataclass
class Setup:
    server: Server

    async def fetch(self, request: Request) -> Response:
        path = request.url.removeprefix(ORIGIN).split("?")[0]
        return await HANDLERS[path](self.server, request)


async def create_server(**options: Any) -> Setup:
    test = create_test_services()
    devices: MemoryDeviceAuthorizationService[Client, User] = MemoryDeviceAuthorizationService(
        client_service=test.client_service, user_service=test.user_service, clock=test.clock
    )
    await test.client_service.add(
        Client(id=CLIENT_ID, grants=("client_credentials",)), "fixture-secret"
    )
    services = test.services(user_service=test.user_service, device_authorization_service=devices)

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(
            services=services, issuer=ORIGIN, verification_uri=f"{ORIGIN}/device"
        )

    options.setdefault("resolve", resolve)
    options.setdefault("end_session", returning(EndSessionResult()))
    server: Server = AuthorizationServer(
        clock=test.clock,
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(clock=test.clock),
            client_credentials=ClientCredentialsGrant(clock=test.clock),
        ),
        **options,
    )
    return Setup(server)


def unresolvable(_request: Request) -> AuthorizationServerContext[Client, User]:
    raise RuntimeError("tenant lookup failed")


@dataclass(frozen=True)
class EndpointError:
    endpoint: str
    request: Callable[[], Request]
    status: int
    error: str
    headers: dict[str, str] = field(default_factory=dict[str, str])
    options: dict[str, Any] = field(default_factory=dict[str, Any])


ENDPOINT_ERRORS = [
    EndpointError(
        "token with an unsupported grant_type",
        lambda: form_request(f"{ORIGIN}/token", {"grant_type": "urn:example:unsupported"}),
        400,
        "unsupported_grant_type",
        NO_STORE,
    ),
    EndpointError(
        "token with a wrong Basic secret",
        lambda: form_request(
            f"{ORIGIN}/token",
            {"grant_type": "client_credentials"},
            basic_auth_header(CLIENT_ID, "wrong-secret"),
        ),
        401,
        "invalid_client",
        BASIC_CHALLENGE,
    ),
    EndpointError(
        "revocation without client credentials",
        lambda: form_request(f"{ORIGIN}/revoke", {"token": "x"}),
        401,
        "invalid_client",
        NO_STORE,
    ),
    EndpointError(
        "revocation with a wrong Basic secret",
        lambda: form_request(
            f"{ORIGIN}/revoke", {"token": "x"}, basic_auth_header(CLIENT_ID, "wrong-secret")
        ),
        401,
        "invalid_client",
        BASIC_CHALLENGE,
    ),
    EndpointError(
        "introspection without client credentials",
        lambda: form_request(f"{ORIGIN}/introspect", {"token": "x"}),
        401,
        "invalid_client",
        NO_STORE,
    ),
    EndpointError(
        "device authorization without client credentials",
        lambda: form_request(f"{ORIGIN}/device_authorization", {"scope": "read"}),
        401,
        "invalid_client",
        NO_STORE,
    ),
    EndpointError(
        "authorization without a redirect target",
        lambda: get_request(f"{ORIGIN}/authorize?response_type=code"),
        400,
        "invalid_request",
    ),
    EndpointError(
        "token with an oversized body",
        lambda: form_request(f"{ORIGIN}/token", {"padding": "a" * 70_000}),
        413,
        "invalid_request",
        NO_STORE,
    ),
    EndpointError(
        "end session with an oversized body",
        lambda: form_request(f"{ORIGIN}/end_session", {"padding": "a" * 70_000}),
        413,
        "invalid_request",
    ),
    EndpointError(
        "metadata whose context cannot be resolved",
        lambda: get_request(f"{ORIGIN}/.well-known/oauth-authorization-server"),
        500,
        "server_error",
        options={"resolve": unresolvable},
    ),
    EndpointError(
        "OIDC metadata with issuance off",
        lambda: get_request(f"{ORIGIN}/.well-known/openid-configuration"),
        404,
        "not_found",
    ),
    EndpointError(
        "JWKS with issuance off", lambda: get_request(f"{ORIGIN}/jwks"), 404, "not_found"
    ),
    EndpointError(
        "JWKS whose key provider fails",
        lambda: get_request(f"{ORIGIN}/jwks"),
        500,
        "server_error",
        options={"signing_keys": FailingSigningKeys()},
    ),
]
ERROR_PARAMS = [pytest.param(case, id=case.endpoint) for case in ENDPOINT_ERRORS]


class TestOAuthEndpointErrorFormat:
    @pytest.mark.parametrize("error_format", ERROR_FORMATS)
    @pytest.mark.parametrize("case", ERROR_PARAMS)
    async def test_answers_in_the_rfc_6749_format(
        self, case: EndpointError, error_format: str
    ) -> None:
        setup = await create_server(**case.options, error_format=error_format)
        response = await setup.fetch(case.request())
        assert response.status == case.status
        assert header(response, "content-type") == "application/json;charset=UTF-8"
        for name, value in case.headers.items():
            assert header(response, name) == value
        body = body_of(response)
        assert body["error"] == case.error
        assert re.search(r"\S", body["error_description"])
        assert [member for member in body if member not in RFC_MEMBERS] == []
        assert not re.search(r"tenant lookup failed|key store unreachable", json.dumps(body))

    @pytest.mark.parametrize("case", ERROR_PARAMS)
    async def test_answers_identically_under_either_error_format(self, case: EndpointError) -> None:
        answers: list[tuple[int, object, object]] = []
        for error_format in ERROR_FORMATS:
            setup = await create_server(**case.options, error_format=error_format)
            response = await setup.fetch(case.request())
            answers.append((response.status, response.headers, body_of(response)))
        assert answers[0] == answers[1]

    async def test_escapes_a_quote_and_a_backslash_in_the_realm_of_the_basic_challenge(
        self,
    ) -> None:
        setup = await create_server(realm='Acme "Prod" \\ API')
        response = await setup.fetch(
            form_request(
                f"{ORIGIN}/token",
                {"grant_type": "client_credentials"},
                basic_auth_header(CLIENT_ID, "wrong-secret"),
            )
        )
        assert response.status == 401
        assert header(response, "www-authenticate") == 'Basic realm="Acme \\"Prod\\" \\\\ API"'

    async def test_refuses_a_realm_outside_printable_ascii_when_the_server_is_built(self) -> None:
        with pytest.raises(ValueError, match="realm"):
            await create_server(realm="Łódź Projects")

    async def test_answers_a_userinfo_bearer_refusal_as_problem_details(self) -> None:
        setup = await create_server(error_format="problem-details")
        response = await setup.fetch(get_request(f"{ORIGIN}/userinfo"))
        assert response.status == 401
        assert header(response, "content-type") == "application/problem+json"
        assert (header(response, "www-authenticate") or "").startswith("Bearer ")
        assert body_of(response)["status"] == 401

    async def test_answers_a_userinfo_bearer_refusal_in_the_rfc_format(self) -> None:
        setup = await create_server(error_format="oauth2")
        response = await setup.fetch(get_request(f"{ORIGIN}/userinfo"))
        assert response.status == 401
        assert header(response, "content-type") == "application/json;charset=UTF-8"
        assert (header(response, "www-authenticate") or "").startswith("Bearer ")
        body = body_of(response)
        assert body["error"] == "access_denied"
        assert "status" not in body

    @pytest.mark.parametrize(
        ("error_format", "content_type"),
        [
            ("problem-details", "application/problem+json"),
            ("oauth2", "application/json;charset=UTF-8"),
        ],
    )
    async def test_formats_handle_auth_error_by_error_format(
        self, error_format: str, content_type: str
    ) -> None:
        setup = await create_server(error_format=error_format)
        resource_server = setup.server.resource_server
        with pytest.raises(OAuth2Error) as refusal:
            await resource_server.authenticate(get_request(f"{ORIGIN}/api/resource"))
        response = resource_server.handle_auth_error(refusal.value)
        assert response.status == 401
        assert header(response, "content-type") == content_type
        assert (header(response, "www-authenticate") or "").startswith("Bearer ")


@dataclass(frozen=True)
class Refusal:
    name: str
    error: Callable[[], OAuth2Error]
    problem_members: list[str]
    challenge: str


REFUSALS = [
    Refusal(
        "invalid_token",
        lambda: InvalidTokenError("token expired"),
        ["detail", "error", "status", "title"],
        'Bearer realm="Service", error="invalid_token", error_description="token expired"',
    ),
    Refusal(
        "insufficient_scope",
        lambda: InsufficientScopeError("insufficient scope", extensions={"requiredScope": "write"}),
        ["detail", "error", "requiredScope", "status", "title"],
        'Bearer realm="Service", error="insufficient_scope", '
        'error_description="insufficient scope", scope="write"',
    ),
]
REFUSAL_PARAMS = [pytest.param(refusal, id=refusal.name) for refusal in REFUSALS]


class TestProtectedResourceRefusalBody:
    @pytest.mark.parametrize("refusal", REFUSAL_PARAMS)
    async def test_keeps_the_problem_details_body_to_the_problem_members_error_and_extensions(
        self, refusal: Refusal
    ) -> None:
        setup = await create_server(error_format="problem-details")
        response = setup.server.resource_server.handle_auth_error(refusal.error())
        assert header(response, "content-type") == "application/problem+json"
        assert sorted(body_of(response)) == refusal.problem_members

    @pytest.mark.parametrize("refusal", REFUSAL_PARAMS)
    async def test_carries_the_error_and_description_in_the_challenge_under_either_format(
        self, refusal: Refusal
    ) -> None:
        for error_format in ERROR_FORMATS:
            setup = await create_server(error_format=error_format)
            response = setup.server.resource_server.handle_auth_error(refusal.error())
            assert header(response, "www-authenticate") == refusal.challenge

    @pytest.mark.parametrize("refusal", REFUSAL_PARAMS)
    async def test_keeps_the_oauth2_body_to_error_and_error_description(
        self, refusal: Refusal
    ) -> None:
        setup = await create_server(error_format="oauth2")
        response = setup.server.resource_server.handle_auth_error(refusal.error())
        assert header(response, "content-type") == "application/json;charset=UTF-8"
        assert sorted(body_of(response)) == ["error", "error_description"]

    async def test_keeps_a_missing_credentials_refusal_to_the_problem_members_and_error(
        self,
    ) -> None:
        setup = await create_server(error_format="problem-details")
        response = await setup.fetch(get_request(f"{ORIGIN}/userinfo"))
        assert header(response, "www-authenticate") == 'Bearer realm="Service"'
        assert sorted(body_of(response)) == ["detail", "error", "status", "title"]

    async def test_emits_error_uri_only_when_the_error_sets_it(self) -> None:
        # Python's errors reserve ``error_description`` and ``error_uri`` as
        # extensions, so the TS case that sets them that way has no analogue;
        # the URI is its own option and the problem body keeps ``detail``.
        setup = await create_server(error_format="problem-details")
        response = setup.server.resource_server.handle_auth_error(
            InvalidTokenError("token expired", error_uri="https://auth.example.com/errors/expired")
        )
        body = body_of(response)
        assert body["detail"] == "token expired"
        assert "error_description" not in body
        assert body["error_uri"] == "https://auth.example.com/errors/expired"
        assert body["type"] == "https://auth.example.com/errors/expired"
        plain = body_of(
            setup.server.resource_server.handle_auth_error(InvalidTokenError("token expired"))
        )
        assert "error_uri" not in plain
        assert "error_description" not in plain

    async def test_keeps_a_typed_refusals_uri_in_type_alone(self) -> None:
        setup = await create_server(error_format="problem-details")
        refusal = InvalidTokenError("token expired", type="https://auth.example.com/errors/expired")
        body = body_of(setup.server.resource_server.handle_auth_error(refusal))
        assert body["type"] == "https://auth.example.com/errors/expired"
        assert "error_uri" not in body
        assert "error_uri" not in refusal.extensions


async def test_answers_a_typed_endpoint_error_with_error_uri_from_its_type() -> None:
    def end_session(_context: object) -> None:
        raise InvalidRequestError(
            "logout_hint is malformed", type="https://auth.example.com/errors/logout-hint"
        )

    setup = await create_server(error_format="problem-details", end_session=end_session)
    response = await setup.fetch(get_request(f"{ORIGIN}/end_session"))
    assert response.status == 400
    assert body_of(response) == {
        "error": "invalid_request",
        "error_description": "logout_hint is malformed",
        "error_uri": "https://auth.example.com/errors/logout-hint",
    }
