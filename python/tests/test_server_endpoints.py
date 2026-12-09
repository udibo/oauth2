"""Client authentication at every endpoint, introspection, metadata, device and issuer.

Ported from ``typescript/src/server/authorization-server.test.ts``.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode

import pytest
from ada_url import URL, URLSearchParams

from tests._server_fixtures import (
    DEVICE_GRANT_TYPE,
    ISSUER,
    TEST_CLIENT,
    TEST_USER,
    TestServer,
    basic_auth_header,
    body_of,
    create_device_server,
    create_test_server,
    create_test_services,
    form_request,
    get_request,
    header,
    token_request,
)
from udibo.oauth2 import (
    SECRET_PLACEHOLDER,
    AuthorizationCode,
    Client,
    DeviceAuthorization,
    OAuth2Error,
    RefreshToken,
    Scope,
    Secret,
    Token,
    User,
)
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    DeviceAuthorizationGrant,
    RefreshTokenGrant,
    StaticSigningKeyProvider,
    TokenTypeHint,
    UserCodeKey,
    default_token_policy,
    generate_signing_key,
    opaque_token_generator,
)
from udibo.oauth2.testing import (
    ManualClock,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryTokenStore,
    MemoryUserService,
)

METADATA = "http://localhost/.well-known/oauth-authorization-server"


async def signed_in(_request: Request, _authentication: object) -> AuthenticatedUser[User]:
    return AuthenticatedUser(user=TEST_USER, authorized_scope=Scope("read write"))


# Client-authenticated endpoints -------------------------------------------

ENDPOINT_CLIENT = Client(
    id="endpoint-client",
    grants=("client_credentials", "authorization_code", "refresh_token", DEVICE_GRANT_TYPE),
)

Handle = Callable[[AuthorizationServer[Client, User], Request], Awaitable[Response]]


@dataclass(frozen=True)
class Endpoint:
    name: str
    url: str
    body: dict[str, str]
    handle: Handle


ENDPOINTS = [
    Endpoint(
        "token",
        "http://localhost/token",
        {"grant_type": "client_credentials"},
        lambda server, request: server.handle_token_request(request),
    ),
    Endpoint(
        "revocation",
        "http://localhost/revoke",
        {"token": "unknown-token"},
        lambda server, request: server.handle_revocation_request(request),
    ),
    Endpoint(
        "introspection",
        "http://localhost/introspect",
        {"token": "unknown-token"},
        lambda server, request: server.handle_introspection_request(request),
    ),
    Endpoint(
        "device authorization",
        "http://localhost/device_authorization",
        {},
        lambda server, request: server.handle_device_authorization_request(request),
    ),
]
JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


async def endpoint_server() -> AuthorizationServer[Client, User]:
    services = create_test_services()
    devices: MemoryDeviceAuthorizationService[Client, User] = MemoryDeviceAuthorizationService(
        client_service=services.client_service,
        user_service=services.user_service,
        clock=services.clock,
    )

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(
            services=services.services(device_authorization_service=devices),
            issuer=ISSUER,
            verification_uri="https://auth.example.com/device",
        )

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(
            client_credentials=ClientCredentialsGrant(clock=services.clock),
            refresh_token=RefreshTokenGrant(clock=services.clock),
            device_code=DeviceAuthorizationGrant(clock=services.clock),
        ),
        clock=services.clock,
    )
    await services.user_service.add(TEST_USER, "password")
    await services.client_service.add(ENDPOINT_CLIENT, "secret", TEST_USER.id)
    return server


@pytest.mark.parametrize("endpoint", ENDPOINTS, ids=[endpoint.name for endpoint in ENDPOINTS])
class TestClientAuthenticatedEndpoints:
    @staticmethod
    def request(
        endpoint: Endpoint,
        *,
        headers: dict[str, str] | list[tuple[str, str]] | None = None,
        body: dict[str, str] | None = None,
        method: str = "POST",
    ) -> Request:
        pairs = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        return Request(
            method=method,
            url=endpoint.url,
            headers=(("content-type", "application/x-www-form-urlencoded"), *pairs),
            body=b""
            if method == "GET"
            else urlencode(body if body is not None else endpoint.body).encode(),
        )

    def authenticated(self, endpoint: Endpoint, body: dict[str, str] | None = None) -> Request:
        return self.request(
            endpoint, headers=basic_auth_header("endpoint-client", "secret"), body=body
        )

    async def answer(self, endpoint: Endpoint, request: Request) -> Response:
        return await endpoint.handle(await endpoint_server(), request)

    async def assert_refused(
        self, endpoint: Endpoint, request: Request, status: int, error: str, description: str
    ) -> Response:
        response = await self.answer(endpoint, request)
        assert response.status == status
        body = body_of(response)
        assert body["error"] == error
        assert body["error_description"] == description
        return response

    async def test_refuses_a_request_that_is_not_post(self, endpoint: Endpoint) -> None:
        await self.assert_refused(
            endpoint,
            self.request(endpoint, method="GET"),
            400,
            "invalid_request",
            "method must be POST",
        )

    async def test_refuses_a_content_type_that_is_not_a_form(self, endpoint: Endpoint) -> None:
        await self.assert_refused(
            endpoint,
            Request(
                method="POST",
                url=endpoint.url,
                headers=(
                    ("content-type", "application/json"),
                    *basic_auth_header("endpoint-client", "secret").items(),
                ),
                body=b"{}",
            ),
            400,
            "invalid_request",
            "content-type header must be application/x-www-form-urlencoded",
        )

    async def test_refuses_a_body_that_is_not_a_form(self, endpoint: Endpoint) -> None:
        await self.assert_refused(
            endpoint,
            Request(
                method="POST",
                url=endpoint.url,
                headers=(
                    (
                        "content-type",
                        "multipart/form-data; boundary=application/x-www-form-urlencoded",
                    ),
                    *basic_auth_header("endpoint-client", "secret").items(),
                ),
                body=b"not a form",
            ),
            400,
            "invalid_request",
            "body must be application/x-www-form-urlencoded",
        )

    async def test_refuses_a_request_presenting_no_client_credentials(
        self, endpoint: Endpoint
    ) -> None:
        await self.assert_refused(
            endpoint,
            self.request(endpoint),
            401,
            "invalid_client",
            "client authentication required",
        )

    async def test_refuses_wrong_basic_credentials_with_a_challenge(
        self, endpoint: Endpoint
    ) -> None:
        response = await self.assert_refused(
            endpoint,
            self.request(endpoint, headers=basic_auth_header("endpoint-client", "wrong")),
            401,
            "invalid_client",
            "client authentication failed",
        )
        assert "Basic" in (header(response, "www-authenticate") or "")

    async def test_refuses_wrong_body_credentials(self, endpoint: Endpoint) -> None:
        await self.assert_refused(
            endpoint,
            self.request(
                endpoint,
                body={**endpoint.body, "client_id": "endpoint-client", "client_secret": "wrong"},
            ),
            401,
            "invalid_client",
            "client authentication failed",
        )

    async def test_refuses_an_unsupported_authorization_header(self, endpoint: Endpoint) -> None:
        await self.assert_refused(
            endpoint,
            self.request(endpoint, headers={"authorization": "Bearer some-token"}),
            401,
            "invalid_client",
            "unsupported authorization header",
        )

    async def test_falls_back_to_body_credentials_beside_another_scheme(
        self, endpoint: Endpoint
    ) -> None:
        response = await self.answer(
            endpoint,
            self.request(
                endpoint,
                headers={"authorization": "Bearer some-token"},
                body={**endpoint.body, "client_id": "endpoint-client", "client_secret": "secret"},
            ),
        )
        assert response.status == 200

    async def test_accepts_body_credentials_as_the_only_method(self, endpoint: Endpoint) -> None:
        response = await self.answer(
            endpoint,
            self.request(
                endpoint,
                body={**endpoint.body, "client_id": "endpoint-client", "client_secret": "secret"},
            ),
        )
        assert response.status == 200

    @pytest.mark.parametrize(
        "extra",
        [
            {"client_id": "endpoint-client", "client_secret": "secret"},
            {"client_secret": "secret"},
            {"client_assertion_type": JWT_BEARER, "client_assertion": "header.payload.signature"},
            {"client_assertion_type": JWT_BEARER},
        ],
        ids=["body credentials", "body secret", "client assertion", "assertion type alone"],
    )
    async def test_refuses_basic_credentials_with_another_method(
        self, endpoint: Endpoint, extra: dict[str, str]
    ) -> None:
        await self.assert_refused(
            endpoint,
            self.authenticated(endpoint, {**endpoint.body, **extra}),
            400,
            "invalid_request",
            "multiple client authentication methods",
        )

    @pytest.mark.parametrize(
        "extra",
        [
            {"client_assertion_type": JWT_BEARER},
            {"client_assertion": "header.payload.signature"},
        ],
        ids=["assertion type", "assertion"],
    )
    async def test_refuses_body_credentials_with_a_client_assertion(
        self, endpoint: Endpoint, extra: dict[str, str]
    ) -> None:
        await self.assert_refused(
            endpoint,
            self.request(
                endpoint,
                body={
                    **endpoint.body,
                    "client_id": "endpoint-client",
                    "client_secret": "secret",
                    **extra,
                },
            ),
            400,
            "invalid_request",
            "multiple client authentication methods",
        )

    @pytest.mark.parametrize(
        "authorization",
        [
            f"basic {_b64('endpoint-client:secret')}",
            f"BASIC {_b64('endpoint-client:secret')}",
            f"Basic\t{_b64('endpoint-client:secret')}",
            "Basic invalid!!!",
        ],
        ids=["lowercase", "uppercase", "tab", "malformed"],
    )
    async def test_refuses_a_basic_scheme_in_any_spelling_with_body_credentials(
        self, endpoint: Endpoint, authorization: str
    ) -> None:
        await self.assert_refused(
            endpoint,
            self.request(
                endpoint,
                headers={"authorization": authorization},
                body={**endpoint.body, "client_id": "endpoint-client", "client_secret": "secret"},
            ),
            400,
            "invalid_request",
            "multiple client authentication methods",
        )

    async def test_refuses_basic_sent_as_a_second_authorization_header(
        self, endpoint: Endpoint
    ) -> None:
        await self.assert_refused(
            endpoint,
            self.request(
                endpoint,
                headers=[
                    ("authorization", "Bearer some-token"),
                    (
                        "authorization",
                        basic_auth_header("endpoint-client", "secret")["authorization"],
                    ),
                ],
                body={**endpoint.body, "client_id": "endpoint-client", "client_secret": "secret"},
            ),
            400,
            "invalid_request",
            "multiple client authentication methods",
        )

    async def test_refuses_basic_beside_a_body_client_id_naming_another_client(
        self, endpoint: Endpoint
    ) -> None:
        await self.assert_refused(
            endpoint,
            self.authenticated(endpoint, {**endpoint.body, "client_id": "other-client"}),
            400,
            "invalid_request",
            "client_id does not match the Basic credentials",
        )

    async def test_accepts_basic_beside_a_body_client_id_naming_the_same_client(
        self, endpoint: Endpoint
    ) -> None:
        response = await self.answer(
            endpoint,
            self.authenticated(endpoint, {**endpoint.body, "client_id": "endpoint-client"}),
        )
        assert response.status == 200

    async def test_answers_a_malformed_basic_header_with_invalid_client(
        self, endpoint: Endpoint
    ) -> None:
        response = await self.assert_refused(
            endpoint,
            self.request(
                endpoint,
                headers={"authorization": "Basic invalid!!!"},
                body={**endpoint.body, "client_id": "endpoint-client"},
            ),
            401,
            "invalid_client",
            "unsupported authorization header",
        )
        assert "Basic" in (header(response, "www-authenticate") or "")

    async def test_refuses_a_repeated_client_id(self, endpoint: Endpoint) -> None:
        response = await endpoint.handle(
            await endpoint_server(),
            form_request(
                endpoint.url,
                [*endpoint.body.items(), ("client_id", "endpoint-client"), ("client_id", "x")],
            ),
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "client_id parameter must not be repeated"

    async def test_accepts_a_well_formed_authenticated_request(self, endpoint: Endpoint) -> None:
        response = await self.answer(endpoint, self.authenticated(endpoint))
        assert response.status == 200


# Introspection --------------------------------------------------------------

INTROSPECT = "http://localhost/introspect"


def introspect(
    fields: dict[str, str], credentials: tuple[str, str] = ("client-1", "secret")
) -> Request:
    return form_request(INTROSPECT, fields, basic_auth_header(*credentials))


class TestHandleIntrospectionRequest:
    @pytest.fixture
    async def setup(self) -> TestServer:
        setup = create_test_server()
        await setup.services.add_test_data()
        return setup

    @pytest.mark.parametrize("kind", ["access_token", "refresh_token"])
    @pytest.mark.parametrize("hint", [None, "access_token", "refresh_token"])
    async def test_applies_the_introspection_policy(self, kind: str, hint: str | None) -> None:
        claim_calls: list[int] = []
        decisions: list[str] = []

        def can_introspect(
            client: Client, token: Token[Client, User], token_type: TokenTypeHint
        ) -> bool:
            decisions.append(f"{client.id}:{token_type}")
            return client.id == token.client.id

        def claims(_token: Token[Client, User]) -> dict[str, object]:
            claim_calls.append(1)
            return {"private_claim": "owner-only"}

        setup = create_test_server(can_introspect_token=can_introspect, introspection_claims=claims)
        await setup.services.add_test_data()
        await setup.services.client_service.add(Client(id="public-client"))
        await setup.services.client_service.add(Client(id="other-client"), "other-secret")
        now = setup.services.clock.now()
        token = await setup.services.token_service.save_refresh_token(
            RefreshToken(
                access_token=Secret("owned-access"),
                refresh_token=Secret("owned-refresh"),
                access_token_expires_at=now + timedelta(minutes=5),
                refresh_token_expires_at=now + timedelta(minutes=10),
                client=TEST_CLIENT,
                user=TEST_USER,
                scope=Scope("read"),
            )
        )
        assert isinstance(token, RefreshToken)
        value = token.access_token if kind == "access_token" else token.refresh_token
        fields = {"token": value.expose()}
        if hint:
            fields["token_type_hint"] = hint
        denied = await setup.server.handle_introspection_request(
            introspect(fields, ("other-client", "other-secret"))
        )
        assert denied.status == 200
        assert body_of(denied) == {"active": False}
        assert claim_calls == []
        assert header(denied, "cache-control") == "no-store"
        allowed = await setup.server.handle_introspection_request(introspect(fields))
        body = body_of(allowed)
        assert body["active"] is True
        assert body["private_claim"] == "owner-only"
        assert claim_calls == [1]
        assert decisions == [f"other-client:{kind}", f"client-1:{kind}"]
        revoked = await setup.server.handle_revocation_request(
            form_request("http://localhost/revoke", {**fields, "client_id": "public-client"})
        )
        assert revoked.status == 200
        assert revoked.body == b""
        live = await setup.services.token_service.get_token(token.access_token.expose())
        assert live is not None
        assert await setup.services.token_service.get_refresh_token(token.refresh_token.expose())

    @pytest.mark.parametrize("explicit_policy", [False, True])
    async def test_allows_authorized_cross_client_resource_server_introspection(
        self, explicit_policy: bool
    ) -> None:
        options: dict[str, Any] = {}
        if explicit_policy:

            def can_introspect(client: Client, _token: object, token_type: object) -> bool:
                return client.id == "resource-server" and token_type == TokenTypeHint.ACCESS_TOKEN

            options["can_introspect_token"] = can_introspect
        setup = create_test_server(**options)
        await setup.services.add_test_data()
        await setup.services.client_service.add(Client(id="resource-server"), "resource-secret")
        await setup.services.token_service.save(
            Token(access_token=Secret("api-token"), client=TEST_CLIENT, user=TEST_USER)
        )
        response = await setup.server.handle_introspection_request(
            introspect({"token": "api-token"}, ("resource-server", "resource-secret"))
        )
        assert response.status == 200
        assert body_of(response)["active"] is True

    async def test_returns_no_token_claims_when_the_policy_raises(self) -> None:
        async def broken(*_args: object) -> bool:
            raise RuntimeError("policy unavailable")

        setup = create_test_server(can_introspect_token=broken)
        await setup.services.add_test_data()
        await setup.services.token_service.save(
            Token(access_token=Secret("policy-token"), client=TEST_CLIENT, user=TEST_USER)
        )
        response = await setup.server.handle_introspection_request(
            introspect({"token": "policy-token"})
        )
        assert response.status == 500
        body = body_of(response)
        assert body["error"] == "server_error"
        assert "active" not in body
        assert "sub" not in body

    async def test_refuses_a_get(self, setup: TestServer) -> None:
        response = await setup.server.handle_introspection_request(get_request(INTROSPECT))
        assert response.status == 400
        assert body_of(response)["error"] == "invalid_request"

    async def test_requires_client_authentication(self, setup: TestServer) -> None:
        response = await setup.server.handle_introspection_request(
            form_request(INTROSPECT, {"token": "test-token"})
        )
        assert response.status == 401
        assert body_of(response)["error"] == "invalid_client"

    async def test_requires_the_token_parameter(self, setup: TestServer) -> None:
        response = await setup.server.handle_introspection_request(introspect({}))
        assert response.status == 400
        assert body_of(response)["error_description"] == "token parameter required"

    async def test_answers_inactive_for_an_unknown_token(self, setup: TestServer) -> None:
        response = await setup.server.handle_introspection_request(
            introspect({"token": "non-existent"})
        )
        assert body_of(response) == {"active": False}

    async def test_answers_inactive_for_an_expired_token(self, setup: TestServer) -> None:
        await setup.services.token_service.save(
            Token(
                access_token=Secret("expired-token"),
                access_token_expires_at=setup.services.clock.now() - timedelta(seconds=1),
                client=TEST_CLIENT,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_introspection_request(
            introspect({"token": "expired-token"})
        )
        assert body_of(response) == {"active": False}

    async def test_answers_inactive_at_the_instant_a_token_expires(self, setup: TestServer) -> None:
        await setup.services.token_service.save(
            Token(
                access_token=Secret("boundary-token"),
                access_token_expires_at=setup.services.clock.now(),
                client=TEST_CLIENT,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_introspection_request(
            introspect({"token": "boundary-token"})
        )
        assert body_of(response) == {"active": False}

    async def test_answers_active_with_the_token_details(self, setup: TestServer) -> None:
        expires_at = setup.services.clock.now() + timedelta(hours=1)
        await setup.services.token_service.save(
            Token(
                access_token=Secret("valid-token"),
                access_token_expires_at=expires_at,
                client=TEST_CLIENT,
                user=TEST_USER,
                scope=Scope("read write"),
            )
        )
        response = await setup.server.handle_introspection_request(
            introspect({"token": "valid-token"})
        )
        assert body_of(response) == {
            "active": True,
            "client_id": "client-1",
            "token_type": "Bearer",
            "scope": "read write",
            "exp": int(expires_at.timestamp()),
            "iss": ISSUER,
            "sub": "user-1",
            "username": "testuser",
        }

    async def test_merges_introspection_claims_with_protocol_fields_winning(self) -> None:
        def claims(token: Token[Client, User]) -> dict[str, object]:
            return {
                "permissions": ["posts:write"],
                "org_id": "org-1",
                "org_roles": ["admin"],
                "subject_marker": token.user.id if token.user else None,
                "active": False,
                "scope": "forged",
                "client_id": "forged",
                "sub": "forged",
            }

        setup = create_test_server(introspection_claims=claims)
        await setup.services.add_test_data()
        await setup.services.token_service.save(
            Token(
                access_token=Secret("claimed-token"),
                access_token_expires_at=setup.services.clock.now() + timedelta(hours=1),
                client=TEST_CLIENT,
                user=TEST_USER,
                scope=Scope("read"),
            )
        )
        body = body_of(
            await setup.server.handle_introspection_request(introspect({"token": "claimed-token"}))
        )
        assert body["permissions"] == ["posts:write"]
        assert body["org_id"] == "org-1"
        assert body["org_roles"] == ["admin"]
        assert body["subject_marker"] == "user-1"
        assert body["active"] is True
        assert body["scope"] == "read"
        assert body["client_id"] == "client-1"
        assert body["sub"] == "user-1"

    async def test_keeps_sub_and_username_off_a_token_with_no_user(self) -> None:
        def claims(_token: object) -> dict[str, object]:
            return {"sub": "forged", "username": "forged", "permissions": ["posts:write"]}

        setup = create_test_server(introspection_claims=claims)
        await setup.services.add_test_data()
        await setup.services.token_service.save(
            Token(
                access_token=Secret("machine-token-with-hook"),
                access_token_expires_at=setup.services.clock.now() + timedelta(hours=1),
                client=TEST_CLIENT,
                scope=Scope("read"),
            )
        )
        body = body_of(
            await setup.server.handle_introspection_request(
                introspect({"token": "machine-token-with-hook"})
            )
        )
        assert body["active"] is True
        assert body["permissions"] == ["posts:write"]
        # A hook must not make a machine token look like it has a resource owner.
        assert "sub" not in body
        assert "username" not in body

    async def test_identifies_a_token_with_no_user_by_client_id_alone(
        self, setup: TestServer
    ) -> None:
        await setup.services.token_service.save(
            Token(
                access_token=Secret("machine-token"),
                access_token_expires_at=setup.services.clock.now() + timedelta(hours=1),
                client=TEST_CLIENT,
                scope=Scope("read"),
            )
        )
        body = body_of(
            await setup.server.handle_introspection_request(introspect({"token": "machine-token"}))
        )
        assert body["active"] is True
        assert body["client_id"] == "client-1"
        assert "sub" not in body
        assert "username" not in body

    async def test_answers_no_store(self, setup: TestServer) -> None:
        response = await setup.server.handle_introspection_request(
            introspect({"token": "any-token"})
        )
        assert header(response, "cache-control") == "no-store"
        assert header(response, "pragma") == "no-cache"


# Metadata --------------------------------------------------------------------


class TestGetMetadata:
    async def test_returns_the_server_metadata(self) -> None:
        setup = create_test_server()
        metadata = setup.server.get_metadata(
            await setup.server.authorization_context(get_request(METADATA))
        )
        assert metadata["issuer"] == ISSUER
        assert metadata.get("grant_types_supported") == [
            "authorization_code",
            "refresh_token",
            "client_credentials",
        ]
        assert metadata.get("token_endpoint_auth_methods_supported") == [
            "client_secret_basic",
            "client_secret_post",
            "none",
        ]
        assert metadata.get("code_challenge_methods_supported") == ["S256"]
        assert metadata.get("response_types_supported") == ["code"]

    async def test_accepts_none_from_a_client_with_no_secret(self) -> None:
        setup = create_test_server()
        await setup.services.add_test_data()
        public = Client(
            id="public-client",
            grants=("authorization_code",),
            redirect_uris=("https://example.com/callback",),
        )
        await setup.services.client_service.add(public)
        await setup.services.authorization_code_service.save(
            AuthorizationCode(
                code=Secret("public-code"),
                expires_at=setup.services.clock.now() + timedelta(minutes=5),
                client=public,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_token_request(
            token_request(
                {
                    "grant_type": "authorization_code",
                    "code": "public-code",
                    "client_id": "public-client",
                }
            )
        )
        assert response.status == 200
        assert isinstance(body_of(response)["access_token"], str)

    async def test_leaves_claims_supported_out_when_nothing_names_claims(self) -> None:
        setup = create_test_server()
        metadata = setup.server.get_metadata(
            await setup.server.authorization_context(get_request(METADATA))
        )
        assert "claims_supported" not in metadata

    async def test_advertises_the_server_wide_claims_supported(self) -> None:
        setup = create_test_server(claims_supported=["sub", "email", "auth_time"])
        metadata = setup.server.get_metadata(
            await setup.server.authorization_context(get_request(METADATA))
        )
        assert metadata.get("claims_supported") == ["sub", "email", "auth_time"]

    async def test_prefers_the_request_contexts_claims_supported_even_empty(self) -> None:
        claims: list[tuple[str, ...]] = [("sub", "acr")]
        setup = create_test_server(
            claims_supported=["sub", "email"],
            resolve_extra=lambda: {"claims_supported": claims[0]},
        )
        context = await setup.server.authorization_context(get_request(METADATA))
        assert setup.server.get_metadata(context).get("claims_supported") == ["sub", "acr"]
        claims[0] = ()
        context = await setup.server.authorization_context(get_request(METADATA))
        assert setup.server.get_metadata(context).get("claims_supported") == []

    async def test_leaves_device_authorization_out_without_a_device_grant(self) -> None:
        setup = create_test_server()
        metadata = setup.server.get_metadata(
            await setup.server.authorization_context(get_request(METADATA))
        )
        assert "device_authorization_endpoint" not in metadata
        assert metadata.get("revocation_endpoint") == "https://auth.example.com/revoke"
        assert metadata.get("introspection_endpoint") == "https://auth.example.com/introspect"

    async def test_defaults_device_authorization_to_the_issuer_path(self) -> None:
        server, _, _ = create_device_server()
        metadata = server.get_metadata(await server.authorization_context(get_request(METADATA)))
        assert (
            metadata.get("device_authorization_endpoint")
            == "https://auth.example.com/device_authorization"
        )

    @pytest.mark.parametrize("with_grant", [False, True])
    async def test_advertises_a_configured_device_authorization_endpoint(
        self, with_grant: bool
    ) -> None:
        from dataclasses import replace  # noqa: PLC0415

        server = create_device_server()[0] if with_grant else create_test_server().server
        context = replace(
            await server.authorization_context(get_request(METADATA)),
            device_authorization_endpoint="https://devices.example.com/start",
        )
        assert (
            server.get_metadata(context).get("device_authorization_endpoint")
            == "https://devices.example.com/start"
        )

    async def test_answers_empty_response_types_without_a_code_grant(self) -> None:
        services = create_test_services()
        server: AuthorizationServer[Client, User] = AuthorizationServer(
            services=services.services(),
            issuer=ISSUER,
            grants=AuthorizationServerGrants(client_credentials=ClientCredentialsGrant()),
        )
        metadata = server.get_metadata(await server.authorization_context(get_request(METADATA)))
        assert metadata.get("response_types_supported") == []
        assert "authorization_response_iss_parameter_supported" not in metadata
        assert "request_parameter_supported" not in metadata
        assert "request_uri_parameter_supported" not in metadata

    async def test_refuses_to_build_metadata_without_an_issuer(self) -> None:
        services = create_test_services()
        server: AuthorizationServer[Client, User] = AuthorizationServer(
            services=services.services(),
            grants=AuthorizationServerGrants(client_credentials=ClientCredentialsGrant()),
        )
        context = await server.authorization_context(get_request(METADATA))
        with pytest.raises(OAuth2Error, match="issuer must be configured"):
            server.get_metadata(context)


class TestHandleMetadataRequest:
    async def test_forbids_storing_the_document_by_default(self) -> None:
        response = await create_test_server().server.handle_metadata_request(get_request(METADATA))
        assert response.status == 200
        assert header(response, "cache-control") == "no-store"

    async def test_sends_the_configured_discovery_cache_control(self) -> None:
        setup = create_test_server(
            claims_supported=["sub", "auth_time"],
            discovery_cache_control="public, max-age=300, must-revalidate",
        )
        response = await setup.server.handle_metadata_request(get_request(METADATA))
        assert header(response, "cache-control") == "public, max-age=300, must-revalidate"
        assert body_of(response)["claims_supported"] == ["sub", "auth_time"]

    async def test_returns_the_server_metadata(self) -> None:
        services = create_test_services()

        def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
            return AuthorizationServerContext(
                services=services.services(),
                issuer=ISSUER,
                authorization_endpoint="https://auth.example.com/authorize",
                token_endpoint="https://auth.example.com/token",
                revocation_endpoint="https://auth.example.com/revoke",
                introspection_endpoint="https://auth.example.com/introspect",
            )

        server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=resolve,
            grants=AuthorizationServerGrants(
                client_credentials=ClientCredentialsGrant(),
                authorization_code=AuthorizationCodeGrant(),
            ),
            scopes_supported=["read", "write", "admin"],
        )
        response = await server.handle_metadata_request(get_request(METADATA))
        assert response.status == 200
        assert header(response, "content-type") == "application/json;charset=UTF-8"
        body = body_of(response)
        assert body["issuer"] == ISSUER
        assert body["authorization_endpoint"] == "https://auth.example.com/authorize"
        assert body["token_endpoint"] == "https://auth.example.com/token"
        assert body["revocation_endpoint"] == "https://auth.example.com/revoke"
        assert body["introspection_endpoint"] == "https://auth.example.com/introspect"
        assert body["grant_types_supported"] == ["authorization_code", "client_credentials"]
        assert body["response_types_supported"] == ["code"]
        assert body["scopes_supported"] == ["read", "write", "admin"]
        assert body["authorization_response_iss_parameter_supported"] is True
        # Discovery reads an absent request_uri_parameter_supported as true.
        assert body["request_parameter_supported"] is False
        assert body["request_uri_parameter_supported"] is False

    async def test_answers_server_error_without_an_issuer(self) -> None:
        services = create_test_services()
        server: AuthorizationServer[Client, User] = AuthorizationServer(
            services=services.services(), grants=AuthorizationServerGrants()
        )
        response = await server.handle_metadata_request(get_request(METADATA))
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"


# Per-request services --------------------------------------------------------

SHARED_CLIENT = Client(id="shared", grants=("client_credentials",))


async def per_request_server() -> AuthorizationServer[Client, User]:
    clock = ManualClock()

    async def build(lifetime: int, owner: str) -> AuthorizationServerContext[Client, User]:
        users: MemoryUserService[User] = MemoryUserService()
        clients: MemoryClientService[Client, User] = MemoryClientService(user_service=users)
        tokens: MemoryTokenStore[Client, User] = MemoryTokenStore(
            client_service=clients, user_service=users, clock=clock
        )
        await users.add(User(id=owner, username=owner), "pw")
        await clients.add(SHARED_CLIENT, "secret", owner)
        from udibo.oauth2.server import AuthorizationServerServices  # noqa: PLC0415

        return AuthorizationServerContext(
            services=AuthorizationServerServices(
                client_service=clients,
                token_service=tokens,
                token_policy=default_token_policy(access_token_lifetime=lifetime, clock=clock),
                token_generator=opaque_token_generator(),
            ),
            issuer=f"https://{owner[-1]}.example.com",
        )

    a = await build(1111, "owner-a")
    b = await build(2222, "owner-b")

    def resolve(request: Request) -> AuthorizationServerContext[Client, User]:
        return b if URLSearchParams(URL(request.url).search).get("tenant") == "b" else a

    return AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(client_credentials=ClientCredentialsGrant(clock=clock)),
        clock=clock,
    )


class TestPerRequestServices:
    async def test_routes_token_issuance_through_the_resolved_services(self) -> None:
        server = await per_request_server()

        def request(tenant: str) -> Request:
            return form_request(
                f"http://localhost/token?tenant={tenant}",
                {
                    "grant_type": "client_credentials",
                    "client_id": "shared",
                    "client_secret": "secret",
                },
            )

        assert body_of(await server.handle_token_request(request("b")))["expires_in"] == 2222
        assert body_of(await server.handle_token_request(request("a")))["expires_in"] == 1111

    async def test_serves_metadata_with_the_resolved_issuer(self) -> None:
        server = await per_request_server()
        b = await server.handle_metadata_request(get_request(f"{METADATA}?tenant=b"))
        assert body_of(b)["issuer"] == "https://b.example.com"
        a = await server.handle_metadata_request(get_request(f"{METADATA}?tenant=a"))
        assert body_of(a)["issuer"] == "https://a.example.com"


class TestDiscoveryScopes:
    @pytest.mark.parametrize("oidc", [False, True], ids=["OAuth2", "OIDC"])
    async def test_isolates_concurrent_scope_vocabularies_and_keeps_the_option_default(
        self, oidc: bool
    ) -> None:
        services = create_test_services()
        defaults = ["read", "write", "admin"]
        by_host: dict[str, tuple[str, ...] | None] = {
            "a.example.com": ("openid", "profile"),
            "b.example.com": ("openid", "email"),
            "empty.example.com": (),
        }
        arrived = asyncio.Event()
        resolving = [0]

        async def resolve(request: Request) -> AuthorizationServerContext[Client, User]:
            url = URL(request.url)
            context: AuthorizationServerContext[Client, User] = AuthorizationServerContext(
                services=services.services(),
                issuer=url.origin,
                scopes_supported=by_host.get(url.hostname),
            )
            resolving[0] += 1
            if resolving[0] == 4:
                arrived.set()
            await arrived.wait()
            return context

        server: AuthorizationServer[Client, User] = AuthorizationServer(
            scopes_supported=defaults,
            grants=AuthorizationServerGrants(),
            resolve=resolve,
            signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
        )
        hosts = ["default.example.com", "a.example.com", "b.example.com", "empty.example.com"]

        async def metadata(host: str) -> Any:
            if oidc:
                response = await server.handle_oidc_metadata_request(
                    get_request(f"https://{host}/.well-known/openid-configuration")
                )
            else:
                response = await server.handle_metadata_request(
                    get_request(f"https://{host}/.well-known/oauth-authorization-server")
                )
            assert response.status == 200
            return body_of(response)

        documents = await asyncio.gather(*(metadata(host) for host in hosts))
        assert [document["issuer"] for document in documents] == [
            f"https://{host}" for host in hosts
        ]
        assert [document["scopes_supported"] for document in documents] == [
            defaults,
            ["openid", "profile"],
            ["openid", "email"],
            [],
        ]
        assert server.scopes_supported == tuple(defaults)
        assert (await metadata("default.example.com"))["scopes_supported"] == defaults

    async def test_omits_scopes_when_nothing_advertises_them(self) -> None:
        services = create_test_services()
        server: AuthorizationServer[Client, User] = AuthorizationServer(
            services=services.services(), issuer=ISSUER, grants=AuthorizationServerGrants()
        )
        response = await server.handle_metadata_request(
            get_request("https://auth.example.com/.well-known/oauth-authorization-server")
        )
        assert "scopes_supported" not in body_of(response)


# Device authorization endpoint ---------------------------------------------

DEVICE = "http://localhost/device_authorization"


class TestHandleDeviceAuthorizationRequest:
    async def test_authenticates_a_public_client_by_client_id(self) -> None:
        server, services, _ = create_device_server()
        await services.client_service.add(Client(id="device-public", grants=(DEVICE_GRANT_TYPE,)))
        response = await server.handle_device_authorization_request(
            form_request(DEVICE, {"client_id": "device-public"})
        )
        assert response.status == 200
        body = body_of(response)
        assert isinstance(body["device_code"], str)
        assert isinstance(body["user_code"], str)
        assert body["verification_uri"] == "https://auth.example.com/device"
        assert body["expires_in"] == 1800
        assert body["interval"] == 5
        assert header(response, "cache-control") == "no-store"

    async def test_shows_the_stored_codes_not_the_placeholder(self) -> None:
        server, services, devices = create_device_server()
        await services.client_service.add(Client(id="device-public", grants=(DEVICE_GRANT_TYPE,)))
        body = body_of(
            await server.handle_device_authorization_request(
                form_request(DEVICE, {"client_id": "device-public"})
            )
        )
        assert body["user_code"] != SECRET_PLACEHOLDER
        assert body["device_code"] != SECRET_PLACEHOLDER
        stored = await devices.get_by_user_code(body["user_code"])
        assert stored is not None
        assert stored.user_code.expose() == body["user_code"]
        by_device = await devices.get_by_device_code(body["device_code"])
        assert by_device is not None
        assert by_device.device_code.expose() == body["device_code"]

    async def test_refuses_a_confidential_client_that_does_not_authenticate(self) -> None:
        server, services, _ = create_device_server()
        await services.client_service.add(
            Client(id="device-confidential", grants=(DEVICE_GRANT_TYPE,)), "device-secret"
        )
        response = await server.handle_device_authorization_request(
            form_request(DEVICE, {"client_id": "device-confidential"})
        )
        assert response.status == 401
        assert body_of(response)["error"] == "invalid_client"

    async def test_accepts_a_confidential_client_with_basic_credentials(self) -> None:
        server, services, _ = create_device_server()
        await services.client_service.add(
            Client(id="device-confidential-2", grants=(DEVICE_GRANT_TYPE,)), "device-secret"
        )
        response = await server.handle_device_authorization_request(
            form_request(DEVICE, {}, basic_auth_header("device-confidential-2", "device-secret"))
        )
        assert response.status == 200
        assert isinstance(body_of(response)["device_code"], str)

    async def test_challenges_wrong_basic_credentials(self) -> None:
        server, services, _ = create_device_server()
        await services.client_service.add(
            Client(id="device-confidential-3", grants=(DEVICE_GRANT_TYPE,)), "device-secret"
        )
        response = await server.handle_device_authorization_request(
            form_request(DEVICE, {}, basic_auth_header("device-confidential-3", "wrong"))
        )
        assert response.status == 401
        assert "Basic" in (header(response, "www-authenticate") or "")

    async def test_fails_without_a_verification_uri(self) -> None:
        server, services, _ = create_device_server(verification_uri=None)
        await services.client_service.add(Client(id="device-no-vuri", grants=(DEVICE_GRANT_TYPE,)))
        response = await server.handle_device_authorization_request(
            form_request(DEVICE, {"client_id": "device-no-vuri"})
        )
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    async def test_refuses_a_client_not_authorized_for_the_device_grant(self) -> None:
        server, services, _ = create_device_server()
        await services.client_service.add(Client(id="no-device", grants=("client_credentials",)))
        response = await server.handle_device_authorization_request(
            form_request(DEVICE, {"client_id": "no-device"})
        )
        assert response.status == 400
        assert body_of(response)["error"] == "unauthorized_client"

    async def test_refuses_a_scope_outside_the_vocabulary(self) -> None:
        test_services = create_test_services()
        devices: MemoryDeviceAuthorizationService[Client, User] = MemoryDeviceAuthorizationService(
            client_service=test_services.client_service, user_service=test_services.user_service
        )
        server: AuthorizationServer[Client, User] = AuthorizationServer(
            services=test_services.services(device_authorization_service=devices),
            issuer=ISSUER,
            verification_uri="https://auth.example.com/device",
            grants=AuthorizationServerGrants(device_code=DeviceAuthorizationGrant()),
            scopes_supported=["read"],
        )
        await test_services.client_service.add(Client(id="device", grants=(DEVICE_GRANT_TYPE,)))
        response = await server.handle_device_authorization_request(
            form_request(DEVICE, {"client_id": "device", "scope": "admin"})
        )
        assert response.status == 400
        assert body_of(response)["error"] == "invalid_scope"

    async def test_answers_a_denied_device_code_with_access_denied_and_no_challenge(self) -> None:
        server, services, devices = create_device_server()
        device_client = Client(id="device-denied", grants=(DEVICE_GRANT_TYPE,))
        await services.client_service.add(device_client, "device-secret")
        await devices.save(
            DeviceAuthorization(
                device_code=Secret("denied-at-endpoint"),
                user_code=Secret("DENY-0001"),
                expires_at=services.clock.now() + timedelta(minutes=5),
                client=device_client,
                interval=5,
            )
        )
        await devices.deny(UserCodeKey("DENY-0001"))
        response = await server.handle_token_request(
            token_request(
                {"grant_type": DEVICE_GRANT_TYPE, "device_code": "denied-at-endpoint"},
                basic_auth_header("device-denied", "device-secret"),
            )
        )
        assert response.status == 400
        assert header(response, "www-authenticate") is None
        assert body_of(response) == {
            "error": "access_denied",
            "error_description": "authorization request was denied",
        }


# Authorization endpoint edge cases and the issuer (RFC 9207) ----------------

AUTHORIZE_QUERY = {"response_type": "code", "client_id": "client-1", "state": "xyz"}


def authorize_request(query: dict[str, str], origin: str = ISSUER) -> Request:
    return get_request(f"{origin}/authorize?{urlencode(query)}")


def redirect_params(response: Response) -> URLSearchParams:
    assert response.status == 302
    return URLSearchParams(URL(header(response, "location") or "").search)


async def issuer_server(
    issuer_for: Callable[[Request], str | None],
) -> TestServer:
    services = create_test_services()
    await services.add_test_data()
    grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
        require_pkce=False, clock=services.clock
    )

    def resolve(request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services.services(), issuer=issuer_for(request))

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(authorization_code=grant),
        clock=services.clock,
    )
    return TestServer(server=server, services=services, authorization_code_grant=grant)


class TestAuthorizeEdgeCases:
    async def test_answers_server_error_without_a_code_grant(self) -> None:
        services = create_test_services()
        await services.add_test_data()
        server: AuthorizationServer[Client, User] = AuthorizationServer(
            services=services.services(),
            grants=AuthorizationServerGrants(client_credentials=ClientCredentialsGrant()),
        )
        response = await server.handle_authorize_request(
            authorize_request(AUTHORIZE_QUERY), signed_in
        )
        assert response.status == 500
        assert body_of(response) == {
            "error": "server_error",
            "error_description": "The server encountered an unexpected condition.",
        }

    async def test_sends_error_uri_in_the_redirect(self) -> None:
        class Failing(AuthorizationCodeGrant[Client, User]):
            def validate_challenge_method(self, challenge_method: str | None = None) -> bool:
                raise OAuth2Error(
                    "test error with uri",
                    code="test_error",
                    status=400,
                    error_uri="https://example.com/docs/error",
                )

        services = create_test_services()
        await services.add_test_data()
        server: AuthorizationServer[Client, User] = AuthorizationServer(
            services=services.services(),
            issuer=ISSUER,
            grants=AuthorizationServerGrants(authorization_code=Failing(require_pkce=False)),
        )
        params = redirect_params(
            await server.handle_authorize_request(
                authorize_request({**AUTHORIZE_QUERY, "code_challenge": "test"}), signed_in
            )
        )
        assert params.get("error") == "test_error"
        assert params.get("error_uri") == "https://example.com/docs/error"


class TestAuthorizationResponseIssuer:
    async def test_sends_the_issuer_with_the_code(self) -> None:
        setup = await issuer_server(lambda _request: ISSUER)
        params = redirect_params(
            await setup.server.handle_authorize_request(
                authorize_request(AUTHORIZE_QUERY), signed_in
            )
        )
        assert params.has("code")
        assert params.get("state") == "xyz"
        assert params.get_all("iss") == [ISSUER]

    async def test_sends_the_issuer_on_an_invalid_request_redirect(self) -> None:
        setup = await issuer_server(lambda _request: ISSUER)
        params = redirect_params(
            await setup.server.handle_authorize_request(
                authorize_request({"client_id": "client-1", "state": "xyz"}), signed_in
            )
        )
        assert params.get("error") == "invalid_request"
        assert params.get("state") == "xyz"
        assert params.get_all("iss") == [ISSUER]

    async def test_sends_the_issuer_when_the_user_is_not_authenticated(self) -> None:
        async def nobody(_request: Request, _authentication: object) -> None:
            return None

        setup = await issuer_server(lambda _request: ISSUER)
        params = redirect_params(
            await setup.server.handle_authorize_request(authorize_request(AUTHORIZE_QUERY), nobody)
        )
        assert params.get("error") == "access_denied"
        assert params.get_all("iss") == [ISSUER]

    async def test_sends_the_issuer_on_an_error_with_no_state(self) -> None:
        setup = await issuer_server(lambda _request: ISSUER)
        params = redirect_params(
            await setup.server.handle_authorize_request(
                authorize_request({"response_type": "code", "client_id": "client-1"}), signed_in
            )
        )
        assert params.get("error") == "invalid_request"
        assert not params.has("state")
        assert params.get_all("iss") == [ISSUER]

    async def test_sends_the_issuer_resolved_for_each_request(self) -> None:
        setup = await issuer_server(lambda request: URL(request.url).origin)
        first, second = await asyncio.gather(
            setup.server.handle_authorize_request(
                authorize_request(AUTHORIZE_QUERY, "https://a.example.com"), signed_in
            ),
            setup.server.handle_authorize_request(
                authorize_request(AUTHORIZE_QUERY, "https://b.example.com"), signed_in
            ),
        )
        assert redirect_params(first).get("iss") == "https://a.example.com"
        assert redirect_params(second).get("iss") == "https://b.example.com"

    async def test_replaces_an_iss_the_registered_redirect_uri_carries(self) -> None:
        setup = await issuer_server(lambda _request: ISSUER)
        await setup.services.client_service.add(
            Client(
                id="query-client",
                grants=("authorization_code",),
                redirect_uris=("https://example.com/callback?iss=https://evil.example",),
            )
        )
        params = redirect_params(
            await setup.server.handle_authorize_request(
                authorize_request({**AUTHORIZE_QUERY, "client_id": "query-client"}), signed_in
            )
        )
        assert params.get_all("iss") == [ISSUER]

    async def test_omits_iss_when_the_request_resolves_no_issuer(self) -> None:
        setup = await issuer_server(lambda _request: None)
        success = redirect_params(
            await setup.server.handle_authorize_request(
                authorize_request(AUTHORIZE_QUERY), signed_in
            )
        )
        failure = redirect_params(
            await setup.server.handle_authorize_request(
                authorize_request({"client_id": "client-1", "state": "xyz"}), signed_in
            )
        )
        assert success.has("code")
        assert not success.has("iss")
        assert failure.get("error") == "invalid_request"
        assert not failure.has("iss")

    async def test_advertises_the_iss_parameter_with_a_code_grant(self) -> None:
        setup = await issuer_server(lambda _request: ISSUER)
        response = await setup.server.handle_metadata_request(
            get_request("https://auth.example.com/.well-known/oauth-authorization-server")
        )
        assert body_of(response)["authorization_response_iss_parameter_supported"] is True
