"""The authorization server: construction, token responses and the token endpoint.

Ported from ``typescript/src/server/authorization-server.test.ts``; the
authorize, revocation, introspection, metadata and device endpoints follow
in ``test_authorization_server_endpoints.py``.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from tests._server_fixtures import (
    CHALLENGE,
    ISSUER,
    TEST_CLIENT,
    TEST_USER,
    VERIFIER,
    TestServer,
    TokenOnlyGrant,
    basic_auth_header,
    body_of,
    create_test_server,
    create_test_services,
    form_request,
    get_request,
    header,
    token_request,
)
from udibo.oauth2 import (
    AuthorizationCode,
    Client,
    OAuth2Error,
    RefreshToken,
    Scope,
    Secret,
    ServerError,
    Token,
    User,
)
from udibo.oauth2.http import Request
from udibo.oauth2.server import (
    AuthenticatedClient,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    ClientCredentialsGrant,
    RefreshTokenGrant,
    ResourceServer,
    TokenRequest,
)


def grant_server_services() -> AuthorizationServerServices[Client, User]:
    services = create_test_services()
    return AuthorizationServerServices(
        client_service=services.client_service,
        token_service=services.token_service,
        token_policy=services.token_policy,
        token_generator=services.token_generator,
    )


def static_resolve(services: AuthorizationServerServices[Client, User], **extra: Any) -> Any:
    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services, issuer=ISSUER, **extra)

    return resolve


TOKEN_URL = "https://auth.example.com/token"


class TestConstructor:
    def test_holds_a_resource_server_built_from_its_own_options(self) -> None:
        server = create_test_server().server
        assert isinstance(server.resource_server, ResourceServer)
        server.throw_on_error = True
        assert server.resource_server.throw_on_error is True

    async def test_sets_the_issuer(self) -> None:
        server = create_test_server().server
        context = await server.authorization_context(get_request("http://localhost/token"))
        assert context.issuer == ISSUER

    def test_keeps_the_grants(self) -> None:
        server = create_test_server().server
        assert isinstance(server.grants.client_credentials, ClientCredentialsGrant)

    def test_refuses_services_and_resolve_together(self) -> None:
        services = grant_server_services()
        with pytest.raises(ValueError, match="give either services or resolve, not both"):
            AuthorizationServer(
                services=services,
                resolve=static_resolve(services),
                grants=AuthorizationServerGrants(),
            )

    def test_refuses_neither_services_nor_resolve(self) -> None:
        with pytest.raises(ValueError, match="give services or resolve"):
            AuthorizationServer[Client, User](grants=AuthorizationServerGrants())

    def test_refuses_a_resolve_that_is_not_a_function(self) -> None:
        with pytest.raises(TypeError, match="resolve must be a function"):
            AuthorizationServer[Client, User](
                resolve="nope",  # type: ignore[arg-type]
                grants=AuthorizationServerGrants(),
            )

    def test_refuses_an_issuer_or_endpoint_option_beside_resolve(self) -> None:
        services = grant_server_services()
        with pytest.raises(
            ValueError, match="with resolve, return issuer, token_endpoint from resolve"
        ):
            AuthorizationServer(
                resolve=static_resolve(services),
                issuer=ISSUER,
                token_endpoint="https://auth.example.com/oauth/token",
                grants=AuthorizationServerGrants(),
            )

    async def test_serves_every_request_from_services_given_directly(self) -> None:
        server = AuthorizationServer(
            services=grant_server_services(),
            issuer=ISSUER,
            token_endpoint="https://auth.example.com/oauth/token",
            grants=AuthorizationServerGrants(),
        )
        response = await server.handle_metadata_request(
            get_request("https://auth.example.com/.well-known/oauth-authorization-server")
        )
        metadata = body_of(response)
        assert metadata["issuer"] == ISSUER
        assert metadata["token_endpoint"] == "https://auth.example.com/oauth/token"

    def test_refuses_services_given_directly_that_lack_what_a_grant_needs(self) -> None:
        with pytest.raises(TypeError, match="needs authorization_code_service"):
            AuthorizationServer(
                services=grant_server_services(),
                issuer=ISSUER,
                grants=AuthorizationServerGrants(authorization_code=AuthorizationCodeGrant()),
            )

    def test_refuses_a_slot_holding_a_grant_of_another_type(self) -> None:
        with pytest.raises(
            ValueError,
            match='the client_credentials slot serves "client_credentials" '
            'but its grant uses "refresh_token"',
        ):
            AuthorizationServer(
                resolve=static_resolve(grant_server_services()),
                grants=AuthorizationServerGrants(client_credentials=RefreshTokenGrant()),
            )

    def test_refuses_a_device_slot_grant_that_cannot_initiate(self) -> None:
        with pytest.raises(TypeError, match="initiate_device_authorization"):
            AuthorizationServer(
                resolve=static_resolve(grant_server_services()),
                grants=AuthorizationServerGrants(
                    device_code=TokenOnlyGrant("urn:ietf:params:oauth:grant-type:device_code")
                ),
            )

    def test_refuses_an_extra_grant_type_that_is_not_visible_ascii(self) -> None:
        with pytest.raises(
            ValueError,
            match="the extra grant's grant type 'urn:example:my grant' is not a non-empty "
            "string of visible ASCII",
        ):
            AuthorizationServer(
                resolve=static_resolve(grant_server_services()),
                grants=AuthorizationServerGrants(extra=(TokenOnlyGrant("urn:example:my grant"),)),
            )

    def test_refuses_an_extra_grant_with_a_built_in_grant_type(self) -> None:
        with pytest.raises(
            ValueError,
            match='the extra grant "client_credentials" uses a built-in grant type; '
            "register it in its own slot",
        ):
            AuthorizationServer(
                resolve=static_resolve(grant_server_services()),
                grants=AuthorizationServerGrants(extra=(ClientCredentialsGrant(),)),
            )

    def test_refuses_two_extra_grants_with_one_grant_type(self) -> None:
        with pytest.raises(
            ValueError,
            match='two grants use the grant type "urn:example:grant-type:custom"; register one',
        ):
            AuthorizationServer(
                resolve=static_resolve(grant_server_services()),
                grants=AuthorizationServerGrants(
                    extra=(
                        TokenOnlyGrant("urn:example:grant-type:custom"),
                        TokenOnlyGrant("urn:example:grant-type:custom"),
                    )
                ),
            )

    async def test_refuses_a_request_whose_services_lack_one_a_slotted_grant_needs(self) -> None:
        server = AuthorizationServer(
            resolve=static_resolve(grant_server_services()),
            grants=AuthorizationServerGrants(authorization_code=AuthorizationCodeGrant()),
        )
        with pytest.raises(
            ServerError,
            match="the authorization_code grant needs authorization_code_service, "
            "which the services do not provide",
        ):
            await server.authorization_context(get_request(TOKEN_URL))

    async def test_refuses_a_request_whose_token_store_lacks_a_method_a_grant_calls(self) -> None:
        services = create_test_services()

        class WithoutExchange:
            def __getattr__(self, name: str) -> Any:
                if name == "exchange_code":
                    raise AttributeError(name)
                return getattr(services.token_service, name)

        server = AuthorizationServer(
            resolve=static_resolve(services.services(token_service=WithoutExchange())),
            grants=AuthorizationServerGrants(authorization_code=AuthorizationCodeGrant()),
        )
        with pytest.raises(
            ServerError,
            match=r"the authorization_code grant needs token_service\.exchange_code, "
            "which the services do not provide",
        ):
            await server.authorization_context(get_request(TOKEN_URL))

    async def test_refuses_a_request_whose_services_hold_none_for_one_an_extra_grant_needs(
        self,
    ) -> None:
        custom = TokenOnlyGrant(
            "urn:example:grant-type:custom", required_services={"audit_log": ("record",)}
        )
        server = AuthorizationServer(
            resolve=static_resolve(grant_server_services()),
            grants=AuthorizationServerGrants(extra=(custom,)),
        )
        with pytest.raises(
            ServerError,
            match="the urn:example:grant-type:custom grant needs audit_log, "
            "which the services do not provide",
        ):
            await server.authorization_context(get_request(TOKEN_URL))

    async def test_refuses_a_custom_grant_whose_client_authentication_names_no_method(
        self,
    ) -> None:
        services = create_test_services()
        await services.add_test_data()

        class NoMethod(TokenOnlyGrant):
            async def authenticate_client(
                self, token_request: TokenRequest, services: object, /
            ) -> AuthenticatedClient[Client]:
                return AuthenticatedClient(client=TEST_CLIENT, method="")

        server = AuthorizationServer(
            resolve=static_resolve(services.services()),
            grants=AuthorizationServerGrants(extra=(NoMethod("urn:example:grant-type:custom"),)),
            throw_on_error=True,
        )
        with pytest.raises(
            ServerError,
            match="the urn:example:grant-type:custom client authentication returned no method",
        ):
            await server.handle_token_request(
                form_request(TOKEN_URL, {"grant_type": "urn:example:grant-type:custom"})
            )

    def test_its_grants_are_frozen(self) -> None:
        server = create_test_server().server
        with pytest.raises(AttributeError):
            server.grants.password = None  # type: ignore[misc]

    def test_refuses_a_grants_slot_that_does_not_exist(self) -> None:
        with pytest.raises(TypeError, match="client_credential"):
            AuthorizationServerGrants(client_credential=ClientCredentialsGrant())  # type: ignore[call-arg]

    async def test_lists_grant_types_supported_in_the_built_in_order_then_extra(self) -> None:
        server = AuthorizationServer(
            resolve=static_resolve(grant_server_services()),
            grants=AuthorizationServerGrants(
                extra=(TokenOnlyGrant("urn:example:grant-type:custom"),),
                client_credentials=ClientCredentialsGrant(),
                refresh_token=RefreshTokenGrant(),
            ),
        )
        metadata = server.get_metadata(await server.authorization_context(get_request(TOKEN_URL)))
        assert metadata.get("grant_types_supported") == [
            "refresh_token",
            "client_credentials",
            "urn:example:grant-type:custom",
        ]


class TestBearerToken:
    def token(self, setup: TestServer, **fields: Any) -> Token[Client, User]:
        now = setup.services.clock.now()
        settings: dict[str, Any] = {
            "access_token": Secret("access-123"),
            "access_token_expires_at": now + timedelta(hours=1),
            "client": TEST_CLIENT,
            "user": TEST_USER,
        }
        settings.update(fields)
        return Token(**settings)

    def test_creates_the_bearer_token_response_body(self) -> None:
        setup = create_test_server()
        body = setup.server.bearer_token(self.token(setup))
        assert body["token_type"] == "Bearer"
        assert body["access_token"] == "access-123"
        assert body.get("expires_in") == 3600

    def test_derives_expires_in_from_the_tokens_own_expiry(self) -> None:
        setup = create_test_server()
        now = setup.services.clock.now()
        body = setup.server.bearer_token(
            self.token(setup, access_token_expires_at=now + timedelta(minutes=2))
        )
        assert body.get("expires_in") == 120

    def test_omits_expires_in_when_the_token_has_no_expiry(self) -> None:
        setup = create_test_server()
        body = setup.server.bearer_token(self.token(setup, access_token_expires_at=None))
        assert "expires_in" not in body

    def test_includes_the_refresh_token_when_present(self) -> None:
        setup = create_test_server()
        now = setup.services.clock.now()
        token = RefreshToken(
            access_token=Secret("access-123"),
            access_token_expires_at=now + timedelta(hours=1),
            refresh_token=Secret("refresh-123"),
            refresh_token_expires_at=now + timedelta(days=1),
            client=TEST_CLIENT,
            user=TEST_USER,
        )
        assert setup.server.bearer_token(token).get("refresh_token") == "refresh-123"

    def test_includes_the_scope_when_present(self) -> None:
        setup = create_test_server()
        body = setup.server.bearer_token(self.token(setup, scope=Scope("read write")))
        assert body.get("scope") == "read write"

    def test_says_dpop_for_a_bound_token(self) -> None:
        from udibo.oauth2 import TokenConfirmation  # noqa: PLC0415

        setup = create_test_server()
        body = setup.server.bearer_token(
            self.token(setup, confirmation=TokenConfirmation(jkt="thumbprint"))
        )
        assert body["token_type"] == "DPoP"


class TestCreateTokenResponse:
    async def test_creates_a_json_response_with_no_store_headers(self) -> None:
        setup = create_test_server()
        now = setup.services.clock.now()
        context = await setup.server.authorization_context(get_request(f"{ISSUER}/token"))
        response = await setup.server.create_token_response(
            Token(
                access_token=Secret("access-123"),
                access_token_expires_at=now + timedelta(hours=1),
                client=TEST_CLIENT,
                user=TEST_USER,
            ),
            context,
        )
        assert response.status == 200
        assert header(response, "content-type") == "application/json;charset=UTF-8"
        assert header(response, "cache-control") == "no-store"
        assert header(response, "pragma") == "no-cache"
        assert body_of(response)["access_token"] == "access-123"


class TestCreateErrorResponse:
    def test_uses_the_configured_format(self) -> None:
        server = create_test_server().server
        response = server.resource_server.create_error_response(Exception("test error"))
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    def test_answers_problem_details_when_configured(self) -> None:
        server = AuthorizationServer(
            resolve=static_resolve(grant_server_services()),
            grants=AuthorizationServerGrants(),
            error_format="problem-details",
        )
        response = server.resource_server.create_error_response(OAuth2Error("test error"))
        assert response.status == 500
        assert header(response, "content-type") == "application/problem+json"
        body = body_of(response)
        assert body["error"] == "server_error"
        assert body["status"] == 500
        # OAuth2Error() with no code is a ServerError, titled from spec/errors.yaml.
        assert body["title"] == "Server Error"


OTHER_CLIENT = Client(
    id="other-client",
    grants=("authorization_code", "refresh_token"),
    redirect_uris=("https://other.example.com/callback",),
)


class TestHandleTokenRequest:
    @pytest.fixture
    async def setup(self) -> TestServer:
        setup = create_test_server()
        await setup.services.add_test_data()
        return setup

    async def test_refuses_a_get(self, setup: TestServer) -> None:
        response = await setup.server.handle_token_request(get_request("http://localhost/token"))
        assert response.status == 400
        assert body_of(response) == {
            "error": "invalid_request",
            "error_description": "method must be POST",
        }

    async def test_refuses_another_content_type(self, setup: TestServer) -> None:
        response = await setup.server.handle_token_request(
            Request(
                method="POST",
                url="http://localhost/token",
                headers=(("content-type", "application/json"),),
                body=b"{}",
            )
        )
        assert response.status == 400
        assert "content-type" in body_of(response)["error_description"]

    async def test_requires_grant_type(self, setup: TestServer) -> None:
        response = await setup.server.handle_token_request(token_request({}))
        assert response.status == 400
        assert body_of(response)["error_description"] == "grant_type parameter required"

    async def test_refuses_introspection_by_a_public_client(self, setup: TestServer) -> None:
        await setup.services.client_service.add(Client(id="public-client"))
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
        response = await setup.server.handle_introspection_request(
            form_request(
                "http://localhost/introspect",
                {"token": token.access_token.expose(), "client_id": "public-client"},
            )
        )
        assert response.status == 401
        assert body_of(response)["error"] == "invalid_client"

    async def test_answers_invalid_client_for_a_secret_a_public_client_was_never_issued(
        self, setup: TestServer
    ) -> None:
        public = Client(id="stray-secret-client", grants=("refresh_token",))
        await setup.services.client_service.add(public)
        as_public = await setup.server.handle_token_request(
            token_request(
                {"grant_type": "refresh_token", "client_id": public.id, "refresh_token": "unknown"}
            )
        )
        assert as_public.status == 400
        assert body_of(as_public)["error"] == "invalid_grant"
        response = await setup.server.handle_token_request(
            token_request(
                {
                    "grant_type": "refresh_token",
                    "client_id": public.id,
                    "client_secret": "never-issued",
                    "refresh_token": "unknown",
                }
            )
        )
        assert response.status == 401
        assert body_of(response) == {
            "error": "invalid_client",
            "error_description": "client authentication failed",
        }

    async def test_refuses_an_unsupported_grant_type(self, setup: TestServer) -> None:
        response = await setup.server.handle_token_request(token_request({"grant_type": "unknown"}))
        assert response.status == 400
        assert body_of(response)["error"] == "unsupported_grant_type"

    async def test_refuses_a_client_not_authorized_for_the_grant_type(
        self, setup: TestServer
    ) -> None:
        await setup.services.client_service.add(
            Client(id="limited-client", grants=("authorization_code",)), "secret"
        )
        response = await setup.server.handle_token_request(
            token_request(
                {"grant_type": "client_credentials"},
                basic_auth_header("limited-client", "secret"),
            )
        )
        assert response.status == 400
        assert header(response, "www-authenticate") is None
        assert body_of(response)["error"] == "unauthorized_client"

    async def test_answers_invalid_grant_for_another_clients_code(self, setup: TestServer) -> None:
        await setup.services.client_service.add(OTHER_CLIENT, "other-secret")
        await setup.services.authorization_code_service.save(
            AuthorizationCode(
                code=Secret("their-code"),
                challenge=CHALLENGE,
                expires_at=setup.services.clock.now() + timedelta(minutes=5),
                client=OTHER_CLIENT,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_token_request(
            token_request(
                {
                    "grant_type": "authorization_code",
                    "code": "their-code",
                    "code_verifier": VERIFIER,
                },
                basic_auth_header("client-1", "secret"),
            )
        )
        assert response.status == 400
        assert header(response, "www-authenticate") is None
        assert body_of(response) == {
            "error": "invalid_grant",
            "error_description": "code was issued to another client",
        }

    async def test_answers_invalid_grant_for_another_clients_refresh_token_and_leaves_it_live(
        self, setup: TestServer
    ) -> None:
        await setup.services.client_service.add(OTHER_CLIENT, "other-secret")
        await setup.services.token_service.save_refresh_token(
            RefreshToken(
                access_token=Secret("their-access"),
                refresh_token=Secret("their-refresh"),
                client=OTHER_CLIENT,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_token_request(
            token_request(
                {"grant_type": "refresh_token", "refresh_token": "their-refresh"},
                basic_auth_header("client-1", "secret"),
            )
        )
        assert response.status == 400
        assert header(response, "www-authenticate") is None
        assert body_of(response) == {
            "error": "invalid_grant",
            "error_description": "refresh_token was issued to another client",
        }
        live = await setup.services.token_service.get_refresh_token("their-refresh")
        assert live is not None
        assert live.client.id == "other-client"

    async def test_sends_www_authenticate_on_401_for_wrong_basic_credentials(
        self, setup: TestServer
    ) -> None:
        response = await setup.server.handle_token_request(
            token_request(
                {"grant_type": "client_credentials"},
                basic_auth_header("client-1", "wrong-secret"),
            )
        )
        assert response.status == 401
        assert body_of(response)["error"] == "invalid_client"
        assert "Basic" in (header(response, "www-authenticate") or "")

    async def test_handles_the_client_credentials_grant(self, setup: TestServer) -> None:
        response = await setup.server.handle_token_request(
            token_request(
                {"grant_type": "client_credentials"}, basic_auth_header("client-1", "secret")
            )
        )
        assert response.status == 200
        body = body_of(response)
        assert body["token_type"] == "Bearer"
        assert isinstance(body["access_token"], str)

    async def test_handles_the_refresh_token_grant(self, setup: TestServer) -> None:
        now = setup.services.clock.now()
        await setup.services.token_service.save_refresh_token(
            RefreshToken(
                access_token=Secret("old-access"),
                access_token_expires_at=now + timedelta(hours=1),
                refresh_token=Secret("refresh-123"),
                refresh_token_expires_at=now + timedelta(days=1),
                client=TEST_CLIENT,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_token_request(
            token_request(
                {"grant_type": "refresh_token", "refresh_token": "refresh-123"},
                basic_auth_header("client-1", "secret"),
            )
        )
        assert response.status == 200
        assert isinstance(body_of(response)["access_token"], str)

    async def test_handles_the_authorization_code_grant(self, setup: TestServer) -> None:
        await setup.services.authorization_code_service.save(
            AuthorizationCode(
                code=Secret("auth-code-123"),
                challenge=CHALLENGE,
                expires_at=setup.services.clock.now() + timedelta(minutes=5),
                client=TEST_CLIENT,
                user=TEST_USER,
            )
        )
        response = await setup.server.handle_token_request(
            token_request(
                {
                    "grant_type": "authorization_code",
                    "code": "auth-code-123",
                    "code_verifier": VERIFIER,
                },
                basic_auth_header("client-1", "secret"),
            )
        )
        assert response.status == 200
        body = body_of(response)
        assert isinstance(body["access_token"], str)
        assert isinstance(body["refresh_token"], str)

    async def test_refuses_a_repeated_grant_parameter(self, setup: TestServer) -> None:
        response = await setup.server.handle_token_request(
            token_request(
                [("grant_type", "client_credentials"), ("scope", "a"), ("scope", "b")],
                basic_auth_header("client-1", "secret"),
            )
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "scope parameter must not be repeated"
