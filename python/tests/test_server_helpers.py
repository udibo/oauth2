"""Ported from the small server test files of the TypeScript package.

``client-authentication.test.ts``, ``_fixed-answer.test.ts``,
``secret-placeholder.test.ts`` and the parts of
``authentication-context.test.ts``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from udibo.oauth2 import Client, Scope, Secret, User
from udibo.oauth2.errors import (
    AccessDeniedError,
    InvalidClientError,
    ServerError,
    TemporarilyUnavailableError,
)
from udibo.oauth2.models import AuthenticationContext
from udibo.oauth2.secret import SECRET_PLACEHOLDER
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    DeviceAuthorizationGrant,
    GenerateTokenRequest,
    PresentedClientCredentials,
    RefreshTokenGrant,
    StaticSigningKeyProvider,
    authenticate_client_credentials,
    default_token_policy,
    generate_signing_key,
    generate_token,
    jwt_token_generator,
    verify_jwt,
)
from udibo.oauth2.server._endpoint import fixed_answer
from udibo.oauth2.testing import ManualClock, MemoryDeviceAuthorizationService

from ._server_fixtures import (
    DEVICE_GRANT_TYPE,
    ISSUER,
    basic_auth_header,
    body_of,
    create_test_services,
    form_request,
    get_request,
    header,
)

CLIENT = Client(id="client-1", grants=("client_credentials",))


class ReturningClientService:
    """A client service whose every lookup answers ``client``."""

    def __init__(self, client: Client | None) -> None:
        self._client = client

    async def get(self, client_id: str, /) -> Client | None:
        return self._client

    async def get_authenticated(
        self, client_id: str, secret: str | None = None, /
    ) -> Client | None:
        return self._client

    async def get_user(self, client: Client, /) -> User | None:
        return None


class TestAuthenticateClientCredentials:
    async def test_returns_the_client_with_the_method_its_credentials_used(self) -> None:
        authenticated = await authenticate_client_credentials(
            PresentedClientCredentials(
                client_id="client-1", client_secret=Secret("secret"), method="client_secret_basic"
            ),
            ReturningClientService(CLIENT),
        )
        assert authenticated.client is CLIENT
        assert authenticated.method == "client_secret_basic"

    async def test_refuses_credentials_no_client_matches(self) -> None:
        with pytest.raises(InvalidClientError):
            await authenticate_client_credentials(
                PresentedClientCredentials(client_id="client-1", method="none"),
                ReturningClientService(None),
            )

    async def test_refuses_a_client_whose_id_is_not_a_string(self) -> None:
        forged = Client(id=1)  # type: ignore[arg-type]
        with pytest.raises(ServerError) as caught:
            await authenticate_client_credentials(
                PresentedClientCredentials(client_id="1", method="none"),
                ReturningClientService(forged),
            )
        assert (
            caught.value.message == "the client service returned a client whose id is not a string"
        )


def raising(error: BaseException) -> Callable[[], Any]:
    async def run() -> Any:
        raise error

    return run


class TestFixedAnswer:
    async def test_resolves_the_value_when_the_code_succeeds(self) -> None:
        async def seven() -> int:
            return 7

        assert await fixed_answer(seven) == (7,)

    async def test_resolves_none_for_a_local_oauth_error_below_500(self) -> None:
        assert await fixed_answer(raising(AccessDeniedError("no"))) is None

    async def test_reraises_a_server_error_unchanged(self) -> None:
        error = ServerError("down")
        with pytest.raises(ServerError) as caught:
            await fixed_answer(raising(error))
        assert caught.value is error

    @pytest.mark.parametrize(
        "error",
        [TemporarilyUnavailableError("busy"), RuntimeError("database down")],
        ids=["oauth error of 500 or more", "plain error"],
    )
    async def test_answers_any_other_failure_as_server_error(self, error: Exception) -> None:
        with pytest.raises(ServerError) as caught:
            await fixed_answer(raising(error))
        assert caught.value is not error
        assert caught.value.__cause__ is error

    async def test_propagates_cancellation(self) -> None:
        with pytest.raises(asyncio.CancelledError):
            await fixed_answer(raising(asyncio.CancelledError()))


TOKEN_URL = "http://localhost/oauth2/token"
APP = Client(
    id="app",
    grants=("authorization_code", "refresh_token", "client_credentials", DEVICE_GRANT_TYPE),
    redirect_uris=("http://app/cb",),
)


class Spy:
    """Wraps a service and records every method it is asked."""

    def __init__(self, target: object) -> None:
        self._target = target
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._target, name)
        if not callable(value):
            return value

        def record(*args: Any, **kwargs: Any) -> Any:
            self.calls.append(name)
            return value(*args, **kwargs)

        return record


class PlaceholderSetup:
    async def build(self) -> None:
        self.test = create_test_services()
        test = self.test
        await test.user_service.add(User(id="u1", username="alice"), "pw")
        await test.client_service.add(APP, "s3cret", "u1")
        self.devices: MemoryDeviceAuthorizationService[Client, User] = (
            MemoryDeviceAuthorizationService(
                client_service=test.client_service, user_service=test.user_service, clock=test.clock
            )
        )
        self.spies: dict[str, Spy] = {
            "client_service": Spy(test.client_service),
            "authorization_code_service": Spy(test.authorization_code_service),
            "token_service": Spy(test.token_service),
            "device_authorization_service": Spy(self.devices),
        }

        def resolve(_request: object) -> AuthorizationServerContext[Client, User]:
            return AuthorizationServerContext(
                services=test.services(**self.spies), issuer="http://localhost"
            )

        clock = test.clock
        self.server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=resolve,
            grants=AuthorizationServerGrants(
                authorization_code=AuthorizationCodeGrant(clock=clock),
                refresh_token=RefreshTokenGrant(clock=clock),
                client_credentials=ClientCredentialsGrant(clock=clock),
                device_code=DeviceAuthorizationGrant(clock=clock),
            ),
            clock=clock,
        )

    async def post(self, path: str, fields: Mapping[str, str], secret: str = "s3cret") -> Any:
        request = form_request(
            f"http://localhost/oauth2/{path}", fields, basic_auth_header("app", secret)
        )
        if path == "token":
            return await self.server.handle_token_request(request)
        if path == "introspect":
            return await self.server.handle_introspection_request(request)
        return await self.server.handle_revocation_request(request)


async def placeholder_setup() -> PlaceholderSetup:
    setup = PlaceholderSetup()
    await setup.build()
    return setup


class TestPresentedPlaceholderNeverReachesAStore:
    async def test_refuses_the_placeholder_as_a_client_secret(self) -> None:
        setup = await placeholder_setup()
        response = await setup.post(
            "token", {"grant_type": "client_credentials"}, SECRET_PLACEHOLDER
        )
        assert response.status == 401
        assert body_of(response)["error"] == "invalid_client"
        assert setup.spies["client_service"].calls == []

    @pytest.mark.parametrize(
        ("fields", "store"),
        [
            (
                {
                    "grant_type": "authorization_code",
                    "code": SECRET_PLACEHOLDER,
                    "redirect_uri": "http://app/cb",
                    "code_verifier": "a" * 43,
                },
                "authorization_code_service",
            ),
            ({"grant_type": "refresh_token", "refresh_token": SECRET_PLACEHOLDER}, "token_service"),
            (
                {"grant_type": DEVICE_GRANT_TYPE, "device_code": SECRET_PLACEHOLDER},
                "device_authorization_service",
            ),
        ],
        ids=["authorization code", "refresh token", "device code"],
    )
    async def test_refuses_the_placeholder_as_a_grant(
        self, fields: dict[str, str], store: str
    ) -> None:
        setup = await placeholder_setup()
        response = await setup.post("token", fields)
        assert response.status == 400
        assert body_of(response)["error"] == "invalid_grant"
        assert setup.spies[store].calls == []

    async def test_answers_inactive_at_introspection_without_asking_the_token_store(self) -> None:
        setup = await placeholder_setup()
        response = await setup.post("introspect", {"token": SECRET_PLACEHOLDER})
        assert response.status == 200
        assert body_of(response) == {"active": False}
        assert setup.spies["token_service"].calls == []

    async def test_accepts_revoking_the_placeholder_without_asking_the_token_store(self) -> None:
        setup = await placeholder_setup()
        response = await setup.post(
            "revoke", {"token": SECRET_PLACEHOLDER, "token_type_hint": "refresh_token"}
        )
        assert response.status == 200
        assert setup.spies["token_service"].calls == []


CONTEXT_USER = User(id="context-user", username="person")
CONTEXT_CLIENT = Client(
    id="context-client",
    grants=("authorization_code", "refresh_token"),
    redirect_uris=("https://app.example/callback",),
)


def context_claims(token: Any) -> dict[str, object]:
    context: AuthenticationContext | None = token.authentication_context
    return {} if context is None else context_claims_of(context)


class TestAuthenticationEventPropagation:
    @pytest.mark.parametrize(
        "recorded",
        [
            AuthenticationContext(auth_time=1000, acr="single", amr=("pwd",)),
            AuthenticationContext(),
            None,
        ],
        ids=["verified", "unknown", "legacy"],
    )
    async def test_keeps_the_context_on_the_code_and_refresh_descendants(
        self, recorded: AuthenticationContext | None
    ) -> None:
        test = create_test_services()
        key = generate_signing_key()

        def event_claims(*args: object) -> dict[str, object]:
            context = args[-1]
            assert context is None or isinstance(context, AuthenticationContext)
            return {} if context is None else context_claims_of(context)

        test.token_generator = jwt_token_generator(
            signing_keys=StaticSigningKeyProvider([key]),
            issuer="https://auth.example",
            clock=test.clock,
            user_claims=event_claims,
        )
        await test.user_service.add(CONTEXT_USER, "password")
        await test.client_service.add(CONTEXT_CLIENT, "secret", CONTEXT_USER.id)

        def resolve(_request: object) -> AuthorizationServerContext[Client, User]:
            return AuthorizationServerContext(
                services=test.services(), issuer="https://auth.example"
            )

        server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=resolve,
            grants=AuthorizationServerGrants(
                authorization_code=AuthorizationCodeGrant(require_pkce=False, clock=test.clock),
                refresh_token=RefreshTokenGrant(clock=test.clock),
            ),
            introspection_claims=context_claims,
            signing_keys=StaticSigningKeyProvider([key]),
            user_claims=event_claims,
            clock=test.clock,
        )

        async def authenticate(_request: object, _params: object) -> AuthenticatedUser[User]:
            return AuthenticatedUser(user=CONTEXT_USER, authentication_context=recorded)

        authorize = await server.handle_authorize_request(
            get_request(
                "https://auth.example/authorize?client_id=context-client&response_type=code"
                "&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&scope=openid&state=state&nonce=n1"
            ),
            authenticate,
        )
        assert authorize.status == 302
        location = header(authorize, "location")
        assert location is not None
        code = parse_qs(urlsplit(location).query)["code"][0]
        expected = {} if recorded is None else context_claims_of(recorded)
        credential = body_of(
            await server.handle_token_request(
                form_request(
                    "https://auth.example/token",
                    {
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": "https://app.example/callback",
                    },
                    basic_auth_header(CONTEXT_CLIENT.id, "secret"),
                )
            )
        )

        def event_of(claims: dict[str, object] | None) -> dict[str, object]:
            assert claims is not None
            return {name: claims[name] for name in ("auth_time", "acr", "amr") if name in claims}

        for _ in range(3):
            id_token = verify_jwt(credential["id_token"], key.public_jwk, clock=test.clock)
            assert event_of(id_token) == expected
            access = verify_jwt(credential["access_token"], key.public_jwk, clock=test.clock)
            assert event_of(access) == expected
            info = await server.handle_userinfo_request(
                get_request(
                    "https://auth.example/userinfo",
                    {"authorization": f"Bearer {credential['access_token']}"},
                )
            )
            assert info.status == 200
            assert body_of(info) == {"sub": CONTEXT_USER.id, **expected}
            inspected = body_of(
                await server.handle_introspection_request(
                    form_request(
                        "https://auth.example/introspect",
                        {"token": credential["access_token"]},
                        basic_auth_header(CONTEXT_CLIENT.id, "secret"),
                    )
                )
            )
            assert {
                name: inspected[name] for name in ("auth_time", "acr", "amr") if name in inspected
            } == expected
            stored = await test.token_service.get_token(credential["access_token"])
            assert stored is not None
            assert stored.authentication_context == recorded
            refresh = await server.handle_token_request(
                form_request(
                    "https://auth.example/token",
                    {"grant_type": "refresh_token", "refresh_token": credential["refresh_token"]},
                    basic_auth_header(CONTEXT_CLIENT.id, "secret"),
                )
            )
            assert refresh.status == 200
            credential = body_of(refresh)

    async def test_attaches_no_user_event_to_a_token_without_a_user(self) -> None:
        clock = ManualClock()
        key = generate_signing_key()
        called: list[object] = []

        def user_claims(*args: object) -> dict[str, object]:
            called.append(args)
            return {"auth_time": 1}

        token = await generate_token(
            allow_refresh_token=True,
            clock=clock,
            token_policy=default_token_policy(clock=clock),
            token_generator=jwt_token_generator(
                signing_keys=StaticSigningKeyProvider([key]),
                issuer="https://auth.example",
                clock=clock,
                user_claims=user_claims,
            ),
            request=GenerateTokenRequest(
                client=Client(id="machine"),
                scope=Scope("read"),
                authentication_context=AuthenticationContext(
                    auth_time=1000, acr="mfa", amr=("pwd", "otp", "mfa")
                ),
            ),
        )
        assert token.authentication_context is None
        claims = verify_jwt(token.access_token.expose(), key.public_jwk, clock=clock)
        assert claims is not None
        assert claims["sub"] == "machine"
        assert not {"auth_time", "acr", "amr"} & set(claims)
        assert called == []

    def test_exposes_raw_authentication_controls_without_converting_them(self) -> None:
        test = create_test_services()

        def resolve(_request: object) -> AuthorizationServerContext[Client, User]:
            return AuthorizationServerContext(services=test.services(), issuer=ISSUER)

        server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=resolve, grants=AuthorizationServerGrants()
        )
        parsed = server.parse_authorize_parameters(
            get_request(
                "https://auth.example/authorize?acr_values=single+mfa&max_age=0&prompt=login"
            )
        )
        assert parsed.acr_values == "single mfa"
        assert parsed.max_age == "0"
        assert parsed.prompt == "login"
        garbage = server.parse_authorize_parameters(
            get_request("https://auth.example/authorize?max_age=garbage")
        )
        assert garbage.max_age == "garbage"


def context_claims_of(context: AuthenticationContext) -> dict[str, object]:
    claims: dict[str, object] = {}
    if context.auth_time is not None:
        claims["auth_time"] = context.auth_time
    if context.acr is not None:
        claims["acr"] = context.acr
    if context.amr is not None:
        claims["amr"] = list(context.amr)
    return claims
