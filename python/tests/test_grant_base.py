"""Ported from ``typescript/src/server/grants/grant.test.ts``.

TypeScript tests a ``TestGrant`` composed from the shared grant functions.
Python grants are classes that satisfy the ``Grant`` protocol, with no base
class to construct, so these tests call the shared functions directly.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, cast

import pytest

from udibo.oauth2 import ActorClaim, Client, RefreshToken, Scope, Token, TokenConfirmation, User
from udibo.oauth2.errors import (
    InvalidClientError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    ServerError,
    TemporarilyUnavailableError,
)
from udibo.oauth2.http import Request
from udibo.oauth2.models import AuthenticationContext
from udibo.oauth2.server import (
    AuthenticatedClient,
    GenerateTokenRequest,
    accept_scope,
    authenticate_request_client,
    default_token_policy,
    extract_client_credentials,
    generate_token,
    opaque_token_generator,
    parse_scope,
    settle_code_exchange,
)
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.services import (
    AcceptScope,
    AccessTokenExtensions,
    AccessTokenRequest,
    CodeClaimed,
    CodeExchange,
    CodeExchanged,
    CodeRefused,
    GrantScope,
    RefreshTokenRequest,
    RejectScope,
    ScopeDecision,
)
from udibo.oauth2.testing import ManualClock

from ._server_fixtures import basic_auth_header, token_request

TEST_CLIENT = Client(id="client-1")
TEST_USER = User(id="user-1", username="testuser")


class MockClientService:
    """Clients with optional plain secrets and owners."""

    def __init__(self) -> None:
        self._clients: dict[str, tuple[Client, str | None]] = {}
        self._users: dict[str, User] = {}

    def add_client(
        self, client: Client, secret: str | None = None, user: User | None = None
    ) -> None:
        self._clients[client.id] = (client, secret)
        if user is not None:
            self._users[client.id] = user

    async def get(self, client_id: str, /) -> Client | None:
        found = self._clients.get(client_id)
        return None if found is None else found[0]

    async def get_authenticated(
        self, client_id: str, secret: str | None = None, /
    ) -> Client | None:
        found = self._clients.get(client_id)
        if found is None:
            return None
        client, stored = found
        if stored is None:
            return None if secret else client
        return client if secret == stored else None

    async def get_user(self, client: Client, /) -> User | None:
        return self._users.get(client.id)


class DecidingPolicy:
    """The default policy with a fixed scope decision."""

    def __init__(
        self, decision: ScopeDecision | None = None, clock: ManualClock | None = None
    ) -> None:
        self._decision = decision or AcceptScope()
        self._default = default_token_policy(
            refresh_token_lifetime=86400, clock=clock or ManualClock()
        )

    async def accepted_scope(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> ScopeDecision:
        return self._decision

    async def access_token_expires_at(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.access_token_expires_at(client, user, scope)

    async def refresh_token_expires_at(
        self, client: Client, user: User, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.refresh_token_expires_at(client, user, scope)

    async def refresh_token_family_expires_at(
        self, client: Client, user: User | None, family_created_at: datetime, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.refresh_token_family_expires_at(
            client, user, family_created_at, scope
        )


async def generate(
    request: GenerateTokenRequest[Client, User],
    *,
    allow_refresh_token: bool = False,
    clock: ManualClock | None = None,
    token_policy: Any = None,
    token_generator: Any = None,
) -> Token[Client, User]:
    clock = clock or ManualClock()
    return await generate_token(
        allow_refresh_token=allow_refresh_token,
        clock=clock,
        token_policy=token_policy or DecidingPolicy(clock=clock),
        token_generator=token_generator or opaque_token_generator(),
        request=request,
    )


def post(headers: dict[str, str] | None = None) -> Request:
    return Request(
        method="POST",
        url="http://localhost/token",
        headers=tuple((name.lower(), value) for name, value in (headers or {}).items()),
    )


def form_of(request: Request) -> Form:
    return Form.decode(request.body.decode("utf-8"))


class TestParseScope:
    @pytest.mark.parametrize("text", [None, ""])
    def test_answers_none_for_an_absent_or_empty_scope(self, text: str | None) -> None:
        assert parse_scope(text) is None

    def test_parses_a_valid_scope(self) -> None:
        scope = parse_scope("read write")
        assert str(scope) == "read write"

    def test_refuses_a_scope_that_is_not_rfc_6749_syntax(self) -> None:
        with pytest.raises(InvalidScopeError, match=r": invalid scope$"):
            parse_scope('read "write"')


class TestAcceptScope:
    async def test_grants_the_narrowed_scope_a_grant_decision_names(self) -> None:
        accepted = Scope("read")
        result = await accept_scope(
            TEST_CLIENT, TEST_USER, Scope("read write"), DecidingPolicy(GrantScope(accepted))
        )
        assert result is accepted

    async def test_grants_the_requested_scope_as_is_on_accept(self) -> None:
        requested = Scope("read write")
        result = await accept_scope(
            TEST_CLIENT, TEST_USER, requested, DecidingPolicy(AcceptScope())
        )
        assert result is requested

    async def test_answers_none_when_nothing_was_requested_or_granted(self) -> None:
        assert await accept_scope(TEST_CLIENT, TEST_USER, None, DecidingPolicy()) is None

    async def test_refuses_a_requested_scope_on_reject(self) -> None:
        with pytest.raises(InvalidScopeError, match=r": invalid scope$"):
            await accept_scope(
                TEST_CLIENT, TEST_USER, Scope("invalid"), DecidingPolicy(RejectScope())
            )

    async def test_requires_a_scope_on_reject_with_none_requested(self) -> None:
        with pytest.raises(InvalidScopeError, match=r": scope required$"):
            await accept_scope(TEST_CLIENT, TEST_USER, None, DecidingPolicy(RejectScope()))

    async def test_uses_the_policy_passed_per_call(self) -> None:
        result = await accept_scope(
            TEST_CLIENT, TEST_USER, Scope("read"), DecidingPolicy(GrantScope(Scope("alt")))
        )
        assert str(result) == "alt"


class TestExtractClientCredentials:
    def test_extracts_basic_credentials(self) -> None:
        credentials = extract_client_credentials(
            post(basic_auth_header("client-1", "secret")), Form()
        )
        assert credentials.client_id == "client-1"
        assert credentials.client_secret is not None
        assert credentials.client_secret.expose() == "secret"
        assert credentials.method == "client_secret_basic"

    def test_extracts_credentials_from_the_body(self) -> None:
        request = token_request({"client_id": "client-1", "client_secret": "secret"})
        credentials = extract_client_credentials(request, form_of(request))
        assert credentials.client_id == "client-1"
        assert credentials.client_secret is not None
        assert credentials.client_secret.expose() == "secret"
        assert credentials.method == "client_secret_post"

    def test_names_an_empty_secrets_method_none(self) -> None:
        basic = post(basic_auth_header("client-1", ""))
        body = token_request({"client_id": "client-1", "client_secret": ""})
        assert extract_client_credentials(basic, Form()).method == "none"
        assert extract_client_credentials(body, form_of(body)).method == "none"

    def test_extracts_a_lone_client_id_from_the_body(self) -> None:
        request = token_request({"client_id": "public-client"})
        credentials = extract_client_credentials(request, form_of(request))
        assert credentials.client_id == "public-client"
        assert credentials.client_secret is None
        assert credentials.method == "none"

    def test_requires_credentials(self) -> None:
        with pytest.raises(InvalidClientError, match=r": client authentication required$"):
            extract_client_credentials(post(), Form())

    def test_refuses_basic_together_with_body_credentials(self) -> None:
        request = token_request(
            {"client_id": "body-client", "client_secret": "body-secret"},
            basic_auth_header("header-client", "header-secret"),
        )
        with pytest.raises(InvalidRequestError, match=r": multiple client authentication methods$"):
            extract_client_credentials(request, form_of(request))


class TestAuthenticateRequestClient:
    async def test_returns_the_client_and_the_method_that_authenticated_it(self) -> None:
        clients = MockClientService()
        clients.add_client(TEST_CLIENT, "secret")
        authenticated = await authenticate_request_client(
            post(basic_auth_header("client-1", "secret")), Form(), clients
        )
        assert authenticated.client is TEST_CLIENT
        assert authenticated.method == "client_secret_basic"

    async def test_names_a_public_clients_method_none(self) -> None:
        clients = MockClientService()
        public = Client(id="public-client")
        clients.add_client(public)
        request = token_request({"client_id": "public-client"})
        authenticated = await authenticate_request_client(request, form_of(request), clients)
        assert isinstance(authenticated, AuthenticatedClient)
        assert authenticated.client is public
        assert authenticated.method == "none"

    @pytest.mark.parametrize(
        ("client_id", "secret"), [("unknown", "secret"), ("client-1", "wrong")]
    )
    async def test_refuses_an_unknown_client_or_wrong_secret(
        self, client_id: str, secret: str
    ) -> None:
        clients = MockClientService()
        clients.add_client(TEST_CLIENT, "secret")
        with pytest.raises(InvalidClientError, match=r": client authentication failed$"):
            await authenticate_request_client(
                post(basic_auth_header(client_id, secret)), Form(), clients
            )


class TestGenerateToken:
    async def test_generates_an_access_token(self) -> None:
        token = await generate(GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER))
        assert isinstance(token.access_token.expose(), str)
        assert token.client.id == TEST_CLIENT.id
        assert token.user is not None
        assert token.user.id == TEST_USER.id

    async def test_refuses_a_user_with_no_id_before_minting_anything(self) -> None:
        minted: list[object] = []

        class Recording:
            async def generate_access_token(self, request: object, /) -> str:
                minted.append(request)
                return "access"

            async def generate_refresh_token(self, request: object, /) -> str:
                minted.append(request)
                return "refresh"

        nameless = User(id=cast(str, None), username="nameless")
        with pytest.raises(
            ServerError, match=re.escape("the user has no id to state as its subject")
        ):
            await generate(
                GenerateTokenRequest(client=TEST_CLIENT, user=nameless),
                allow_refresh_token=True,
                token_generator=Recording(),
            )
        assert minted == []

    async def test_includes_the_scope(self) -> None:
        token = await generate(
            GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER, scope=Scope("read write"))
        )
        assert str(token.scope) == "read write"

    async def test_includes_the_expiry(self) -> None:
        clock = ManualClock()
        token = await generate(
            GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER), clock=clock
        )
        assert token.access_token_expires_at == clock.now() + timedelta(seconds=3600)

    async def test_includes_a_refresh_token_when_allowed(self) -> None:
        token = await generate(
            GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER), allow_refresh_token=True
        )
        assert isinstance(token, RefreshToken)
        assert isinstance(token.refresh_token.expose(), str)

    async def test_omits_the_refresh_token_when_not_allowed(self) -> None:
        token = await generate(GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER))
        assert not isinstance(token, RefreshToken)

    async def test_omits_the_user_when_none_is_given(self) -> None:
        token = await generate(GenerateTokenRequest(client=TEST_CLIENT))
        assert token.client.id == TEST_CLIENT.id
        assert token.user is None

    async def test_omits_the_refresh_token_without_a_user_even_when_allowed(self) -> None:
        token = await generate(GenerateTokenRequest(client=TEST_CLIENT), allow_refresh_token=True)
        assert not isinstance(token, RefreshToken)

    async def test_hands_the_generator_every_field_of_the_token_it_is_minting(self) -> None:
        clock = ManualClock()
        requests: list[AccessTokenRequest[Client, User]] = []

        class Recording:
            async def generate_access_token(
                self, request: AccessTokenRequest[Client, User], /
            ) -> str:
                requests.append(request)
                return "access"

            async def generate_refresh_token(
                self, request: RefreshTokenRequest[Client, User], /
            ) -> str:
                return "refresh"

        scope = Scope("read")
        family_expires_at = clock.now() + timedelta(seconds=60)
        context = AuthenticationContext(auth_time=1767225600, amr=("pwd",))
        extensions = AccessTokenExtensions(
            actor=ActorClaim(sub="agent", client_id="agent"),
            confirmation=TokenConfirmation(jkt="thumbprint"),
        )
        token = await generate(
            GenerateTokenRequest(
                client=TEST_CLIENT,
                user=TEST_USER,
                scope=scope,
                authentication_context=context,
                family_expires_at=family_expires_at,
                resource="https://api.example.com",
                extensions=extensions,
            ),
            clock=clock,
            token_generator=Recording(),
        )
        assert len(requests) == 1
        request = requests[0]
        assert request.client is TEST_CLIENT
        assert request.user is TEST_USER
        assert request.scope is scope
        assert request.authentication_context is context
        assert request.expires_at == family_expires_at
        assert request.resource == "https://api.example.com"
        assert request.extensions is extensions
        assert token.access_token_expires_at == family_expires_at

    async def test_uses_the_generator_passed_per_call(self) -> None:
        class Sentinel:
            async def generate_access_token(self, request: object, /) -> str:
                return "sentinel-access-token"

            async def generate_refresh_token(self, request: object, /) -> str:
                return "sentinel-refresh"

        token = await generate(
            GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER), token_generator=Sentinel()
        )
        assert token.access_token.expose() == "sentinel-access-token"


def legacy(value: object) -> Any:
    async def exchange() -> CodeExchange[str]:
        return cast(CodeExchange[str], value)

    return exchange


def failing(error: Exception) -> Any:
    async def exchange() -> CodeExchange[str]:
        raise error

    return exchange


class TestSettleCodeExchange:
    async def test_returns_each_outcome_the_store_resolves(self) -> None:
        outcomes: list[CodeExchange[str]] = [
            CodeExchanged("saved"),
            CodeClaimed(),
            CodeRefused(InvalidGrantError("code conflicts")),
        ]
        for outcome in outcomes:
            assert await settle_code_exchange(legacy(outcome)) is outcome

    async def test_reads_a_raised_oauth2_error_below_500_as_refused(self) -> None:
        error = InvalidGrantError("code conflicts")
        settled = await settle_code_exchange(failing(error))
        assert isinstance(settled, CodeRefused)
        assert settled.error is error

    async def test_reraises_an_oauth2_error_of_500_or_more(self) -> None:
        error = TemporarilyUnavailableError("store unavailable")
        with pytest.raises(TemporarilyUnavailableError) as caught:
            await settle_code_exchange(failing(error))
        assert caught.value is error

    async def test_raises_a_refused_error_of_500_or_more(self) -> None:
        error = ServerError("store failed")
        with pytest.raises(ServerError) as caught:
            await settle_code_exchange(legacy(CodeRefused(error)))
        assert caught.value is error

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(None, id="none, as an old already-claimed answer"),
            pytest.param({"access_token": "a"}, id="a bare token"),
            pytest.param(CodeExchanged(cast(str, None)), id="exchanged without a token"),
            pytest.param(CodeRefused(cast(Any, None)), id="refused without an error"),
            pytest.param(
                CodeRefused(cast(Any, RuntimeError("x"))), id="refused with a plain error"
            ),
            pytest.param(object(), id="an unknown kind"),
        ],
    )
    async def test_refuses_a_store_that_resolves_something_else(self, value: object) -> None:
        with pytest.raises(ServerError, match="did not resolve a CodeExchange"):
            await settle_code_exchange(legacy(value))
