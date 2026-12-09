"""Ported from ``typescript/src/server/grants/authorization-code.test.ts``."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, cast

import pytest

from udibo.oauth2 import AuthorizationCode, Client, RefreshToken, Scope, Secret, Token, User
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.errors import (
    InvalidClientError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidTargetError,
    ServerError,
)
from udibo.oauth2.http import Request
from udibo.oauth2.models import TokenConfirmation
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge
from udibo.oauth2.server import (
    AuthenticatedClient,
    AuthorizationCodeGrant,
    AuthorizationServerServices,
    CodeReuseEvent,
    RefreshTokenGrant,
    TokenRequest,
    TokenRequestBinding,
)
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.services import CodeRefused
from udibo.oauth2.testing import MemoryAuthorizationCodeService

from ._server_fixtures import (
    PassThrough,
    TestServices,
    basic_auth_header,
    create_test_services,
    exchange_token,
    presented_method,
    token_request,
)

TEST_USER = User(id="user-1", username="testuser")
TEST_CLIENT = Client(id="client-1")
PUBLIC_CLIENT = Client(id="public-client")

# Python's analogue of the TS names inherited from Object.prototype.
INHERITED_MEMBER_NAMES = ("__class__", "__init__", "__dict__", "keys", "get", "items", "__len__")

LIFETIME = timedelta(seconds=300)


@dataclass
class GrantSetup:
    grant: AuthorizationCodeGrant[Client, User]
    test: TestServices

    @property
    def services(self) -> AuthorizationServerServices[Client, User]:
        return self.test.services()

    async def save_code(self, code: str, client: Client = TEST_CLIENT, **fields: Any) -> None:
        fields.setdefault("expires_at", self.test.clock.now() + LIFETIME)
        await self.test.authorization_code_service.save(
            AuthorizationCode(code=Secret(code), client=client, user=TEST_USER, **fields)
        )

    async def exchange(self, fields: Mapping[str, str], client: Client = TEST_CLIENT) -> Any:
        request = token_request({"grant_type": "authorization_code", **fields})
        return await exchange_token(self.grant, self.services, request, client)


async def create_test_grant(**options: Any) -> GrantSetup:
    test = create_test_services()
    await test.user_service.add(TEST_USER, "password")
    await test.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
    await test.client_service.add(PUBLIC_CLIENT, None, TEST_USER.id)
    options.setdefault("require_pkce", False)
    grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
        clock=test.clock, **options
    )
    return GrantSetup(grant, test)


def code_for(clock_setup: GrantSetup, **fields: Any) -> AuthorizationCode[Client, User]:
    return AuthorizationCode(
        code=Secret("test-code"),
        expires_at=clock_setup.test.clock.now() + LIFETIME,
        client=TEST_CLIENT,
        user=TEST_USER,
        **fields,
    )


def parts(request: Request) -> TokenRequest:
    return TokenRequest(request=request, body=Form.decode(request.body.decode("utf-8")))


def bare_post(headers: dict[str, str]) -> Request:
    return Request(
        method="POST",
        url="http://localhost/token",
        headers=tuple((name.lower(), value) for name, value in headers.items()),
    )


class TestConstructor:
    async def test_grant_type_is_authorization_code(self) -> None:
        setup = await create_test_grant()
        assert setup.grant.grant_type == "authorization_code"

    async def test_uses_the_default_challenge_methods(self) -> None:
        setup = await create_test_grant()
        assert callable(setup.grant.challenge_methods["S256"])

    def test_takes_custom_challenge_methods(self) -> None:
        def custom(_verifier: str) -> str:
            return "custom-challenge"

        grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
            challenge_methods={"custom": custom}
        )
        assert grant.challenge_methods["custom"] is custom

    def test_requires_pkce_by_default(self) -> None:
        grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant()
        assert grant.require_pkce is True


class TestGetClient:
    async def test_returns_the_client_by_id(self) -> None:
        setup = await create_test_grant()
        client = await setup.grant.get_client("client-1", setup.test.client_service)
        assert client.id == "client-1"

    async def test_refuses_an_unknown_client(self) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidClientError, match=r": client not found$"):
            await setup.grant.get_client("unknown", setup.test.client_service)


class TestChallengeMethods:
    async def test_answers_s256_by_default_and_by_name(self) -> None:
        setup = await create_test_grant()
        assert callable(setup.grant.get_challenge_method())
        assert callable(setup.grant.get_challenge_method("S256"))

    async def test_answers_none_for_an_unknown_method(self) -> None:
        setup = await create_test_grant()
        assert setup.grant.get_challenge_method("unknown") is None

    async def test_answers_none_for_a_name_the_mapping_type_defines(self) -> None:
        setup = await create_test_grant()
        for name in INHERITED_MEMBER_NAMES:
            assert setup.grant.get_challenge_method(name) is None, name

    async def test_answers_a_method_the_consumer_added(self) -> None:
        def custom(verifier: str) -> str:
            return f"custom:{verifier}"

        setup = await create_test_grant(challenge_methods={"custom": custom})
        assert setup.grant.get_challenge_method("custom") is custom

    async def test_validates_s256_and_the_default(self) -> None:
        setup = await create_test_grant()
        assert setup.grant.validate_challenge_method("S256") is True
        assert setup.grant.validate_challenge_method(None) is True

    async def test_refuses_plain_and_names_the_mapping_type_defines(self) -> None:
        setup = await create_test_grant()
        assert setup.grant.validate_challenge_method("plain") is False
        for name in INHERITED_MEMBER_NAMES:
            assert setup.grant.validate_challenge_method(name) is False, name


class TestVerifyCode:
    async def test_verifies_a_valid_verifier(self) -> None:
        setup = await create_test_grant()
        verifier = generate_code_verifier()
        code = code_for(setup, challenge=s256_challenge(verifier), challenge_method="S256")
        assert await setup.grant.verify_code(code, verifier) is True

    async def test_refuses_a_wrong_verifier(self) -> None:
        setup = await create_test_grant()
        code = code_for(
            setup, challenge=s256_challenge(generate_code_verifier()), challenge_method="S256"
        )
        assert await setup.grant.verify_code(code, "wrong-verifier") is False

    async def test_answers_false_for_a_code_without_a_challenge(self) -> None:
        setup = await create_test_grant()
        assert await setup.grant.verify_code(code_for(setup), "any-verifier") is False

    async def test_raises_server_error_for_an_unimplemented_method(self) -> None:
        setup = await create_test_grant(challenge_methods={})
        code = code_for(setup, challenge="some-challenge", challenge_method="unknown")
        with pytest.raises(ServerError, match="code_challenge_method not implemented"):
            await setup.grant.verify_code(code, "verifier")

    async def test_verifies_nothing_against_a_name_the_mapping_type_defines(self) -> None:
        setup = await create_test_grant()
        for name in INHERITED_MEMBER_NAMES:
            code = code_for(setup, challenge="[object Undefined]", challenge_method=name)
            with pytest.raises(ServerError, match="code_challenge_method not implemented"):
                await setup.grant.verify_code(code, generate_code_verifier())


class TestGenerateAuthorizationCode:
    async def test_generates_a_basic_code(self) -> None:
        setup = await create_test_grant()
        code = await setup.grant.generate_authorization_code(
            setup.services, client=TEST_CLIENT, user=TEST_USER
        )
        assert isinstance(code.code.expose(), str)
        assert code.client.id == TEST_CLIENT.id
        assert code.user.id == TEST_USER.id

    async def test_includes_the_scope(self) -> None:
        setup = await create_test_grant()
        code = await setup.grant.generate_authorization_code(
            setup.services, client=TEST_CLIENT, user=TEST_USER, scope=Scope("read write")
        )
        assert str(code.scope) == "read write"

    async def test_includes_the_redirect_uri(self) -> None:
        setup = await create_test_grant()
        code = await setup.grant.generate_authorization_code(
            setup.services,
            client=TEST_CLIENT,
            user=TEST_USER,
            redirect_uri="https://example.com/callback",
        )
        assert code.redirect_uri == "https://example.com/callback"

    async def test_includes_the_pkce_challenge(self) -> None:
        setup = await create_test_grant()
        code = await setup.grant.generate_authorization_code(
            setup.services,
            client=TEST_CLIENT,
            user=TEST_USER,
            challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            challenge_method="S256",
        )
        assert code.challenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        assert code.challenge_method == "S256"

    async def test_saves_the_code(self) -> None:
        setup = await create_test_grant()
        code = await setup.grant.generate_authorization_code(
            setup.services, client=TEST_CLIENT, user=TEST_USER
        )
        saved = await setup.test.authorization_code_service.get(code.code.expose())
        assert saved is not None
        assert saved.client.id == code.client.id


class TestAuthenticateClient:
    async def authenticate(
        self, setup: GrantSetup, request: Request
    ) -> AuthenticatedClient[Client]:
        return await setup.grant.authenticate_client(parts(request), setup.services)

    async def test_refuses_a_request_with_no_client_credentials(self) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidClientError, match=r": client authentication required$"):
            await self.authenticate(setup, token_request({}))

    async def test_refuses_a_malformed_basic_header_beside_a_body_client(self) -> None:
        setup = await create_test_grant()
        request = token_request({"client_id": "body-client"}, {"authorization": "Basic invalid!!!"})
        with pytest.raises(InvalidClientError, match=r": unsupported authorization header$"):
            await self.authenticate(setup, request)

    async def test_authenticates_a_client_with_its_secret(self) -> None:
        setup = await create_test_grant()
        authenticated = await self.authenticate(
            setup, bare_post(basic_auth_header("client-1", "secret"))
        )
        assert authenticated.client.id == "client-1"

    async def test_finds_a_public_client_for_pkce_without_a_secret(self) -> None:
        setup = await create_test_grant()
        authenticated = await self.authenticate(
            setup, token_request({"client_id": "public-client", "code_verifier": "test-verifier"})
        )
        assert authenticated.client.id == "public-client"
        assert authenticated.method == "none"

    async def test_refuses_a_public_client_that_attaches_a_secret(self) -> None:
        setup = await create_test_grant()
        request = token_request(
            {
                "client_id": "public-client",
                "client_secret": "never-issued",
                "code_verifier": "test-verifier",
            }
        )
        with pytest.raises(InvalidClientError, match=r": client authentication failed$"):
            await self.authenticate(setup, request)

    async def test_refuses_an_unknown_pkce_client(self) -> None:
        setup = await create_test_grant()
        request = token_request({"client_id": "unknown", "code_verifier": "test-verifier"})
        with pytest.raises(InvalidClientError, match=r": client authentication failed$"):
            await self.authenticate(setup, request)

    async def test_supports_the_explicit_pkce_only_opt_out(self) -> None:
        setup = await create_test_grant(require_client_authentication=False)
        authenticated = await self.authenticate(
            setup, token_request({"client_id": "client-1", "code_verifier": "test-verifier"})
        )
        assert authenticated.client.id == "client-1"

    async def test_authenticates_normally_on_an_empty_verifier_under_the_opt_out(self) -> None:
        setup = await create_test_grant(require_client_authentication=False)
        request = token_request({"client_id": "client-1", "code_verifier": ""})
        with pytest.raises(InvalidClientError, match=r": client authentication failed$"):
            await self.authenticate(setup, request)

    async def test_requires_confidential_authentication_alongside_pkce_by_default(self) -> None:
        setup = await create_test_grant()
        request = token_request({"client_id": "client-1", "code_verifier": "test-verifier"})
        with pytest.raises(InvalidClientError, match=r": client authentication failed$"):
            await self.authenticate(setup, request)

    async def test_authenticates_a_confidential_client_sending_its_secret_and_a_verifier(
        self,
    ) -> None:
        setup = await create_test_grant(require_client_authentication=True)
        authenticated = await self.authenticate(
            setup,
            token_request(
                {"code_verifier": "test-verifier"}, basic_auth_header("client-1", "secret")
            ),
        )
        assert authenticated.client.id == "client-1"

    async def test_accepts_a_public_client_sending_a_verifier_when_authentication_is_required(
        self,
    ) -> None:
        setup = await create_test_grant(require_client_authentication=True)
        authenticated = await self.authenticate(
            setup, token_request({"client_id": "public-client", "code_verifier": "test-verifier"})
        )
        assert authenticated.client.id == "public-client"


class TestToken:
    async def test_requires_the_code(self) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidRequestError, match=r": code parameter required$"):
            await setup.exchange({})

    async def test_refuses_an_unknown_code(self) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidGrantError, match=r": invalid code$"):
            await setup.exchange({"code": "non-existent"})

    async def test_refuses_an_expired_code(self) -> None:
        setup = await create_test_grant()
        await setup.save_code(
            "expired-code", expires_at=setup.test.clock.now() - timedelta(seconds=1)
        )
        with pytest.raises(InvalidGrantError, match=r": invalid code$"):
            await setup.exchange({"code": "expired-code"})

    async def test_refuses_a_code_at_the_instant_it_expires(self) -> None:
        """spec/expiry.yaml."""
        setup = await create_test_grant()
        await setup.save_code("boundary-code", expires_at=setup.test.clock.now())
        with pytest.raises(InvalidGrantError, match=r": invalid code$"):
            await setup.exchange({"code": "boundary-code"})

    async def test_refuses_a_code_issued_to_another_client(self) -> None:
        setup = await create_test_grant()
        other = Client(id="other-client")
        await setup.test.client_service.add(other)
        await setup.save_code("test-code", other)
        with pytest.raises(InvalidGrantError, match=r": code was issued to another client$"):
            await setup.exchange({"code": "test-code"})

    async def test_exchanges_a_valid_code(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("valid-code")
        token = await setup.exchange({"code": "valid-code"})
        assert isinstance(token.access_token.expose(), str)
        assert token.client.id == TEST_CLIENT.id
        assert token.user.id == TEST_USER.id

    async def test_binds_the_token_to_the_requests_dpop_key(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("bound-code")
        request = token_request({"grant_type": "authorization_code", "code": "bound-code"})
        token = await setup.grant.token(
            parts(request),
            setup.services,
            AuthenticatedClient(client=TEST_CLIENT, method="client_secret_basic"),
            TokenRequestBinding(confirmation=TokenConfirmation(jkt="proof-key")),
        )
        assert token.confirmation == TokenConfirmation(jkt="proof-key")
        saved = await setup.test.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.confirmation == TokenConfirmation(jkt="proof-key")

    async def test_keeps_the_codes_scope(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("scoped-code", scope=Scope("read write"))
        token = await setup.exchange({"code": "scoped-code"})
        assert str(token.scope) == "read write"

    async def test_verifies_the_pkce_verifier(self) -> None:
        setup = await create_test_grant()
        verifier = generate_code_verifier()
        await setup.save_code(
            "pkce-code", PUBLIC_CLIENT, challenge=s256_challenge(verifier), challenge_method="S256"
        )
        token = await setup.exchange(
            {"code": "pkce-code", "code_verifier": verifier}, PUBLIC_CLIENT
        )
        assert isinstance(token.access_token.expose(), str)

    async def test_refuses_a_verifier_that_is_not_rfc_7636_syntax(self) -> None:
        setup = await create_test_grant()
        await setup.save_code(
            "pkce-format-code",
            PUBLIC_CLIENT,
            challenge=s256_challenge(generate_code_verifier()),
            challenge_method="S256",
        )
        with pytest.raises(InvalidRequestError, match="code_verifier must be 43-128 characters"):
            await setup.exchange(
                {"code": "pkce-format-code", "code_verifier": "wrong-verifier"}, PUBLIC_CLIENT
            )

    async def test_refuses_a_verifier_that_does_not_match(self) -> None:
        setup = await create_test_grant()
        await setup.save_code(
            "pkce-mismatch-code",
            PUBLIC_CLIENT,
            challenge=s256_challenge(generate_code_verifier()),
            challenge_method="S256",
        )
        with pytest.raises(InvalidGrantError, match=r": code_verifier verification failed$"):
            await setup.exchange(
                {"code": "pkce-mismatch-code", "code_verifier": "a" * 43}, PUBLIC_CLIENT
            )

    async def test_requires_the_verifier_for_a_code_with_a_challenge(self) -> None:
        setup = await create_test_grant()
        await setup.save_code(
            "pkce-missing-verifier-code",
            challenge=s256_challenge(generate_code_verifier()),
            challenge_method="S256",
        )
        with pytest.raises(InvalidRequestError, match=r": code_verifier required$"):
            await setup.exchange({"code": "pkce-missing-verifier-code"})

    async def test_requires_pkce_by_default(self) -> None:
        """OAuth 2.1."""
        setup = await create_test_grant()
        setup.grant = AuthorizationCodeGrant(clock=setup.test.clock)
        await setup.save_code("no-pkce-code")
        with pytest.raises(InvalidRequestError, match=r": PKCE is required for this grant$"):
            await setup.exchange({"code": "no-pkce-code"})

    async def test_refuses_a_verifierless_code_without_a_challenge_when_pkce_is_required(
        self,
    ) -> None:
        setup = await create_test_grant(require_pkce=True)
        await setup.save_code("challenge-less-code")
        with pytest.raises(InvalidRequestError, match=r": PKCE is required for this grant$"):
            await setup.exchange({"code": "challenge-less-code"})

    async def test_refuses_a_verifierless_code_with_a_challenge_when_pkce_is_required(
        self,
    ) -> None:
        setup = await create_test_grant(require_pkce=True)
        await setup.save_code(
            "required-pkce-code",
            challenge=s256_challenge(generate_code_verifier()),
            challenge_method="S256",
        )
        with pytest.raises(InvalidRequestError, match=r": code_verifier required$"):
            await setup.exchange({"code": "required-pkce-code"})

    async def test_issues_a_token_when_pkce_is_required_and_the_verifier_matches(self) -> None:
        setup = await create_test_grant(require_pkce=True)
        verifier = generate_code_verifier()
        await setup.save_code(
            "required-pkce-ok-code", challenge=s256_challenge(verifier), challenge_method="S256"
        )
        token = await setup.exchange({"code": "required-pkce-ok-code", "code_verifier": verifier})
        assert token.client.id == TEST_CLIENT.id

    async def test_requires_the_redirect_uri_the_code_has(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("redirect-code", redirect_uri="https://example.com/callback")
        with pytest.raises(InvalidGrantError, match=r": redirect_uri parameter required$"):
            await setup.exchange({"code": "redirect-code"})

    async def test_refuses_a_different_redirect_uri(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("redirect-code", redirect_uri="https://example.com/callback")
        with pytest.raises(InvalidGrantError, match=r": incorrect redirect_uri$"):
            await setup.exchange(
                {"code": "redirect-code", "redirect_uri": "https://different.com/callback"}
            )

    async def test_refuses_a_redirect_uri_when_the_code_has_none(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("no-redirect-code")
        with pytest.raises(InvalidGrantError, match=r": did not expect redirect_uri parameter$"):
            await setup.exchange(
                {"code": "no-redirect-code", "redirect_uri": "https://example.com/callback"}
            )

    async def test_accepts_the_matching_redirect_uri(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("redirect-code", redirect_uri="https://example.com/callback")
        token = await setup.exchange(
            {"code": "redirect-code", "redirect_uri": "https://example.com/callback"}
        )
        assert isinstance(token.access_token.expose(), str)

    async def test_spends_the_code(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("single-use-code")
        await setup.exchange({"code": "single-use-code"})
        assert await setup.test.authorization_code_service.get("single-use-code") is None

    async def test_saves_the_new_token(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("save-code")
        token = await setup.exchange({"code": "save-code"})
        saved = await setup.test.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.access_token.expose() == token.access_token.expose()

    async def test_includes_a_refresh_token_by_default(self) -> None:
        setup = await create_test_grant()
        await setup.save_code("refresh-code")
        token = await setup.exchange({"code": "refresh-code"})
        assert isinstance(token, RefreshToken)
        assert isinstance(token.refresh_token.expose(), str)

    async def test_omits_the_refresh_token_when_not_allowed(self) -> None:
        setup = await create_test_grant(allow_refresh_token=False)
        await setup.save_code("no-refresh-code")
        token = await setup.exchange({"code": "no-refresh-code"})
        assert not isinstance(token, RefreshToken)

    async def test_revokes_the_codes_tokens_when_it_is_replayed(self) -> None:
        """RFC 6819."""
        setup = await create_test_grant()
        await setup.save_code("reused-code")
        token = await setup.exchange({"code": "reused-code"})
        assert token.code.expose() == "reused-code"
        assert await setup.test.token_service.get_token(token.access_token.expose()) is not None
        replay = token_request(
            {"grant_type": "authorization_code", "code": "reused-code"},
            basic_auth_header(TEST_CLIENT.id, "secret"),
        )
        with pytest.raises(InvalidGrantError, match=r": code already used$"):
            await exchange_token(setup.grant, setup.services, replay, TEST_CLIENT)
        assert await setup.test.token_service.get_token(token.access_token.expose()) is None

    async def test_issues_no_token_for_a_code_whose_method_the_mapping_type_defines(self) -> None:
        setup = await create_test_grant()
        await setup.save_code(
            "prototype-method-code",
            PUBLIC_CLIENT,
            challenge="[object Undefined]",
            challenge_method="__class__",
        )
        with pytest.raises(ServerError, match="code_challenge_method not implemented"):
            await setup.exchange(
                {"code": "prototype-method-code", "code_verifier": generate_code_verifier()},
                PUBLIC_CLIENT,
            )

    async def test_exchanges_a_code_verified_by_a_consumer_challenge_method(self) -> None:
        def custom(verifier: str) -> str:
            return f"custom:{verifier}"

        setup = await create_test_grant(challenge_methods={"custom": custom})
        verifier = generate_code_verifier()
        await setup.save_code(
            "custom-method-code",
            PUBLIC_CLIENT,
            challenge=f"custom:{verifier}",
            challenge_method="custom",
        )
        token = await setup.exchange(
            {"code": "custom-method-code", "code_verifier": verifier}, PUBLIC_CLIENT
        )
        assert isinstance(token.access_token.expose(), str)

    async def test_issues_a_token_to_only_one_of_two_concurrent_exchanges(self) -> None:
        setup = await create_test_grant()
        test = setup.test
        racing = RacingAuthorizationCodeService(
            client_service=test.client_service, user_service=test.user_service, clock=test.clock
        )
        test.authorization_code_service = racing
        test.token_service = type(test.token_service)(
            client_service=test.client_service,
            user_service=test.user_service,
            authorization_code_service=racing,
            clock=test.clock,
        )
        await setup.save_code("raced-code")
        results = await asyncio.gather(
            setup.exchange({"code": "raced-code"}),
            setup.exchange({"code": "raced-code"}),
            return_exceptions=True,
        )
        refused = [result for result in results if isinstance(result, BaseException)]
        assert len(refused) == 1
        assert isinstance(refused[0], InvalidGrantError)


class RacingAuthorizationCodeService(MemoryAuthorizationCodeService[Client, User]):
    """Holds each revoke until two reads have happened."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.both_read = asyncio.Event()
        self.reads = 0

    async def get(self, code: str, /) -> AuthorizationCode[Client, User] | None:
        found = await super().get(code)
        self.reads += 1
        if self.reads >= 2:
            self.both_read.set()
        return found

    async def revoke(self, code: str, /) -> bool:
        await self.both_read.wait()
        return await super().revoke(code)


# Code replay ---------------------------------------------------------------

OTHER_CLIENT_SECRET = "other-secret"
OTHER_CLIENT = Client(id="other-client")
PUBLIC_APP = Client(id="public-app")
OTHER_PUBLIC_APP = Client(id="other-public-app")
SECRETS = {TEST_CLIENT.id: "secret", OTHER_CLIENT.id: OTHER_CLIENT_SECRET}


@dataclass
class ReplaySetup:
    grant: AuthorizationCodeGrant[Client, User]
    test: TestServices
    reuse_events: list[CodeReuseEvent[Client]] = field(default_factory=list[CodeReuseEvent[Client]])
    services_override: AuthorizationServerServices[Client, User] | None = None

    @property
    def services(self) -> AuthorizationServerServices[Client, User]:
        return self.services_override or self.test.services()

    def record(self, event: CodeReuseEvent[Client]) -> None:
        self.reuse_events.append(event)

    async def exchange(
        self,
        client: Client = TEST_CLIENT,
        fields: Mapping[str, str] | None = None,
        *,
        grant: AuthorizationCodeGrant[Client, User] | None = None,
        services: AuthorizationServerServices[Client, User] | None = None,
    ) -> RefreshToken[Client, User]:
        secret = SECRETS.get(client.id)
        request = token_request(
            {
                "grant_type": "authorization_code",
                "code": "replayed-code",
                "redirect_uri": "https://app.example/callback",
                **(fields or {}),
            },
            basic_auth_header(client.id, secret) if secret else {},
        )
        return cast(
            RefreshToken[Client, User],
            await exchange_token(grant or self.grant, services or self.services, request, client),
        )

    async def is_live(self, token: RefreshToken[Client, User]) -> bool:
        tokens = self.test.token_service
        return (
            await tokens.get_token(token.access_token.expose()) is not None
            or await tokens.get_refresh_token(token.refresh_token.expose()) is not None
        )

    async def issue_public_code(self, verifier: str | None = None) -> RefreshToken[Client, User]:
        challenge: dict[str, Any] = (
            {"challenge": s256_challenge(verifier), "challenge_method": "S256"} if verifier else {}
        )
        await self.test.authorization_code_service.save(
            AuthorizationCode(
                code=Secret("public-code"),
                expires_at=self.test.clock.now() + LIFETIME,
                client=PUBLIC_APP,
                user=TEST_USER,
                **challenge,
            )
        )
        fields = {"grant_type": "authorization_code", "code": "public-code"}
        if verifier:
            fields["code_verifier"] = verifier
        return cast(
            RefreshToken[Client, User],
            await exchange_token(self.grant, self.services, token_request(fields), PUBLIC_APP),
        )

    async def replay_public_code(self, fields: Mapping[str, str] | None = None) -> object:
        request = token_request(
            {
                "grant_type": "authorization_code",
                "code": "public-code",
                "client_id": PUBLIC_APP.id,
                **(fields or {}),
            }
        )
        return await exchange_token(self.grant, self.services, request, PUBLIC_APP)


async def create_replay_grant(
    on_code_reuse: Callable[[CodeReuseEvent[Client]], None] | None = None,
) -> ReplaySetup:
    test = create_test_services()
    await test.user_service.add(TEST_USER, "password")
    await test.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
    await test.client_service.add(OTHER_CLIENT, OTHER_CLIENT_SECRET)
    await test.client_service.add(PUBLIC_APP, None, TEST_USER.id)
    await test.client_service.add(OTHER_PUBLIC_APP, None, TEST_USER.id)
    setup = ReplaySetup(cast(Any, None), test)
    setup.grant = AuthorizationCodeGrant(
        require_pkce=False, on_code_reuse=on_code_reuse or setup.record, clock=test.clock
    )
    await test.authorization_code_service.save(
        AuthorizationCode(
            code=Secret("replayed-code"),
            expires_at=test.clock.now() + LIFETIME,
            client=TEST_CLIENT,
            user=TEST_USER,
            redirect_uri="https://app.example/callback",
        )
    )
    return setup


class TestCodeReplay:
    async def test_revokes_nothing_when_another_client_replays_the_code(self) -> None:
        setup = await create_replay_grant()
        issued = await setup.exchange()
        with pytest.raises(InvalidGrantError):
            await setup.exchange(OTHER_CLIENT)
        # A client that could never have redeemed the code must not be able
        # to end the session it started.
        assert await setup.is_live(issued) is True
        assert setup.reuse_events == []

    async def test_revokes_and_reports_once_when_its_own_client_replays_it(self) -> None:
        setup = await create_replay_grant()
        issued = await setup.exchange()
        with pytest.raises(InvalidGrantError, match=r": code already used$"):
            await setup.exchange()
        assert await setup.is_live(issued) is False
        assert setup.reuse_events == [
            CodeReuseEvent(code_hash=sha256_hash("replayed-code"), client=TEST_CLIENT)
        ]

    async def test_ends_the_refresh_tokens_rotated_from_the_codes_token(self) -> None:
        setup = await create_replay_grant()
        refresh_grant: RefreshTokenGrant[Client, User] = RefreshTokenGrant(clock=setup.test.clock)
        issued = await setup.exchange()
        rotated = cast(
            RefreshToken[Client, User],
            await exchange_token(
                refresh_grant,
                setup.services,
                token_request(
                    {"grant_type": "refresh_token", "refresh_token": issued.refresh_token.expose()}
                ),
                TEST_CLIENT,
            ),
        )
        assert await setup.is_live(rotated) is True
        with pytest.raises(InvalidGrantError, match=r": code already used$"):
            await setup.exchange()
        # A replayed code ends the session it started, including the refresh
        # tokens rotated from it.
        assert await setup.is_live(rotated) is False

    async def test_still_revokes_on_its_own_replay_after_another_clients_revoked_nothing(
        self,
    ) -> None:
        setup = await create_replay_grant()
        issued = await setup.exchange()
        with pytest.raises(InvalidGrantError):
            await setup.exchange(OTHER_CLIENT)
        with pytest.raises(InvalidGrantError):
            await setup.exchange()
        assert await setup.is_live(issued) is False
        assert len(setup.reuse_events) == 1

    async def test_keeps_invalid_grant_when_on_code_reuse_fails(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def failing(_event: CodeReuseEvent[Client]) -> None:
            raise RuntimeError("audit sink down")

        setup = await create_replay_grant(failing)
        issued = await setup.exchange()
        with (
            caplog.at_level(logging.ERROR, logger="udibo.oauth2.server"),
            pytest.raises(InvalidGrantError, match=r": code already used$") as caught,
        ):
            await setup.exchange()
        assert caught.value.status == 400
        assert await setup.is_live(issued) is False
        assert [record.message for record in caplog.records] == ["on_code_reuse hook failed"]

    async def test_leaves_no_live_token_from_a_replay_between_the_claim_and_the_save(
        self,
    ) -> None:
        setup = await create_replay_grant()
        reached = asyncio.Event()
        release = asyncio.Event()
        held = False

        async def hold_once() -> None:
            nonlocal held
            if held:
                return
            held = True
            reached.set()
            await release.wait()

        codes = setup.test.authorization_code_service
        tokens = setup.test.token_service

        async def revoke(code: str, /) -> bool:
            claimed = await codes.revoke(code)
            if claimed:
                await hold_once()
            return claimed

        async def exchange_code(*args: Any) -> Any:
            saved = await tokens.exchange_code(*args)
            if not isinstance(saved, CodeRefused) and hasattr(saved, "token"):
                await hold_once()
            return saved

        services = setup.test.services(
            authorization_code_service=PassThrough(codes, revoke=revoke),
            token_service=PassThrough(tokens, exchange_code=exchange_code),
        )
        first = asyncio.ensure_future(setup.exchange(services=services))
        reached_task = asyncio.ensure_future(reached.wait())
        done, _ = await asyncio.wait({first, reached_task}, return_when=asyncio.FIRST_COMPLETED)
        assert reached_task in done, "the first exchange never claimed the code"
        with pytest.raises(InvalidGrantError):
            await setup.exchange(services=services)
        release.set()
        issued = await first
        # A replay that lands between the first exchange's claim and its save
        # must still leave no live token issued from the code.
        assert await setup.is_live(issued) is False
        assert len(setup.reuse_events) == 1

    def holding_next_get(
        self, setup: ReplaySetup
    ) -> Callable[[], tuple[asyncio.Event, asyncio.Event]]:
        codes = setup.test.authorization_code_service
        pending: list[tuple[asyncio.Event, asyncio.Event]] = []

        async def get(code: str, /) -> AuthorizationCode[Client, User] | None:
            found = await codes.get(code)
            if pending:
                reached, release = pending.pop()
                reached.set()
                await release.wait()
            return found

        setup.services_override = setup.test.services(
            authorization_code_service=PassThrough(codes, get=get)
        )

        def hold_next_get() -> tuple[asyncio.Event, asyncio.Event]:
            hold = (asyncio.Event(), asyncio.Event())
            pending.append(hold)
            return hold

        return hold_next_get

    async def test_revokes_the_winners_tokens_when_a_failing_concurrent_presentation_loses(
        self,
    ) -> None:
        setup = await create_replay_grant()
        reached, release = self.holding_next_get(setup)()
        replay = asyncio.ensure_future(
            setup.exchange(fields={"redirect_uri": "https://app.example/elsewhere"})
        )
        await reached.wait()
        issued = await setup.exchange()
        release.set()
        with pytest.raises(InvalidGrantError, match=r": incorrect redirect_uri$"):
            await replay
        # A presentation that read the code before the winner claimed it is
        # still a second use, whichever check it then fails.
        assert await setup.is_live(issued) is False
        assert len(setup.reuse_events) == 1

    async def test_revokes_nothing_when_another_clients_failing_presentation_loses(
        self,
    ) -> None:
        setup = await create_replay_grant()
        reached, release = self.holding_next_get(setup)()
        foreign = asyncio.ensure_future(setup.exchange(OTHER_CLIENT))
        await reached.wait()
        issued = await setup.exchange()
        release.set()
        with pytest.raises(InvalidGrantError, match=r": code was issued to another client$"):
            await foreign
        # The replay check after a failed presentation must ask about the
        # client that presented the code, not the code's own client.
        assert await setup.is_live(issued) is True
        assert setup.reuse_events == []

    async def test_surfaces_the_failed_check_when_consuming_the_code_fails(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        setup = await create_replay_grant()

        async def revoke(_code: str, /) -> bool:
            raise RuntimeError("code store down")

        services = setup.test.services(
            authorization_code_service=PassThrough(
                setup.test.authorization_code_service, revoke=revoke
            )
        )
        with (
            caplog.at_level(logging.ERROR, logger="udibo.oauth2.server"),
            pytest.raises(InvalidGrantError, match=r": incorrect redirect_uri$"),
        ):
            await setup.exchange(
                fields={"redirect_uri": "https://app.example/elsewhere"}, services=services
            )
        assert len(caplog.records) == 1

    def store_answering(self, setup: ReplaySetup, answer: Callable[[], Any]) -> None:
        async def exchange_code(*_args: Any) -> Any:
            return await answer()

        setup.services_override = setup.test.services(
            token_service=PassThrough(setup.test.token_service, exchange_code=exchange_code)
        )

    async def test_consumes_the_code_when_the_store_raises_an_oauth2_refusal(self) -> None:
        setup = await create_replay_grant()

        async def refuse() -> Any:
            raise InvalidGrantError("refused by policy")

        self.store_answering(setup, refuse)
        with pytest.raises(InvalidGrantError, match="refused by policy"):
            await setup.exchange()
        assert await setup.test.authorization_code_service.get("replayed-code") is None

    async def test_consumes_the_code_and_answers_the_stores_refusal(self) -> None:
        setup = await create_replay_grant()

        async def refuse() -> Any:
            return CodeRefused(InvalidTargetError("resource not allowed"))

        self.store_answering(setup, refuse)
        with pytest.raises(InvalidTargetError, match="resource not allowed"):
            await setup.exchange()
        assert await setup.test.authorization_code_service.get("replayed-code") is None

    @pytest.mark.parametrize(
        "error",
        [ServerError("database unavailable"), RuntimeError("token store down")],
        ids=["server error", "other failure"],
    )
    async def test_leaves_the_code_claimable_when_the_store_fails(self, error: Exception) -> None:
        setup = await create_replay_grant()

        async def fail() -> Any:
            raise error

        self.store_answering(setup, fail)
        with pytest.raises(type(error)) as caught:
            await setup.exchange()
        assert caught.value is error
        # A store failure must not spend the user's code.
        assert await setup.test.authorization_code_service.get("replayed-code") is not None

    async def test_revokes_nothing_on_a_public_replay_without_a_verifier(self) -> None:
        setup = await create_replay_grant()
        issued = await setup.issue_public_code(generate_code_verifier())
        with pytest.raises(InvalidGrantError, match=r": invalid code$"):
            await setup.replay_public_code()
        # A public client is named by client_id alone, so a leaked spent code
        # without its verifier must not end the session it started.
        assert await setup.is_live(issued) is True
        assert setup.reuse_events == []

    @pytest.mark.parametrize(
        ("headers", "fields"),
        [
            (basic_auth_header(PUBLIC_APP.id, ""), {}),
            ({}, {"client_id": PUBLIC_APP.id, "client_secret": ""}),
        ],
        ids=["an empty Basic secret", "an empty client_secret"],
    )
    async def test_revokes_nothing_on_a_public_replay_with_an_empty_secret(
        self, headers: dict[str, str], fields: dict[str, str]
    ) -> None:
        setup = await create_replay_grant()
        issued = await setup.issue_public_code(generate_code_verifier())
        request = token_request(
            {"grant_type": "authorization_code", "code": "public-code", **fields}, headers
        )
        token_parts = parts(request)
        authenticated = await setup.grant.authenticate_client(token_parts, setup.services)
        with pytest.raises(InvalidGrantError):
            await setup.grant.token(
                token_parts,
                setup.services,
                AuthenticatedClient(
                    client=authenticated.client, method=presented_method(request, token_parts.body)
                ),
                None,
            )
        # An empty secret carries no credential, so it must not stand in for
        # the verifier.
        assert await setup.is_live(issued) is True
        assert setup.reuse_events == []

    async def test_revokes_nothing_when_another_public_client_presents_the_verifier(
        self,
    ) -> None:
        setup = await create_replay_grant()
        verifier = generate_code_verifier()
        issued = await setup.issue_public_code(verifier)
        request = token_request(
            {
                "grant_type": "authorization_code",
                "code": "public-code",
                "client_id": OTHER_PUBLIC_APP.id,
                "code_verifier": verifier,
            }
        )
        with pytest.raises(InvalidGrantError):
            await exchange_token(setup.grant, setup.services, request, OTHER_PUBLIC_APP)
        # A matching verifier does not lift the client check.
        assert await setup.is_live(issued) is True
        assert setup.reuse_events == []

    async def test_revokes_nothing_on_a_public_replay_with_another_verifier(self) -> None:
        setup = await create_replay_grant()
        issued = await setup.issue_public_code(generate_code_verifier())
        with pytest.raises(InvalidGrantError, match=r": invalid code$"):
            await setup.replay_public_code({"code_verifier": generate_code_verifier()})
        # Only the verifier that redeemed the code proves the replay comes
        # from the party that started the authorization.
        assert await setup.is_live(issued) is True
        assert setup.reuse_events == []

    async def test_revokes_and_reports_a_public_replay_with_the_redeeming_verifier(self) -> None:
        setup = await create_replay_grant()
        verifier = generate_code_verifier()
        issued = await setup.issue_public_code(verifier)
        with pytest.raises(InvalidGrantError):
            await setup.replay_public_code({"code_verifier": generate_code_verifier()})
        with pytest.raises(InvalidGrantError, match=r": code already used$"):
            await setup.replay_public_code({"code_verifier": verifier})
        assert await setup.is_live(issued) is False
        assert setup.reuse_events == [
            CodeReuseEvent(code_hash=sha256_hash("public-code"), client=PUBLIC_APP)
        ]

    async def test_revokes_nothing_on_a_public_replay_of_a_code_issued_without_pkce(
        self,
    ) -> None:
        setup = await create_replay_grant()
        issued = await setup.issue_public_code()
        with pytest.raises(InvalidGrantError):
            await setup.replay_public_code()
        with pytest.raises(InvalidGrantError):
            await setup.replay_public_code({"code_verifier": generate_code_verifier()})
        # A code issued without PKCE binds no verifier, and a public client
        # proves nothing else, so no replay of it can revoke.
        assert await setup.is_live(issued) is True
        assert setup.reuse_events == []

    async def test_gates_a_confidential_client_looked_up_by_id_on_its_verifier(self) -> None:
        setup = await create_replay_grant()
        grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
            require_client_authentication=False, on_code_reuse=setup.record, clock=setup.test.clock
        )
        verifier = generate_code_verifier()
        await setup.test.authorization_code_service.save(
            AuthorizationCode(
                code=Secret("lookup-code"),
                expires_at=setup.test.clock.now() + LIFETIME,
                client=TEST_CLIENT,
                user=TEST_USER,
                challenge=s256_challenge(verifier),
                challenge_method="S256",
            )
        )
        services = setup.services

        async def replay(code_verifier: str) -> Token[Client, User]:
            request = token_request(
                {
                    "grant_type": "authorization_code",
                    "code": "lookup-code",
                    "client_id": TEST_CLIENT.id,
                    "client_secret": "not-checked",
                    "code_verifier": code_verifier,
                }
            )
            token_parts = parts(request)
            client = await grant.authenticate_client(token_parts, services)
            assert client.method == "none"
            return await grant.token(token_parts, services, client, None)

        issued = cast(RefreshToken[Client, User], await replay(verifier))
        with pytest.raises(InvalidGrantError):
            await replay(generate_code_verifier())
        # A secret the grant never checked authenticates nothing.
        assert await setup.is_live(issued) is True
        with pytest.raises(InvalidGrantError):
            await replay(verifier)
        assert await setup.is_live(issued) is False
        assert len(setup.reuse_events) == 1

    async def test_revokes_on_an_authenticated_confidential_replay_without_a_verifier(
        self,
    ) -> None:
        setup = await create_replay_grant()
        verifier = generate_code_verifier()
        await setup.test.authorization_code_service.save(
            AuthorizationCode(
                code=Secret("confidential-pkce-code"),
                expires_at=setup.test.clock.now() + LIFETIME,
                client=TEST_CLIENT,
                user=TEST_USER,
                challenge=s256_challenge(verifier),
                challenge_method="S256",
            )
        )

        def request(fields: dict[str, str]) -> Request:
            return token_request(
                {"grant_type": "authorization_code", "code": "confidential-pkce-code", **fields},
                basic_auth_header(TEST_CLIENT.id, "secret"),
            )

        issued = cast(
            RefreshToken[Client, User],
            await exchange_token(
                setup.grant, setup.services, request({"code_verifier": verifier}), TEST_CLIENT
            ),
        )
        with pytest.raises(InvalidGrantError, match=r": code already used$"):
            await exchange_token(setup.grant, setup.services, request({}), TEST_CLIENT)
        # A client that authenticated with its secret proves it could have
        # redeemed the code, so the client check suffices.
        assert await setup.is_live(issued) is False
        assert len(setup.reuse_events) == 1

    async def test_revokes_the_winners_tokens_when_a_concurrent_exchange_loses(self) -> None:
        setup = await create_replay_grant()
        results = await asyncio.gather(setup.exchange(), setup.exchange(), return_exceptions=True)
        issued = [result for result in results if isinstance(result, RefreshToken)]
        refused = [result for result in results if isinstance(result, BaseException)]
        assert len(issued) == 1
        assert len(refused) == 1
        assert isinstance(refused[0], InvalidGrantError)
        # A code presented twice is a replay however close together the two
        # presentations land.
        assert await setup.is_live(issued[0]) is False
        assert len(setup.reuse_events) == 1

    async def test_consumes_the_code_when_an_exchange_fails_its_checks(self) -> None:
        setup = await create_replay_grant()
        with pytest.raises(InvalidGrantError, match=r": incorrect redirect_uri$"):
            await setup.exchange(fields={"redirect_uri": "https://app.example/elsewhere"})
        assert await setup.test.authorization_code_service.get("replayed-code") is None
        with pytest.raises(InvalidGrantError, match=r": invalid code$"):
            await setup.exchange()
        assert setup.reuse_events == []

    async def test_consumes_the_code_when_issuing_its_token_fails(self) -> None:
        setup = await create_replay_grant()

        class Down:
            async def generate_access_token(self, _request: object, /) -> str:
                raise RuntimeError("signer down")

            async def generate_refresh_token(self, _request: object, /) -> str:
                return "refresh"

        services = setup.test.services(token_generator=Down())
        with pytest.raises(RuntimeError, match="signer down"):
            await setup.exchange(services=services)
        assert await setup.test.authorization_code_service.get("replayed-code") is None
