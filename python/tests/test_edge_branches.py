"""Refusal and failure branches of the library, each failing closed."""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any

import pytest

from udibo.oauth2 import (
    Client,
    InvalidClientError,
    InvalidGrantError,
    Scope,
    ServerError,
    User,
    encode_basic_auth,
)
from udibo.oauth2._wsgi import absolute_url
from udibo.oauth2.asgi import MalformedRequestError
from udibo.oauth2.client._checks import decode_jwt_payload, is_private_network_host
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external import ExternalAuthError, ExternalAuthorizationUrlInput
from udibo.oauth2.identity.external._id_token_keys import ProviderKeySet
from udibo.oauth2.identity.external._shared import (
    MAX_PROVIDER_RESPONSE_BYTES,
    authorization_params,
    parse_provider_json,
    send_to_provider,
    with_query,
)
from udibo.oauth2.models import ActorClaim
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge
from udibo.oauth2.server import (
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    CombinedTokenReader,
    LocalAuthServerTransport,
    TokenRequest,
)
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.authorization_services import require_service
from udibo.oauth2.transport import HttpLimits

from ._server_fixtures import (
    ISSUER,
    PassThrough,
    create_test_services,
    exchange_token,
    form_request,
)

REDIRECT = "https://client.example.com/callback"
CLIENT = Client(id="app", grants=("authorization_code",), redirect_uris=(REDIRECT,))
ALICE = User(id="alice", username="alice")
SUPPORT = ActorClaim(sub="support-7", client_id="support-console")


class TestAbsoluteUrl:
    @pytest.mark.parametrize(
        ("scheme", "host", "target"),
        [
            ("ftp", "example.com", "/"),
            ("https", "exa mple.com", "/"),
            ("https", "example.com", "*"),
            ("https", "user@example.com", "/"),
            ("https", "example.com.", "/"),
            ("https", "example.com.:8443", "/"),
        ],
        ids=["scheme", "host", "target", "userinfo", "dotted host", "dotted host and port"],
    )
    def test_refuses_what_does_not_make_an_http_url(
        self, scheme: str, host: str, target: str
    ) -> None:
        with pytest.raises(MalformedRequestError):
            absolute_url(scheme, host, target)

    def test_joins_a_valid_request(self) -> None:
        assert absolute_url("https", "example.com:8443", "/a?b") == "https://example.com:8443/a?b"


class TestSmallHelpers:
    def test_require_service_refuses_a_missing_service(self) -> None:
        with pytest.raises(ServerError, match="token_store"):
            require_service(None, "token_store")

    def test_form_iterates_and_counts_its_pairs(self) -> None:
        form = Form.decode("a=1&b=2&a=3")
        assert list(form) == [("a", "1"), ("b", "2"), ("a", "3")]
        assert len(form) == 3
        assert "1" not in repr(form)

    def test_decode_jwt_payload_answers_none_for_a_non_string(self) -> None:
        assert decode_jwt_payload(42) is None

    @pytest.mark.parametrize("host", ["[::1]", "[fd00::1]", "[not-an-address]"])
    def test_treats_a_non_public_or_malformed_ipv6_host_as_private(self, host: str) -> None:
        assert is_private_network_host(host) is True

    def test_treats_a_public_ipv6_host_as_public(self) -> None:
        assert is_private_network_host("[2606:4700:4700::1111]") is False


class _Unused:
    async def get_token(self, _token: str, /) -> None:
        raise AssertionError("not routed here")


class _Recording:
    def __init__(self) -> None:
        self.seen: list[str] = []

    async def get_token(self, token: str, /) -> None:
        self.seen.append(token)


class TestCombinedTokenReader:
    @pytest.mark.parametrize("header", ["WyJhdCtqd3QiXQ", "bm90IGpzb24"], ids=["array", "not JSON"])
    async def test_sends_a_token_whose_header_is_not_a_json_object_to_introspection(
        self, header: str
    ) -> None:
        introspection = _Recording()
        reader: CombinedTokenReader[Client, User] = CombinedTokenReader(
            jwt=_Unused(), introspection=introspection
        )
        await reader.get_token(f"{header}.e30.sig")
        assert introspection.seen == [f"{header}.e30.sig"]


class _Answer:
    def __init__(self, response: Response) -> None:
        self.response = response

    async def send(self, _request: Request, _limits: HttpLimits, /) -> Response:
        return self.response


class TestProviderHelpers:
    async def test_refuses_a_response_over_the_cap_from_a_transport_that_ignores_it(self) -> None:
        transport = _Answer(Response(status=200, body=b"x" * (MAX_PROVIDER_RESPONSE_BYTES + 1)))
        with pytest.raises(ExternalAuthError, match="exceeded"):
            await send_to_provider(
                transport,
                Request(method="GET", url="https://provider.example/me"),
                provider="acme",
                source="the Acme profile endpoint",
            )

    def test_refuses_a_body_that_is_not_json(self) -> None:
        with pytest.raises(ExternalAuthError):
            parse_provider_json(
                Response(status=200, body=b"{not json"), provider="acme", source="the profile"
            )

    def test_with_query_refuses_a_relative_endpoint(self) -> None:
        with pytest.raises(ValueError, match="absolute"):
            with_query("/authorize", [("a", "b")])

    def test_authorization_params_carry_the_prompt(self) -> None:
        params = authorization_params(
            ExternalAuthorizationUrlInput(
                redirect_uri=REDIRECT, state="s", scopes=("openid",), prompt="select_account"
            ),
            client_id="app",
            scope="openid",
        )
        assert ("prompt", "select_account") in params

    def test_provider_key_set_refuses_an_algorithm_it_cannot_verify(self) -> None:
        async def jwks_uri() -> str:
            return "https://provider.example/jwks"

        with pytest.raises(ExternalAuthError, match="HS256"):
            ProviderKeySet(
                provider="acme",
                label="Acme",
                jwks_uri=jwks_uri,
                transport=lambda: _Answer(Response(status=200)),
                clock=create_test_services().clock,
                algorithms=("HS256",),
            )


class TestLocalTransport:
    async def test_refuses_a_request_url_that_is_not_a_url(self) -> None:
        server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=lambda _request: AuthorizationServerContext(
                services=create_test_services().services(), issuer=ISSUER
            ),
            grants=AuthorizationServerGrants(),
        )
        with pytest.raises(ValueError, match="not a URL"):
            await LocalAuthServerTransport(server).send(
                Request(method="GET", url="not a url"), HttpLimits()
            )


async def code_fixture(**grant_options: Any) -> tuple[AuthorizationCodeGrant[Client, User], Any]:
    test = create_test_services()
    await test.user_service.add(ALICE, "unused")
    await test.client_service.add(CLIENT, "secret")
    grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
        clock=test.clock, **grant_options
    )
    return grant, test


def exchange_request(code: str, verifier: str, *, secret: str | None = "secret") -> Request:
    headers = {} if secret is None else {"authorization": encode_basic_auth(CLIENT.id, secret)}
    fields = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT,
        "code_verifier": verifier,
    }
    if secret is None:
        fields["client_id"] = "unknown-client"
    return form_request(f"{ISSUER}/token", fields, headers)


class TestAuthorizationCodeFailures:
    async def test_refuses_a_public_client_that_does_not_exist(self) -> None:
        grant, test = await code_fixture(require_client_authentication=False)
        request = exchange_request("code", generate_code_verifier(), secret=None)
        body = Form.decode(request.body.decode())
        with pytest.raises(InvalidClientError):
            await grant.authenticate_client(
                TokenRequest(request=request, body=body), test.services()
            )

    async def test_drops_offline_access_from_a_code_issued_with_an_actor(self) -> None:
        grant, test = await code_fixture()
        code = await grant.generate_authorization_code(
            test.services(),
            client=CLIENT,
            user=ALICE,
            scope=Scope("read offline_access"),
            challenge=s256_challenge(generate_code_verifier()),
            actor=SUPPORT,
        )
        assert code.scope == Scope("read")

    async def test_logs_and_does_not_answer_a_failing_code_reuse_hook(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def on_code_reuse(_event: object) -> None:
            raise RuntimeError("synthetic hook failure")

        grant, test = await code_fixture(on_code_reuse=on_code_reuse)
        verifier = generate_code_verifier()
        code = await grant.generate_authorization_code(
            test.services(),
            client=CLIENT,
            user=ALICE,
            redirect_uri=REDIRECT,
            challenge=s256_challenge(verifier),
            challenge_method="S256",
        )
        value = code.code.expose()
        await exchange_token(grant, test.services(), exchange_request(value, verifier), CLIENT)
        with caplog.at_level(logging.ERROR), pytest.raises(InvalidGrantError):
            await exchange_token(grant, test.services(), exchange_request(value, verifier), CLIENT)
        assert "on_code_reuse hook failed" in caplog.text

    async def test_raises_when_the_code_store_drops_the_actor_and_cannot_revoke(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        grant, test = await code_fixture()
        codes = test.authorization_code_service

        async def save(code: Any) -> Any:
            await codes.save(code)
            return replace(code, actor=None)

        async def revoke(_code: str) -> bool:
            raise RuntimeError("synthetic store failure")

        services = test.services(
            authorization_code_service=PassThrough(codes, save=save, revoke=revoke)
        )
        with caplog.at_level(logging.ERROR), pytest.raises(ServerError, match="actor"):
            await grant.generate_authorization_code(
                services,
                client=CLIENT,
                user=ALICE,
                actor=SUPPORT,
                challenge=s256_challenge(generate_code_verifier()),
            )
        assert "could not revoke a code whose store dropped its actor" in caplog.text

    async def issue_with_actor(self, grant: Any, test: Any) -> tuple[str, str]:
        verifier = generate_code_verifier()
        code = await grant.generate_authorization_code(
            test.services(),
            client=CLIENT,
            user=ALICE,
            redirect_uri=REDIRECT,
            challenge=s256_challenge(verifier),
            challenge_method="S256",
            actor=SUPPORT,
        )
        return code.code.expose(), verifier

    async def test_answers_invalid_grant_when_the_actor_read_back_finds_the_token_gone(
        self,
    ) -> None:
        grant, test = await code_fixture()
        code, verifier = await self.issue_with_actor(grant, test)

        async def gone(_value: str) -> None:
            return None

        services = test.services(token_service=PassThrough(test.token_service, get_token=gone))
        with pytest.raises(InvalidGrantError, match="revoked"):
            await exchange_token(grant, services, exchange_request(code, verifier), CLIENT)

    async def test_raises_when_the_token_store_drops_the_actor_and_cannot_revoke(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        grant, test = await code_fixture()
        code, verifier = await self.issue_with_actor(grant, test)
        store = test.token_service

        async def get_token(value: str) -> Any:
            found = await store.get_token(value)
            return None if found is None else replace(found, actor=None)

        async def revoke(*_args: object) -> bool:
            raise RuntimeError("synthetic store failure")

        services = test.services(
            token_service=PassThrough(store, get_token=get_token, revoke=revoke)
        )
        with caplog.at_level(logging.ERROR), pytest.raises(ServerError, match="actor"):
            await exchange_token(grant, services, exchange_request(code, verifier), CLIENT)
        assert "could not revoke a token whose store dropped its actor" in caplog.text
