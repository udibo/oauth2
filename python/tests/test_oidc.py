"""Ported from ``typescript/src/server/oidc.test.ts``.

``follows a signingKeys assignment made after construction`` has no
counterpart: ``signing_keys`` is ``Final`` like the server's other settings.
The ML-DSA cases always run, since pyca/cryptography always has ML-DSA.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, cast

import pytest

from udibo.oauth2 import Client, Scope, Secret, User
from udibo.oauth2._crypto.encoding import decode_base64url, encode_base64url
from udibo.oauth2.http import Request, Response
from udibo.oauth2.models import RefreshToken, Token
from udibo.oauth2.server import (
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    EndSessionContext,
    EndSessionResult,
    GenerateTokenRequest,
    RefreshTokenGrant,
    RotatingSigningKeyProvider,
    SigningAlgorithm,
    SigningKey,
    SigningKeyProvider,
    StaticSigningKeyProvider,
    default_token_policy,
    generate_signing_key,
    generate_token,
    jwt_token_generator,
    sign_jwt,
    verify_jwt,
)
from udibo.oauth2.server.services import AccessTokenRequest
from udibo.oauth2.testing import ManualClock

from ._server_fixtures import (
    ISSUER,
    TestServices,
    basic_auth_header,
    body_of,
    create_test_services,
    exchange_token,
    form_request,
    get_request,
    header,
    returning,
    token_request,
)

TEST_USER = User(id="user-1", username="testuser")
TEST_CLIENT = Client(
    id="client-1",
    grants=("authorization_code", "refresh_token"),
    redirect_uris=("https://example.com/callback",),
)
CALLBACK = "https://example.com/callback"
OIDC_CONFIGURATION = f"{ISSUER}/.well-known/openid-configuration"


def preferred_username(user: User, *_rest: object) -> dict[str, object]:
    return {"preferred_username": user.username}


@dataclass
class OidcServer:
    server: AuthorizationServer[Client, User]
    grant: AuthorizationCodeGrant[Client, User]
    services: TestServices
    signing_key: SigningKey


async def create_oidc_server(
    key: SigningKey | None = None, user_claims: Any = preferred_username, **options: Any
) -> OidcServer:
    services = create_test_services()
    await services.user_service.add(TEST_USER, "password")
    await services.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
    signing_key = key or generate_signing_key()
    grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
        allow_refresh_token=True, require_pkce=False, clock=services.clock
    )

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services.services(), issuer=ISSUER)

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(authorization_code=grant),
        scopes_supported=("openid", "profile", "read"),
        signing_keys=StaticSigningKeyProvider([signing_key]),
        user_claims=user_claims,
        clock=services.clock,
        **options,
    )
    return OidcServer(server=server, grant=grant, services=services, signing_key=signing_key)


def create_server(**options: Any) -> AuthorizationServer[Client, User]:
    services = create_test_services()

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(
            services=services.services(), issuer=options.pop("_issuer", ISSUER)
        )

    return AuthorizationServer(
        resolve=resolve, grants=AuthorizationServerGrants(), clock=services.clock, **options
    )


async def exchange_code(
    setup: OidcServer, scope: str, nonce: str | None = None, client: Client = TEST_CLIENT
) -> Response:
    code = await setup.grant.generate_authorization_code(
        setup.services.services(),
        client=client,
        user=TEST_USER,
        scope=Scope(scope),
        redirect_uri=CALLBACK,
        nonce=nonce,
    )
    return await setup.server.handle_token_request(
        token_request(
            {
                "grant_type": "authorization_code",
                "code": code.code.expose(),
                "redirect_uri": CALLBACK,
            },
            basic_auth_header(client.id, "secret"),
        )
    )


async def exchange_code_with_nonce(
    setup: OidcServer, scope: str, nonce: str | None = None
) -> dict[str, Any]:
    response = await exchange_code(setup, scope, nonce)
    assert response.status == 200
    body: dict[str, Any] = body_of(response)
    return body


def verified(token: str, key: SigningKey | Mapping[str, object]) -> dict[str, object]:
    """Verify against the test services' manual clock (fixed at its default start)."""
    jwk = key.public_jwk if isinstance(key, SigningKey) else key
    claims = verify_jwt(token, jwk, clock=ManualClock())
    assert claims is not None
    return claims


def header_of(jwt: str) -> dict[str, Any]:
    decoded: dict[str, Any] = json.loads(decode_base64url(jwt.split(".", maxsplit=1)[0]))
    return decoded


def userinfo_request(token: str) -> Request:
    return get_request(f"{ISSUER}/userinfo", {"authorization": f"Bearer {token}"})


class TestOidcIssuance:
    async def test_mints_a_verifiable_id_token_with_nonce_for_openid_scoped_user_grants(
        self,
    ) -> None:
        setup = await create_oidc_server()
        body = await exchange_code_with_nonce(setup, "openid profile", "nonce-123")
        claims = verified(body["id_token"], setup.signing_key)
        assert claims["iss"] == ISSUER
        assert claims["sub"] == "user-1"
        assert claims["aud"] == "client-1"
        assert claims["nonce"] == "nonce-123"
        assert claims["preferred_username"] == "testuser"
        assert isinstance(claims["exp"], int)
        assert isinstance(claims["iat"], int)

    async def test_keeps_nonce_absent_when_the_request_sent_none_whatever_user_claims_returns(
        self,
    ) -> None:
        setup = await create_oidc_server(user_claims=returning({"nonce": "injected-by-hook"}))
        body = await exchange_code_with_nonce(setup, "openid")
        assert "nonce" not in verified(body["id_token"], setup.signing_key)

    async def test_stamps_the_requests_nonce_over_one_user_claims_returns(self) -> None:
        setup = await create_oidc_server(user_claims=returning({"nonce": "injected-by-hook"}))
        body = await exchange_code_with_nonce(setup, "openid", "nonce-123")
        assert verified(body["id_token"], setup.signing_key)["nonce"] == "nonce-123"

    async def test_userinfo_honors_clock_skew_on_the_bearer_tokens_expiry(self) -> None:
        services = create_test_services()
        await services.add_test_data()

        def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
            return AuthorizationServerContext(services=services.services(), issuer=ISSUER)

        server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=resolve,
            grants=AuthorizationServerGrants(),
            signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
            clock_skew=timedelta(seconds=30),
            clock=services.clock,
        )
        await services.token_service.save(
            Token(
                access_token=Secret("drifted-token"),
                access_token_expires_at=services.clock.now() - timedelta(seconds=10),
                client=TEST_CLIENT,
                user=TEST_USER,
                scope=Scope("openid"),
            )
        )
        userinfo = await server.handle_userinfo_request(userinfo_request("drifted-token"))
        assert userinfo.status == 200, "a token expired within the configured skew is accepted"
        assert body_of(userinfo)["sub"] == "user-1"

    async def test_omits_the_id_token_without_the_openid_scope(self) -> None:
        setup = await create_oidc_server()
        assert "id_token" not in await exchange_code_with_nonce(setup, "read")

    async def test_advertises_the_oidc_surface_in_metadata_at_both_well_known_names(
        self,
    ) -> None:
        setup = await create_oidc_server()
        metadata = body_of(
            await setup.server.handle_metadata_request(get_request(OIDC_CONFIGURATION))
        )
        assert metadata["issuer"] == ISSUER
        assert metadata["jwks_uri"] == f"{ISSUER}/jwks"
        assert metadata["userinfo_endpoint"] == f"{ISSUER}/userinfo"
        assert metadata["id_token_signing_alg_values_supported"] == ["ES256"]
        assert metadata["subject_types_supported"] == ["public"]

    async def test_forbids_storing_the_openid_configuration_unless_the_host_chooses_a_policy(
        self,
    ) -> None:
        setup = await create_oidc_server()
        response = await setup.server.handle_oidc_metadata_request(get_request(OIDC_CONFIGURATION))
        assert response.status == 200
        assert header(response, "cache-control") == "no-store"

    async def test_serves_only_public_key_material_from_the_jwks_endpoint(self) -> None:
        setup = await create_oidc_server()
        response = await setup.server.handle_jwks_request(get_request(f"{ISSUER}/jwks"))
        assert response.status == 200
        assert header(response, "cache-control") == "public, max-age=300"
        keys = body_of(response)["keys"]
        assert len(keys) == 1
        assert keys[0]["kid"] == setup.signing_key.kid
        assert "d" not in keys[0]

    async def test_maps_a_get_public_jwks_outage_on_jwks_to_a_clean_error_response(
        self,
    ) -> None:
        class FailingKeys:
            async def get_signing_key(self, alg: object = None, /) -> SigningKey:
                raise RuntimeError("kms unavailable")

            async def get_public_jwks(self) -> Mapping[str, Sequence[Mapping[str, object]]]:
                raise RuntimeError("kms unavailable")

        server = create_server(signing_keys=FailingKeys())
        response = await server.handle_jwks_request(get_request(f"{ISSUER}/jwks"))
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    async def test_maps_a_resolve_outage_on_the_metadata_endpoint_to_a_clean_error_response(
        self,
    ) -> None:
        def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
            raise RuntimeError("service registry unavailable")

        server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=resolve, grants=AuthorizationServerGrants()
        )
        response = await server.handle_metadata_request(
            get_request(f"{ISSUER}/.well-known/oauth-authorization-server")
        )
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    async def test_userinfo_returns_sub_and_claims_for_an_openid_scoped_token(self) -> None:
        setup = await create_oidc_server()
        body = await exchange_code_with_nonce(setup, "openid")
        userinfo = await setup.server.handle_userinfo_request(
            userinfo_request(body["access_token"])
        )
        assert userinfo.status == 200
        assert header(userinfo, "cache-control") == "no-store"
        # As TypeScript answers: no Pragma (found by the differential runner).
        assert header(userinfo, "pragma") is None
        claims = body_of(userinfo)
        assert claims["sub"] == "user-1"
        assert claims["preferred_username"] == "testuser"

    async def test_userinfo_answers_a_post_with_the_bearer_token(self) -> None:
        setup = await create_oidc_server()
        body = await exchange_code_with_nonce(setup, "openid")
        userinfo = await setup.server.handle_userinfo_request(
            form_request(f"{ISSUER}/userinfo", {"access_token": body["access_token"]})
        )
        assert userinfo.status == 200
        assert body_of(userinfo)["sub"] == "user-1"

    async def test_userinfo_answers_403_insufficient_scope_challenging_for_openid(self) -> None:
        setup = await create_oidc_server()
        body = await exchange_code_with_nonce(setup, "read")
        denied = await setup.server.handle_userinfo_request(userinfo_request(body["access_token"]))
        assert denied.status == 403
        assert body_of(denied)["error"] == "insufficient_scope"
        challenge = header(denied, "www-authenticate")
        assert challenge is not None
        assert 'error="insufficient_scope"' in challenge
        assert 'scope="openid"' in challenge

    async def test_userinfo_answers_401_invalid_token_for_an_unknown_bearer_token(self) -> None:
        setup = await create_oidc_server()
        denied = await setup.server.handle_userinfo_request(userinfo_request("not-a-token"))
        assert denied.status == 401
        assert body_of(denied)["error"] == "invalid_token"
        challenge = header(denied, "www-authenticate")
        assert challenge is not None
        assert 'error="invalid_token"' in challenge

    async def test_userinfo_refuses_a_machine_token_carrying_openid(self) -> None:
        setup = await create_oidc_server()
        await setup.services.token_service.save(
            Token(
                access_token=Secret("machine-token"),
                access_token_expires_at=setup.services.clock.now() + timedelta(hours=1),
                client=TEST_CLIENT,
                scope=Scope("openid"),
            )
        )
        denied = await setup.server.handle_userinfo_request(userinfo_request("machine-token"))
        assert denied.status == 401
        assert body_of(denied)["error"] == "invalid_token"

    async def test_protocol_claims_win_over_user_claims_collisions(self) -> None:
        setup = await create_oidc_server(
            user_claims=returning({"sub": "spoofed", "exp": 1, "locale": "en"})
        )
        body = await exchange_code_with_nonce(setup, "openid")
        claims = verified(body["id_token"], setup.signing_key)
        assert claims["sub"] == "user-1"
        assert cast("int", claims["exp"]) > 1
        assert claims["locale"] == "en"
        userinfo = await setup.server.handle_userinfo_request(
            userinfo_request(body["access_token"])
        )
        assert body_of(userinfo)["sub"] == "user-1"

    async def test_refuses_a_user_claims_result_that_is_not_a_mapping(self) -> None:
        """Python-only: a non-mapping result is a ``ServerError``, not merged."""
        setup = await create_oidc_server(user_claims=returning(["not", "claims"]))
        response = await exchange_code(setup, "openid")
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    async def test_does_not_mint_an_id_token_for_client_credentials_even_with_openid(
        self,
    ) -> None:
        services = create_test_services()
        await services.user_service.add(TEST_USER, "password")
        machine = Client(id="client-cc", grants=("client_credentials",))
        await services.client_service.add(machine, "secret", TEST_USER.id)

        def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
            return AuthorizationServerContext(services=services.services(), issuer=ISSUER)

        server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=resolve,
            grants=AuthorizationServerGrants(
                client_credentials=ClientCredentialsGrant(clock=services.clock)
            ),
            signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
            clock=services.clock,
        )
        response = await server.handle_token_request(
            token_request(
                {"grant_type": "client_credentials", "scope": "openid"},
                basic_auth_header("client-cc", "secret"),
            )
        )
        assert response.status == 200
        body = body_of(response)
        assert "access_token" in body
        assert "id_token" not in body

    async def test_404s_oidc_discovery_jwks_and_mints_nothing_when_issuance_is_off(
        self,
    ) -> None:
        server = create_server()
        assert (
            await server.handle_oidc_metadata_request(get_request(OIDC_CONFIGURATION))
        ).status == 404
        assert (await server.handle_jwks_request(get_request(f"{ISSUER}/jwks"))).status == 404
        metadata = await server.handle_metadata_request(
            get_request(f"{ISSUER}/.well-known/oauth-authorization-server")
        )
        assert metadata.status == 200
        assert "jwks_uri" not in body_of(metadata)

    async def test_issues_verifiable_jwt_access_tokens_via_the_generator(self) -> None:
        signing_key = generate_signing_key()
        generator = jwt_token_generator(
            signing_keys=StaticSigningKeyProvider([signing_key]), issuer=ISSUER
        )
        jwt = str(
            await generator.generate_access_token(
                AccessTokenRequest(client=TEST_CLIENT, user=TEST_USER, scope=Scope("read"))
            )
        )
        claims = verified(jwt, signing_key)
        assert claims["sub"] == "user-1"
        assert claims["client_id"] == "client-1"
        assert claims["scope"] == "read"
        assert header_of(jwt)["typ"] == "at+jwt"


class TestPerClientIdTokenAlgorithms:
    """The ``RS256 ID tokens`` cases, ML-DSA included."""

    @staticmethod
    async def create(keys: SigningKeyProvider, client: Client) -> OidcServer:
        services = create_test_services()
        await services.user_service.add(TEST_USER, "password")
        await services.client_service.add(client, "secret", TEST_USER.id)
        grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
            require_pkce=False, clock=services.clock
        )

        def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
            return AuthorizationServerContext(services=services.services(), issuer=ISSUER)

        server: AuthorizationServer[Client, User] = AuthorizationServer(
            resolve=resolve,
            grants=AuthorizationServerGrants(authorization_code=grant),
            signing_keys=keys,
            clock=services.clock,
        )
        return OidcServer(
            server=server, grant=grant, services=services, signing_key=generate_signing_key()
        )

    async def test_advertises_every_algorithm_it_holds_a_current_key_for_default_first(
        self,
    ) -> None:
        keys = StaticSigningKeyProvider([generate_signing_key(), generate_signing_key("RS256")])
        setup = await self.create(keys, TEST_CLIENT)
        response = await setup.server.handle_oidc_metadata_request(get_request(OIDC_CONFIGURATION))
        assert body_of(response)["id_token_signing_alg_values_supported"] == ["ES256", "RS256"]

    @pytest.mark.parametrize("alg", ["RS256", "ML-DSA-44"])
    async def test_signs_a_clients_id_tokens_with_the_algorithm_it_asks_for(
        self, alg: SigningAlgorithm
    ) -> None:
        ec, other = generate_signing_key(), generate_signing_key(alg)
        client = replace(TEST_CLIENT, id_token_signed_response_alg=alg)
        setup = await self.create(StaticSigningKeyProvider([ec, other]), client)
        body = body_of(await exchange_code(setup, "openid", client=client))
        assert header_of(body["id_token"])["alg"] == alg
        jwks = body_of(await setup.server.handle_jwks_request(get_request(f"{ISSUER}/jwks")))
        assert jwks["keys"] == [dict(ec.public_jwk), dict(other.public_jwk)]
        assert verified(body["id_token"], jwks["keys"][1])["sub"] == "user-1"
        metadata = body_of(
            await setup.server.handle_oidc_metadata_request(get_request(OIDC_CONFIGURATION))
        )
        assert metadata["id_token_signing_alg_values_supported"] == ["ES256", alg]

    async def test_keeps_signing_with_es256_for_a_client_that_does_not_choose(self) -> None:
        ec, rsa = generate_signing_key(), generate_signing_key("RS256")
        setup = await self.create(StaticSigningKeyProvider([ec, rsa]), TEST_CLIENT)
        body = body_of(await exchange_code(setup, "openid"))
        assert header_of(body["id_token"])["alg"] == "ES256"
        assert verified(body["id_token"], ec)["sub"] == "user-1"

    async def test_answers_server_error_when_the_client_asks_for_an_algorithm_with_no_key(
        self,
    ) -> None:
        client = replace(TEST_CLIENT, id_token_signed_response_alg="RS256")
        setup = await self.create(StaticSigningKeyProvider([generate_signing_key()]), client)
        response = await exchange_code(setup, "openid", client=client)
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    async def test_answers_server_error_when_a_provider_hands_back_a_key_for_another_alg(
        self,
    ) -> None:
        ec = generate_signing_key()

        class Misbehaving:
            signing_algorithms = ("ES256", "RS256")

            async def get_signing_key(self, alg: object = None, /) -> SigningKey:
                return ec

            async def get_public_jwks(self) -> Mapping[str, Sequence[Mapping[str, object]]]:
                return {"keys": [ec.public_jwk]}

        client = replace(TEST_CLIENT, id_token_signed_response_alg="RS256")
        setup = await self.create(Misbehaving(), client)
        response = await exchange_code(setup, "openid", client=client)
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    async def test_answers_server_error_when_the_default_key_is_of_another_algorithm(
        self,
    ) -> None:
        """Python-only: the default key must be of the provider's first algorithm."""
        rsa = generate_signing_key("RS256")

        class Misbehaving:
            signing_algorithms = ("ES256",)

            async def get_signing_key(self, alg: object = None, /) -> SigningKey:
                return rsa

            async def get_public_jwks(self) -> Mapping[str, Sequence[Mapping[str, object]]]:
                return {"keys": [rsa.public_jwk]}

        setup = await self.create(Misbehaving(), TEST_CLIENT)
        response = await exchange_code(setup, "openid")
        assert response.status == 500

    @pytest.mark.parametrize("alg", ["RS256", "ML-DSA-65"])
    async def test_verifies_an_id_token_hint_of_any_held_algorithm_on_logout(
        self, alg: SigningAlgorithm
    ) -> None:
        other = generate_signing_key(alg)
        calls: list[EndSessionContext[Client]] = []

        def end_session(context: EndSessionContext[Client]) -> EndSessionResult:
            calls.append(context)
            return EndSessionResult()

        server = create_server(
            signing_keys=StaticSigningKeyProvider([generate_signing_key(), other]),
            end_session=end_session,
        )
        hint = sign_jwt(other, {"iss": ISSUER, "sub": "user-1", "aud": "client-1"})
        await server.handle_end_session_request(
            get_request(f"{ISSUER}/end_session?id_token_hint={hint}")
        )
        assert calls[0].subject == "user-1"


POST_LOGOUT = "https://example.com/signed-out"
_UNSET: Any = object()


@dataclass
class LogoutServer:
    server: AuthorizationServer[Client, User]
    calls: list[EndSessionContext[Client]]
    signing_key: SigningKey
    resolved: list[int] = field(default_factory=lambda: [0])


async def create_logout_server(
    *,
    registered: Sequence[str] = (POST_LOGOUT,),
    end_session: Any = _UNSET,
    previous_keys: Sequence[SigningKey] = (),
    issuer: str | None = ISSUER,
    resolve_error: Exception | None = None,
) -> LogoutServer:
    services = create_test_services()
    await services.user_service.add(TEST_USER, "password")
    await services.client_service.add(
        replace(TEST_CLIENT, post_logout_redirect_uris=tuple(registered)), "secret", TEST_USER.id
    )
    signing_key = generate_signing_key()
    calls: list[EndSessionContext[Client]] = []
    resolved = [0]

    def record(context: EndSessionContext[Client]) -> EndSessionResult:
        calls.append(context)
        return EndSessionResult(headers={"Set-Cookie": "session=; Max-Age=0"})

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        resolved[0] += 1
        if resolve_error is not None:
            raise resolve_error
        return AuthorizationServerContext(services=services.services(), issuer=issuer)

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(),
        signing_keys=RotatingSigningKeyProvider(current=[signing_key], previous=previous_keys),
        end_session=record if end_session is _UNSET else end_session,
        clock=services.clock,
    )
    return LogoutServer(server=server, calls=calls, signing_key=signing_key, resolved=resolved)


def logout(params: Mapping[str, str], method: str = "GET") -> Request:
    if method == "GET":
        query = "&".join(f"{key}={value}" for key, value in params.items())
        return get_request(f"{ISSUER}/end_session" + (f"?{query}" if query else ""))
    return form_request(f"{ISSUER}/end_session", dict(params))


def hint(key: SigningKey, header: Mapping[str, object] | None = None, **claims: object) -> str:
    payload: dict[str, object] = {"iss": ISSUER, "sub": TEST_USER.id, "aud": "client-1"}
    payload.update(claims)
    return sign_jwt(key, payload, header)


NOW = int(ManualClock().now().timestamp())


class TestRpInitiatedLogout:
    async def test_ends_the_session_and_redirects_to_a_registered_post_logout_redirect_uri(
        self,
    ) -> None:
        setup = await create_logout_server()
        response = await setup.server.handle_end_session_request(
            logout(
                {"client_id": "client-1", "post_logout_redirect_uri": POST_LOGOUT, "state": "xyz"}
            )
        )
        assert response.status == 302
        assert header(response, "location") == f"{POST_LOGOUT}?state=xyz"
        assert header(response, "set-cookie") == "session=; Max-Age=0"
        assert len(setup.calls) == 1
        client = setup.calls[0].client
        assert client is not None
        assert client.id == "client-1"

    async def test_marks_the_redirect_fallback_and_bare_204_no_store_over_a_caching_header(
        self,
    ) -> None:
        setup = await create_logout_server(
            end_session=returning(
                EndSessionResult(
                    headers={"Cache-Control": "public, max-age=600"}, fallback="/signed-out"
                )
            )
        )
        bare = await create_logout_server(end_session=returning(None))
        redirected = await setup.server.handle_end_session_request(
            logout({"client_id": "client-1", "post_logout_redirect_uri": POST_LOGOUT})
        )
        fell_back = await setup.server.handle_end_session_request(logout({}))
        no_content = await bare.server.handle_end_session_request(logout({}))
        assert redirected.status == 302
        for response in (redirected, fell_back, no_content):
            assert [v for k, v in response.headers if k == "cache-control"] == ["no-store"]
        assert header(fell_back, "location") == "/signed-out"
        assert no_content.status == 204

    async def test_accepts_the_same_request_over_post(self) -> None:
        setup = await create_logout_server()
        response = await setup.server.handle_end_session_request(
            logout({"client_id": "client-1", "post_logout_redirect_uri": POST_LOGOUT}, "POST")
        )
        assert response.status == 302
        assert header(response, "location") == POST_LOGOUT
        assert len(setup.calls) == 1

    @pytest.mark.parametrize(
        "params",
        [
            {"client_id": "client-1", "post_logout_redirect_uri": "https://evil.example/steal"},
            {"post_logout_redirect_uri": POST_LOGOUT},
            {"client_id": "nobody", "post_logout_redirect_uri": POST_LOGOUT},
        ],
    )
    async def test_still_ends_the_session_when_the_redirect_is_unauthorized(
        self, params: dict[str, str]
    ) -> None:
        setup = await create_logout_server()
        response = await setup.server.handle_end_session_request(logout(params))
        assert response.status == 204
        assert header(response, "location") is None
        assert len(setup.calls) == 1

    async def test_prefers_the_apps_fallback_when_no_authorized_redirect_was_named(self) -> None:
        setup = await create_logout_server(
            end_session=returning(EndSessionResult(fallback="/signed-out"))
        )
        response = await setup.server.handle_end_session_request(
            logout({"client_id": "client-1", "post_logout_redirect_uri": "https://evil.example/x"})
        )
        assert response.status == 302
        assert header(response, "location") == "/signed-out"

    async def test_uses_the_app_fallback_without_clearing_a_session_when_refused(self) -> None:
        setup = await create_logout_server(
            end_session=returning(
                EndSessionResult(
                    refused=True, fallback="/sign-in", headers={"Set-Cookie": "session=; Max-Age=0"}
                )
            )
        )
        response = await setup.server.handle_end_session_request(
            logout(
                {
                    "client_id": "client-1",
                    "post_logout_redirect_uri": POST_LOGOUT,
                    "state": "rp-state",
                }
            )
        )
        assert response.status == 302
        assert header(response, "location") == "/sign-in"
        assert header(response, "set-cookie") is None

    async def test_answers_204_without_session_headers_when_refused_without_fallback(
        self,
    ) -> None:
        setup = await create_logout_server(
            end_session=returning(
                EndSessionResult(refused=True, headers={"Set-Cookie": "session=; Max-Age=0"})
            )
        )
        response = await setup.server.handle_end_session_request(
            logout({"client_id": "client-1", "post_logout_redirect_uri": POST_LOGOUT})
        )
        assert response.status == 204
        assert header(response, "location") is None
        assert header(response, "set-cookie") is None

    async def test_refuses_an_end_session_result_of_another_type(self) -> None:
        """Python-only: ``end_session`` returns an ``EndSessionResult`` or ``None``."""
        setup = await create_logout_server(end_session=returning({"fallback": "/x"}))
        response = await setup.server.handle_end_session_request(logout({}))
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    async def test_awaits_a_coroutine_end_session(self) -> None:
        async def end_session(_context: EndSessionContext[Client]) -> EndSessionResult:
            return EndSessionResult(fallback="/bye")

        setup = await create_logout_server(end_session=end_session)
        response = await setup.server.handle_end_session_request(logout({}))
        assert header(response, "location") == "/bye"

    async def test_reads_the_subject_and_the_client_from_an_expired_id_token_hint(self) -> None:
        setup = await create_logout_server()
        expired = hint(setup.signing_key, exp=NOW - 3600)
        response = await setup.server.handle_end_session_request(
            logout({"id_token_hint": expired, "post_logout_redirect_uri": POST_LOGOUT})
        )
        assert response.status == 302
        assert setup.calls[0].subject == TEST_USER.id
        client = setup.calls[0].client
        assert client is not None
        assert client.id == "client-1"

    async def test_refuses_a_logout_whose_client_id_disagrees_with_the_hints_audience(
        self,
    ) -> None:
        setup = await create_logout_server()
        other = hint(setup.signing_key, aud="client-2", exp=NOW + 3600)
        response = await setup.server.handle_end_session_request(
            logout(
                {
                    "client_id": "client-1",
                    "id_token_hint": other,
                    "post_logout_redirect_uri": POST_LOGOUT,
                }
            )
        )
        assert response.status == 400
        assert body_of(response)["error"] == "invalid_request"
        assert header(response, "location") is None
        assert setup.calls == []

    async def test_accepts_a_client_id_that_matches_the_hints_audience(self) -> None:
        setup = await create_logout_server()
        matching = hint(setup.signing_key, aud=["client-1", "client-2"], exp=NOW + 3600)
        response = await setup.server.handle_end_session_request(
            logout(
                {
                    "client_id": "client-1",
                    "id_token_hint": matching,
                    "post_logout_redirect_uri": POST_LOGOUT,
                }
            )
        )
        assert response.status == 302
        client = setup.calls[0].client
        assert client is not None
        assert client.id == "client-1"
        assert setup.calls[0].subject == TEST_USER.id

    async def test_ignores_an_id_token_hint_another_issuer_minted_with_the_same_key(
        self,
    ) -> None:
        setup = await create_logout_server()
        foreign = hint(setup.signing_key, iss="https://other.example.com", exp=NOW + 3600)
        response = await setup.server.handle_end_session_request(
            logout({"id_token_hint": foreign, "post_logout_redirect_uri": POST_LOGOUT})
        )
        assert setup.calls[0].subject is None
        assert response.status == 204

    async def test_reads_no_subject_from_any_hint_when_no_issuer_resolves(self) -> None:
        setup = await create_logout_server(issuer=None)
        no_iss = sign_jwt(setup.signing_key, {"sub": TEST_USER.id, "aud": "client-1"})
        for token in (no_iss, hint(setup.signing_key)):
            await setup.server.handle_end_session_request(logout({"id_token_hint": token}))
        assert [call.subject for call in setup.calls] == [None, None]

    async def test_resolves_the_requests_context_once_for_a_hinted_logout(self) -> None:
        setup = await create_logout_server()
        response = await setup.server.handle_end_session_request(
            logout(
                {"id_token_hint": hint(setup.signing_key), "post_logout_redirect_uri": POST_LOGOUT}
            )
        )
        assert response.status == 302
        assert setup.resolved[0] == 1

    async def test_still_ends_the_session_when_resolving_fails_while_reading_a_hint(
        self,
    ) -> None:
        setup = await create_logout_server(resolve_error=RuntimeError("tenant lookup down"))
        response = await setup.server.handle_end_session_request(
            logout({"id_token_hint": hint(setup.signing_key)})
        )
        assert response.status == 204
        assert [call.subject for call in setup.calls] == [None]

    async def test_verifies_a_hint_whose_header_names_no_kid_with_the_current_key(self) -> None:
        setup = await create_logout_server()
        token = hint(setup.signing_key, {"kid": None})
        await setup.server.handle_end_session_request(logout({"id_token_hint": token}))
        assert setup.calls[0].subject == TEST_USER.id

    async def test_ignores_a_hint_whose_header_is_not_a_json_object(self) -> None:
        setup = await create_logout_server()
        _, payload, signature = hint(setup.signing_key).split(".")
        for raw in (b"[1]", b"null", b"{"):
            encoded = encode_base64url(raw)
            await setup.server.handle_end_session_request(
                logout({"id_token_hint": f"{encoded}.{payload}.{signature}"})
            )
        assert [call.subject for call in setup.calls] == [None, None, None]

    async def test_ignores_id_token_hint_when_the_server_has_no_signing_keys(self) -> None:
        calls: list[EndSessionContext[Client]] = []
        server = create_server(end_session=calls.append)
        token = hint(generate_signing_key())
        await server.handle_end_session_request(logout({"id_token_hint": token}))
        assert [call.subject for call in calls] == [None]

    async def test_ignores_an_access_token_presented_as_id_token_hint(self) -> None:
        setup = await create_logout_server()
        access_token = hint(setup.signing_key, {"typ": "at+jwt"}, exp=NOW + 3600)
        response = await setup.server.handle_end_session_request(
            logout({"id_token_hint": access_token, "post_logout_redirect_uri": POST_LOGOUT})
        )
        assert setup.calls[0].subject is None
        assert response.status == 204

    async def test_reads_an_id_token_hint_signed_by_a_key_rotated_out_of_signing(self) -> None:
        retired = generate_signing_key()
        setup = await create_logout_server(previous_keys=[retired])
        response = await setup.server.handle_end_session_request(
            logout(
                {
                    "id_token_hint": hint(retired, exp=NOW - 60),
                    "post_logout_redirect_uri": POST_LOGOUT,
                }
            )
        )
        assert setup.calls[0].subject == TEST_USER.id
        assert response.status == 302

    async def test_ignores_an_id_token_hint_it_cannot_verify(self) -> None:
        setup = await create_logout_server()
        forged = hint(generate_signing_key(), sub="someone-else")
        response = await setup.server.handle_end_session_request(
            logout({"id_token_hint": forged, "post_logout_redirect_uri": POST_LOGOUT})
        )
        assert response.status == 204
        assert setup.calls[0].subject is None

    async def test_ignores_a_hint_whose_typ_is_null(self) -> None:
        setup = await create_logout_server()
        token = hint(setup.signing_key, {"typ": None}, exp=NOW + 3600)
        await setup.server.handle_end_session_request(logout({"id_token_hint": token}))
        assert [call.subject for call in setup.calls] == [None]

    @pytest.mark.parametrize("override", [{"alg": "none"}, {"alg": "HS256"}, {"kid": "unknown"}])
    async def test_ignores_a_hint_whose_header_names_another_alg_or_an_unknown_kid(
        self, override: dict[str, object]
    ) -> None:
        setup = await create_logout_server()
        token = hint(setup.signing_key, override, exp=NOW + 3600)
        response = await setup.server.handle_end_session_request(
            logout({"id_token_hint": token, "post_logout_redirect_uri": POST_LOGOUT})
        )
        assert response.status == 204
        assert [call.subject for call in setup.calls] == [None]

    @pytest.mark.parametrize(
        "requested",
        [
            f"{POST_LOGOUT}/",
            f"{POST_LOGOUT}?next=1",
            POST_LOGOUT.replace("https://", "https://EXTRA."),
            POST_LOGOUT.upper(),
            f"{POST_LOGOUT}/extra",
        ],
    )
    async def test_does_not_redirect_to_a_near_miss_post_logout_redirect_uri(
        self, requested: str
    ) -> None:
        setup = await create_logout_server(end_session=returning(EndSessionResult(fallback="/out")))
        response = await setup.server.handle_end_session_request(
            logout({"client_id": "client-1", "post_logout_redirect_uri": requested, "state": "xyz"})
        )
        assert response.status == 302
        assert header(response, "location") == "/out"

    async def test_accepts_a_client_id_naming_the_hints_second_audience(self) -> None:
        setup = await create_logout_server()
        token = hint(setup.signing_key, aud=["client-2", "client-1"], exp=NOW + 3600)
        response = await setup.server.handle_end_session_request(
            logout(
                {
                    "client_id": "client-1",
                    "id_token_hint": token,
                    "post_logout_redirect_uri": POST_LOGOUT,
                }
            )
        )
        assert response.status == 302
        assert setup.calls[0].subject == TEST_USER.id

    async def test_takes_the_client_id_of_a_logout_whose_hint_names_no_audience(self) -> None:
        setup = await create_logout_server()
        token = sign_jwt(setup.signing_key, {"iss": ISSUER, "sub": TEST_USER.id, "exp": NOW})
        response = await setup.server.handle_end_session_request(
            logout(
                {
                    "client_id": "client-1",
                    "id_token_hint": token,
                    "post_logout_redirect_uri": POST_LOGOUT,
                }
            )
        )
        assert response.status == 302
        client = setup.calls[0].client
        assert client is not None
        assert client.id == "client-1"
        assert setup.calls[0].subject == TEST_USER.id

    def test_normalizes_end_session_result_headers_into_lowercase_pairs(self) -> None:
        result = EndSessionResult(headers={"Set-Cookie": "session=; Max-Age=0"})
        assert result.headers == (("set-cookie", "session=; Max-Age=0"),)
        assert hash(result) == hash(
            EndSessionResult(headers=[("SET-COOKIE", "session=; Max-Age=0")])
        )
        with pytest.raises(ValueError, match="control character"):
            EndSessionResult(headers={"Set-Cookie": "a\r\nLocation: https://evil.example"})

    async def test_is_404_and_unadvertised_until_the_app_wires_end_session(self) -> None:
        wired = await create_logout_server()
        without = create_server(signing_keys=StaticSigningKeyProvider([generate_signing_key()]))
        response = await without.handle_end_session_request(logout({"client_id": "client-1"}))
        assert response.status == 404
        unwired_metadata = body_of(
            await without.handle_oidc_metadata_request(get_request(OIDC_CONFIGURATION))
        )
        assert "end_session_endpoint" not in unwired_metadata
        wired_metadata = body_of(
            await wired.server.handle_oidc_metadata_request(get_request(OIDC_CONFIGURATION))
        )
        assert wired_metadata["end_session_endpoint"] == f"{ISSUER}/end_session"


class TestJwtAccessTokenExpiry:
    @staticmethod
    async def create(**policy: int) -> tuple[TestServices, SigningKey]:
        services = create_test_services()
        signing_key = generate_signing_key()
        services.token_policy = default_token_policy(clock=services.clock, **policy)
        services.token_generator = jwt_token_generator(
            signing_keys=StaticSigningKeyProvider([signing_key]),
            issuer=ISSUER,
            lifetime=timedelta(hours=1),
            clock=services.clock,
        )
        await services.add_test_data()
        return services, signing_key

    @staticmethod
    def exp_of(jwt: str, key: SigningKey) -> int:
        exp = verified(jwt, key)["exp"]
        assert isinstance(exp, int)
        return exp

    @staticmethod
    def seconds(moment: datetime | None) -> int:
        assert moment is not None
        return math.ceil(moment.timestamp())

    async def test_never_outlives_the_stored_access_token_expiry(self) -> None:
        services, key = await self.create(access_token_lifetime=60)
        token = await generate_token(
            allow_refresh_token=False,
            clock=services.clock,
            token_policy=services.token_policy,
            token_generator=services.token_generator,
            request=GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER, scope=Scope("read")),
        )
        assert self.exp_of(token.access_token.expose(), key) <= self.seconds(
            token.access_token_expires_at
        )

    async def test_never_outlives_a_new_refresh_familys_cap(self) -> None:
        services, key = await self.create(
            access_token_lifetime=600, refresh_token_lifetime=30, refresh_token_max_lifetime=30
        )
        token = await generate_token(
            allow_refresh_token=True,
            clock=services.clock,
            token_policy=services.token_policy,
            token_generator=services.token_generator,
            request=GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER, scope=Scope("read")),
        )
        exp = self.exp_of(token.access_token.expose(), key)
        assert exp <= self.seconds(token.access_token_expires_at)
        assert exp <= NOW + 30

    async def test_never_outlives_the_family_cap_on_a_rotation(self) -> None:
        services, key = await self.create(
            access_token_lifetime=600, refresh_token_lifetime=30, refresh_token_max_lifetime=30
        )
        now = services.clock.now()
        family_created_at = now - timedelta(seconds=20)
        original: RefreshToken[Client, User] = RefreshToken(
            access_token=Secret("original-access"),
            access_token_expires_at=now + timedelta(seconds=600),
            refresh_token=Secret("original-refresh"),
            refresh_token_expires_at=now + timedelta(seconds=30),
            client=TEST_CLIENT,
            user=TEST_USER,
            scope=Scope("read"),
            family_id="family-1",
            family_created_at=family_created_at,
        )
        await services.token_service.save_refresh_token(original)
        rotated = await exchange_token(
            RefreshTokenGrant(clock=services.clock),
            services.services(),
            token_request(
                {"grant_type": "refresh_token", "refresh_token": "original-refresh"},
                basic_auth_header("client-1", "secret"),
            ),
            TEST_CLIENT,
        )
        exp = self.exp_of(rotated.access_token.expose(), key)
        assert exp <= self.seconds(rotated.access_token_expires_at)
        assert exp <= self.seconds(family_created_at) + 30


class TestOidcConfiguration:
    def test_reports_oidc_enabled_false_without_signing_keys(self) -> None:
        assert create_server().oidc_enabled is False

    def test_reports_oidc_enabled_true_with_signing_keys(self) -> None:
        server = create_server(signing_keys=StaticSigningKeyProvider([generate_signing_key()]))
        assert server.oidc_enabled is True

    def test_refuses_to_construct_with_require_oidc_and_no_signing_keys(self) -> None:
        with pytest.raises(ValueError, match="require_oidc") as raised:
            create_server(require_oidc=True)
        message = str(raised.value)
        assert "signing_keys" in message
        assert "id_token" in message
        assert "/jwks" in message

    def test_constructs_with_require_oidc_when_signing_keys_are_configured(self) -> None:
        server = create_server(
            require_oidc=True, signing_keys=StaticSigningKeyProvider([generate_signing_key()])
        )
        assert server.oidc_enabled is True

    @pytest.mark.parametrize("option", ["end_session", "user_claims"])
    def test_refuses_an_end_session_or_user_claims_that_is_not_callable(self, option: str) -> None:
        with pytest.raises(TypeError, match=f"{option} must be a function"):
            create_server(**{option: "not callable"})

    @pytest.mark.parametrize("budget", [0, -1, float("nan"), True, "3900"])
    def test_refuses_a_max_id_token_bytes_that_is_not_a_positive_number(
        self, budget: object
    ) -> None:
        with pytest.raises(ValueError, match="max_id_token_bytes"):
            create_server(max_id_token_bytes=budget)

    async def test_advertises_acr_values_supported_with_the_code_grant(self) -> None:
        setup = await create_oidc_server(acr_values_supported=("urn:mace:incommon:iap:silver",))
        metadata = body_of(
            await setup.server.handle_oidc_metadata_request(get_request(OIDC_CONFIGURATION))
        )
        assert metadata["acr_values_supported"] == ["urn:mace:incommon:iap:silver"]
