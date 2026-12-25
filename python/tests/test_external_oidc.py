"""Ported from ``typescript/src/identity/external/oidc.test.ts``.

``refuses a negative or non-finite clock tolerance`` keeps the negative case:
a ``timedelta`` cannot be NaN or infinite.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import pytest
from ada_url import URLSearchParams

from udibo.oauth2.client import MemoryDiscoveryCache
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external import (
    AzpPolicy,
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalProfile,
    oidc_provider,
)
from udibo.oauth2.identity.external._id_token_keys import access_token_hash

from ._external import (
    RouteTransport,
    discovery_routes,
    form_of,
    json_response,
    now_seconds,
    segment,
    sign_test_id_token,
    text_response,
)

ISSUER = "https://sso.example"
CLIENT_ID = "web-app"
CLIENT_SECRET = "secret"
REDIRECT_URI = "https://app.example/cb"
ADVERTISED = {"authorization_response_iss_parameter_supported": True}


def not_found(_request: Request) -> Response:
    return text_response("Not Found", 404)


def discovery_stub(issuer: str, **metadata: Any) -> RouteTransport:
    """Discovery and JWKS for ``issuer``; anything else answers 404."""
    return RouteTransport(
        routes=discovery_routes(issuer, **{"userinfo_endpoint": None, **metadata}),
        fallback=not_found,
    )


@dataclass
class TokenStub:
    """Serves discovery and a token endpoint minting an id_token from ``claims``."""

    issuer: str
    id_token: Callable[[dict[str, object]], str] = sign_test_id_token
    claims: Mapping[str, object] = field(default_factory=lambda: {})
    metadata: Mapping[str, object] = field(default_factory=lambda: {})
    access_token: str = "sso-access-token"
    jwks_status: int | None = None
    nonce: str | None = None
    transport: RouteTransport = field(init=False)

    def __post_init__(self) -> None:
        self.transport = discovery_stub(self.issuer, **self.metadata)
        self.transport.routes[f"{self.issuer}/token"] = self._token
        if self.jwks_status is not None:
            self.transport.routes[f"{self.issuer}/jwks"] = lambda _r: text_response(
                "down", self.jwks_status or 500
            )

    def _token(self, _request: Request) -> Response:
        now = now_seconds()
        claims: dict[str, object] = {
            "iss": self.issuer,
            "aud": CLIENT_ID,
            "sub": "sso-1",
            "exp": now + 3600,
            "iat": now,
            "nonce": self.nonce,
            **self.claims,
        }
        return json_response(
            {
                "token_type": "Bearer",
                "access_token": self.access_token,
                "expires_in": 3600,
                "id_token": self.id_token(claims),
            }
        )

    @property
    def token_calls(self) -> int:
        return self.transport.count(f"{self.issuer}/token")

    @property
    def jwks_calls(self) -> int:
        return self.transport.count(f"{self.issuer}/jwks")

    def flow(self, **options: Any) -> ExternalAuthFlow:
        return ExternalAuthFlow(
            provider=oidc_provider(
                issuer=ISSUER,
                client_id=CLIENT_ID,
                client_secret=CLIENT_SECRET,
                transport=self.transport,
                **options,
            )
        )


async def finish(
    stub: TokenStub, flow: ExternalAuthFlow | None = None, iss: tuple[str, ...] = ()
) -> ExternalProfile:
    flow = flow or stub.flow()
    started = await flow.start(redirect_uri=REDIRECT_URI)
    stub.nonce = started.transient.nonce
    params = URLSearchParams("")
    params.append("code", "sso-code")
    params.append("state", started.transient.state)
    for value in iss:
        params.append("iss", value)
    return await flow.finish(params=params, transient=started.transient)


async def refused(
    stub: TokenStub, flow: ExternalAuthFlow | None = None, iss: tuple[str, ...] = ()
) -> ExternalAuthError:
    with pytest.raises(ExternalAuthError) as caught:
        await finish(stub, flow, iss)
    return caught.value


class TestOidcProvider:
    def test_rejects_a_non_https_issuer_at_construction(self) -> None:
        with pytest.raises(ExternalAuthError) as caught:
            oidc_provider(issuer="http://sso.example", client_id=CLIENT_ID)
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
        assert "https" in str(caught.value)

    @pytest.mark.parametrize(
        "issuer", ["http://localhost:9000", "http://127.0.0.1:9000", "http://[::1]:9000"]
    )
    def test_allows_an_http_issuer_on_loopback_for_development(self, issuer: str) -> None:
        assert oidc_provider(issuer=issuer, client_id=CLIENT_ID).id == "oidc"

    @pytest.mark.parametrize("issuer", ["not a url", "/relative", "ftp://sso.example"])
    def test_rejects_an_issuer_that_is_not_an_absolute_https_url(self, issuer: str) -> None:
        with pytest.raises(ExternalAuthError) as caught:
            oidc_provider(issuer=issuer, client_id=CLIENT_ID)
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION

    def test_constructs_a_public_provider_when_client_secret_is_omitted(self) -> None:
        provider = oidc_provider(issuer=ISSUER, client_id=CLIENT_ID)
        assert provider.id == "oidc"
        assert provider.display_name == "OpenID Connect"
        assert tuple(provider.default_scopes) == ("openid", "email", "profile")
        assert provider.uses_pkce is True
        assert provider.uses_nonce is True

    async def test_authenticates_a_secretless_provider_with_a_body_client_id(self) -> None:
        transport = discovery_stub(ISSUER)
        transport.routes[f"{ISSUER}/token"] = lambda _r: json_response(
            {"access_token": "at", "token_type": "Bearer"}
        )
        flow = ExternalAuthFlow(
            provider=oidc_provider(issuer=ISSUER, client_id=CLIENT_ID, transport=transport)
        )
        started = await flow.start(redirect_uri=REDIRECT_URI)
        with pytest.raises(ExternalAuthError):
            await flow.finish(
                params=f"code=c&state={started.transient.state}", transient=started.transient
            )
        [token_request] = transport.to(f"{ISSUER}/token")
        assert token_request.header("authorization") is None
        assert form_of(token_request)["client_id"] == CLIENT_ID

    async def test_sends_basic_credentials_when_a_secret_is_set(self) -> None:
        stub = TokenStub(ISSUER)
        await finish(stub)
        [token_request] = stub.transport.to(f"{ISSUER}/token")
        authorization = token_request.header("authorization")
        assert authorization is not None
        assert authorization.startswith("Basic ")
        form = form_of(token_request)
        assert form["code"] == "sso-code"
        assert form["redirect_uri"] == REDIRECT_URI
        assert form["code_verifier"]

    async def test_rejects_a_discovery_document_whose_issuer_differs(self) -> None:
        flow = ExternalAuthFlow(
            provider=oidc_provider(
                issuer="https://real.example",
                client_id=CLIENT_ID,
                client_secret=CLIENT_SECRET,
                transport=RouteTransport(
                    routes={
                        "https://real.example/.well-known/openid-configuration": (
                            discovery_routes("https://evil.example")[
                                "https://evil.example/.well-known/openid-configuration"
                            ]
                        )
                    },
                    fallback=not_found,
                ),
            )
        )
        with pytest.raises(ExternalAuthError) as caught:
            await flow.start(redirect_uri=REDIRECT_URI)
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
        assert "https://evil.example" in str(caught.value)
        assert "https://real.example" in str(caught.value)

    async def test_tolerates_a_trailing_slash_difference_in_the_issuer(self) -> None:
        flow = ExternalAuthFlow(
            provider=oidc_provider(
                issuer="https://real.example/",
                client_id=CLIENT_ID,
                client_secret=CLIENT_SECRET,
                transport=discovery_stub("https://real.example"),
            )
        )
        started = await flow.start(redirect_uri=REDIRECT_URI)
        assert started.url.startswith("https://real.example/authorize?")

    @pytest.mark.parametrize(
        "member", ["authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"]
    )
    async def test_refuses_an_insecure_endpoint_in_discovery(self, member: str) -> None:
        stub = TokenStub(ISSUER, metadata={member: f"http://sso.example/{member}"})
        with pytest.raises(ExternalAuthError) as caught:
            await finish(stub)
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
        assert stub.token_calls == 0

    async def test_refuses_a_discovery_document_without_a_jwks_uri(self) -> None:
        stub = TokenStub(ISSUER, metadata={"jwks_uri": None})
        error = await refused(stub)
        assert error.code is ExternalAuthErrorCode.CONFIGURATION
        assert "jwks_uri" in str(error)

    async def test_refuses_a_redirect_from_discovery(self) -> None:
        transport = RouteTransport(
            fallback=lambda _r: Response(
                status=302, headers=(("location", "https://elsewhere.example/"),)
            )
        )
        flow = ExternalAuthFlow(
            provider=oidc_provider(issuer=ISSUER, client_id=CLIENT_ID, transport=transport)
        )
        with pytest.raises(ExternalAuthError) as caught:
            await flow.start(redirect_uri=REDIRECT_URI)
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
        assert all("elsewhere" not in request.url for request in transport.requests)

    async def test_shares_one_discovery_fetch_given_the_same_cache(self) -> None:
        transport = discovery_stub("https://real.example")
        cache = MemoryDiscoveryCache()
        for _ in range(2):
            flow = ExternalAuthFlow(
                provider=oidc_provider(
                    issuer="https://real.example",
                    client_id=CLIENT_ID,
                    client_secret=CLIENT_SECRET,
                    transport=transport,
                    discovery_cache=cache,
                )
            )
            await flow.start(redirect_uri=REDIRECT_URI)
        assert transport.count("https://real.example/.well-known/openid-configuration") == 1

    async def test_re_discovers_per_connector_without_a_shared_cache(self) -> None:
        transport = discovery_stub("https://real.example")
        for _ in range(2):
            flow = ExternalAuthFlow(
                provider=oidc_provider(
                    issuer="https://real.example",
                    client_id=CLIENT_ID,
                    client_secret=CLIENT_SECRET,
                    transport=transport,
                )
            )
            await flow.start(redirect_uri=REDIRECT_URI)
        assert transport.count("https://real.example/.well-known/openid-configuration") == 2

    async def test_rejects_an_id_token_whose_azp_names_a_different_client(self) -> None:
        error = await refused(TokenStub(ISSUER, claims={"azp": "another-client"}))
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert "azp" in str(error)

    async def test_accepts_a_foreign_azp_when_the_config_opts_out(self) -> None:
        stub = TokenStub(ISSUER, claims={"azp": "another-client"})
        profile = await finish(stub, stub.flow(azp=AzpPolicy.IGNORE))
        assert profile.subject == "sso-1"

    @pytest.mark.parametrize(
        ("claims", "word"),
        [
            ({"iss": "https://evil.example"}, "iss"),
            ({"aud": "another-client"}, "aud"),
            ({"aud": [CLIENT_ID, "another-client"]}, "azp"),
            ({"nonce": "other"}, "nonce"),
        ],
    )
    async def test_rejects_an_id_token_with_a_wrong_claim(
        self, claims: dict[str, object], word: str
    ) -> None:
        error = await refused(TokenStub(ISSUER, claims=claims))
        assert word in str(error)

    async def test_accepts_a_multi_audience_id_token_whose_azp_is_this_client(self) -> None:
        stub = TokenStub(ISSUER, claims={"aud": [CLIENT_ID, "other"], "azp": CLIENT_ID})
        assert (await finish(stub)).subject == "sso-1"


class TestAuthorizationResponseIssuer:
    async def test_refuses_an_iss_naming_another_issuer_before_redeeming(self) -> None:
        stub = TokenStub(ISSUER, metadata=ADVERTISED)
        error = await refused(stub, iss=("https://evil.example",))
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "does not match the issuer" in str(error)
        assert stub.token_calls == 0

    async def test_refuses_a_mismatched_iss_from_an_issuer_that_does_not_advertise_it(
        self,
    ) -> None:
        stub = TokenStub(ISSUER)
        error = await refused(stub, iss=("https://evil.example",))
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert stub.token_calls == 0

    @pytest.mark.parametrize("iss", [f"{ISSUER}/", "https://SSO.example"])
    async def test_compares_iss_exactly(self, iss: str) -> None:
        stub = TokenStub(ISSUER, metadata=ADVERTISED)
        error = await refused(stub, iss=(iss,))
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "does not match the issuer" in str(error)
        assert stub.token_calls == 0

    async def test_refuses_a_missing_iss_when_discovery_advertises_the_parameter(self) -> None:
        stub = TokenStub(ISSUER, metadata=ADVERTISED)
        error = await refused(stub)
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "missing `iss`" in str(error)
        assert stub.token_calls == 0

    async def test_accepts_a_missing_iss_when_discovery_does_not_advertise_it(self) -> None:
        stub = TokenStub(ISSUER)
        assert (await finish(stub)).subject == "sso-1"
        assert stub.token_calls == 1

    async def test_accepts_an_iss_equal_to_the_discovered_issuer(self) -> None:
        stub = TokenStub(ISSUER, metadata=ADVERTISED)
        assert (await finish(stub, iss=(ISSUER,))).subject == "sso-1"
        assert stub.token_calls == 1


def _unsecured(claims: dict[str, object]) -> str:
    return (
        f"{segment({'alg': 'none'})}.{segment({k: v for k, v in claims.items() if v is not None})}."
    )


def _forged(claims: dict[str, object]) -> str:
    header, payload, _ = sign_test_id_token(claims).split(".")
    return f"{header}.{payload}.{sign_test_id_token({**claims, 'sub': 'other'}).split('.')[2]}"


class TestIdTokenSignature:
    async def test_refuses_an_unsecured_id_token_without_fetching_keys(self) -> None:
        stub = TokenStub(ISSUER, id_token=_unsecured)
        error = await refused(stub)
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert stub.jwks_calls == 0

    async def test_refuses_an_id_token_whose_signature_does_not_verify(self) -> None:
        error = await refused(TokenStub(ISSUER, id_token=_forged))
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR

    @pytest.mark.parametrize(
        "header",
        [
            {"alg": "HS256"},
            {"alg": "RS256"},
            {"crit": ["exp"]},
            {"kid": 7},
        ],
    )
    async def test_refuses_an_id_token_with_a_bad_header(self, header: dict[str, object]) -> None:
        stub = TokenStub(ISSUER, id_token=lambda claims: sign_test_id_token(claims, header))
        error = await refused(stub)
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR

    async def test_refetches_the_keys_at_most_once_per_interval_for_an_unknown_kid(
        self,
    ) -> None:
        stub = TokenStub(
            ISSUER, id_token=lambda claims: sign_test_id_token(claims, {"kid": "unknown"})
        )
        flow = stub.flow()
        await refused(stub, flow)
        await refused(stub, flow)
        assert stub.jwks_calls == 1

    async def test_fails_closed_when_the_keys_cannot_be_fetched(self) -> None:
        error = await refused(TokenStub(ISSUER, jwks_status=503))
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR

    async def test_checks_at_hash_against_the_access_token_when_present(self) -> None:
        good = TokenStub(ISSUER, claims={"at_hash": access_token_hash("sso-access-token")})
        assert (await finish(good)).subject == "sso-1"
        bad = TokenStub(ISSUER, claims={"at_hash": "AAAAAAAAAAAAAAAAAAAAAA"})
        error = await refused(bad)
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR

    @pytest.mark.parametrize("claim", ["iat", "nbf"])
    async def test_refuses_iat_and_nbf_further_ahead_than_the_tolerance(self, claim: str) -> None:
        now = now_seconds()
        assert (await finish(TokenStub(ISSUER, claims={claim: now + 60}))).subject == "sso-1"
        error = await refused(TokenStub(ISSUER, claims={claim: now + 3600}))
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR

    async def test_applies_a_configured_clock_tolerance_to_exp(self) -> None:
        stub = TokenStub(ISSUER, claims={"exp": now_seconds() - 5})
        error = await refused(stub, stub.flow(clock_tolerance=timedelta(0)))
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert (await finish(stub)).subject == "sso-1"

    def test_refuses_a_negative_clock_tolerance_at_construction(self) -> None:
        with pytest.raises(ExternalAuthError) as caught:
            oidc_provider(issuer=ISSUER, client_id=CLIENT_ID, clock_tolerance=timedelta(seconds=-1))
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION


class TestUserInfo:
    def stub(self, handler: Callable[[Request], Response], **claims: object) -> TokenStub:
        stub = TokenStub(
            ISSUER,
            claims={"email": "id@sso.example", "email_verified": True, **claims},
            metadata={"userinfo_endpoint": f"{ISSUER}/userinfo"},
        )
        stub.transport.routes[f"{ISSUER}/userinfo"] = handler
        return stub

    async def test_merges_user_info_over_the_id_token_except_protocol_claims(self) -> None:
        stub = self.stub(
            lambda _r: json_response(
                {"sub": "sso-1", "name": "Ada", "iss": "https://evil.example", "picture": "p"}
            ),
            name="Stale",
        )
        profile = await finish(stub)
        assert profile.name == "Ada"
        assert profile.picture == "p"
        assert profile.raw["iss"] == ISSUER
        [request] = stub.transport.to(f"{ISSUER}/userinfo")
        assert request.header("authorization") == "Bearer sso-access-token"

    async def test_takes_email_and_email_verified_from_one_source(self) -> None:
        unverified = self.stub(
            lambda _r: json_response({"sub": "sso-1", "email": "other@sso.example"})
        )
        profile = await finish(unverified)
        assert profile.email == "other@sso.example"
        assert profile.email_verified is False
        verified = self.stub(
            lambda _r: json_response(
                {"sub": "sso-1", "email": "other@sso.example", "email_verified": True}
            )
        )
        profile = await finish(verified)
        assert profile.email == "other@sso.example"
        assert profile.email_verified is True

    async def test_never_takes_protocol_or_prototype_members_from_user_info(self) -> None:
        sent = {
            "sub": "sso-1",
            "nickname": "ada",
            **dict.fromkeys(("c_hash", "s_hash", "jti", "cnf", "sub_jwk"), "evil"),
            **{key: {"x": 1} for key in ("__proto__", "constructor", "prototype")},
        }
        profile = await finish(self.stub(lambda _r: json_response(sent)))
        assert profile.raw["nickname"] == "ada"
        for key in ("c_hash", "s_hash", "jti", "cnf", "sub_jwk"):
            assert profile.raw.get(key) != "evil", key
        for key in ("__proto__", "constructor", "prototype"):
            assert key not in profile.raw, key

    async def test_keeps_the_id_tokens_verification_for_the_same_address(self) -> None:
        same = self.stub(lambda _r: json_response({"sub": "sso-1", "email": "id@sso.example"}))
        profile = await finish(same)
        assert (profile.email, profile.email_verified) == ("id@sso.example", True)
        denied = self.stub(
            lambda _r: json_response(
                {"sub": "sso-1", "email": "id@sso.example", "email_verified": False}
            )
        )
        profile = await finish(denied)
        assert (profile.email, profile.email_verified) == ("id@sso.example", False)

    @pytest.mark.parametrize("address", [{}, {"email": ""}, {"email": None}, {"email": 7}])
    async def test_keeps_the_id_tokens_pair_for_an_empty_or_missing_address(
        self, address: dict[str, object]
    ) -> None:
        stub = self.stub(
            lambda _r: json_response({"sub": "sso-1", "email_verified": False, **address})
        )
        profile = await finish(stub)
        assert (profile.email, profile.email_verified) == ("id@sso.example", True)

    async def test_refuses_user_info_for_another_subject(self) -> None:
        stub = self.stub(lambda _r: json_response({"sub": "someone-else"}))
        error = await refused(stub)
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert "sub" in str(error)

    @pytest.mark.parametrize(
        "response",
        [text_response("down", 500), json_response(["not", "an", "object"])],
    )
    async def test_keeps_the_id_token_claims_when_user_info_fails(self, response: Response) -> None:
        profile = await finish(self.stub(lambda _r: response))
        assert profile.subject == "sso-1"
        assert profile.email == "id@sso.example"
