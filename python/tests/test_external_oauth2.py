"""Ported from ``typescript/src/identity/external/oauth2.test.ts``.

Python refuses a UserInfo body that is not a JSON object, where TypeScript
hands it to ``map_profile``.
"""

from __future__ import annotations

from collections.abc import Mapping

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalAuthorizationUrlInput,
    ExternalProfile,
    ExternalProfileInput,
    ExternalProvider,
    OAuth2ProfileMapping,
    OAuth2TokenResult,
    oauth2_provider,
)
from udibo.oauth2.pkce import s256_challenge
from udibo.oauth2.secret import Secret

from ._external import RouteTransport, form_of, json_response

REDIRECT_URI = "https://app.example/auth/social/acme/callback"
ISSUER = "https://acme.example"
TOKEN_URL = f"{ISSUER}/oauth/token"
USERINFO_URL = f"{ISSUER}/me"


def by_id(profile: Mapping[str, object], _tokens: OAuth2TokenResult) -> OAuth2ProfileMapping:
    return OAuth2ProfileMapping(subject=str(profile.get("id", "")))


def by_user_id(profile: Mapping[str, object], _tokens: OAuth2TokenResult) -> OAuth2ProfileMapping:
    value = profile.get("user_id")
    return OAuth2ProfileMapping(subject=value if isinstance(value, str) else "")


def acme_provider(**options: object) -> ExternalProvider:
    settings: dict[str, object] = {
        "id": "acme",
        "display_name": "Acme",
        "authorization_endpoint": f"{ISSUER}/oauth/authorize",
        "token_endpoint": TOKEN_URL,
        "client_id": "acme-client-id",
        "client_secret": "acme-client-secret",
        "default_scopes": ("profile",),
        "map_profile": by_id,
        **options,
    }
    return oauth2_provider(**settings)  # type: ignore[arg-type]


async def test_keeps_the_protocol_params_over_same_named_authorization_params() -> None:
    provider = acme_provider(
        uses_pkce=True,
        authorization_params={
            "state": "attacker-state",
            "redirect_uri": "https://attacker.example/callback",
            "client_id": "attacker-client",
            "response_type": "token",
            "scope": "admin",
            "audience": "https://api.acme.example",
        },
    )
    verifier = "verifier-verifier-verifier-verifier-verifier"
    url = URL(
        await provider.build_authorization_url(
            ExternalAuthorizationUrlInput(
                redirect_uri=REDIRECT_URI,
                scopes=("profile",),
                state="flow-state",
                code_verifier=Secret(verifier),
            )
        )
    )
    query = URLSearchParams(url.search)
    assert query.get("state") == "flow-state"
    assert query.get("code_challenge") == s256_challenge(verifier)
    assert query.get("code_challenge_method") == "S256"
    assert query.get("redirect_uri") == REDIRECT_URI
    assert query.get("client_id") == "acme-client-id"
    assert query.get("response_type") == "code"
    assert query.get("scope") == "profile"
    assert query.get("audience") == "https://api.acme.example"
    assert len(query.get_all("state")) == 1


@pytest.mark.parametrize(
    "name",
    [
        "client_secret",
        "code_verifier",
        "access_token",
        "code_challenge",
        "code_challenge_method",
        "nonce",
    ],
)
def test_refuses_a_reserved_authorization_param_at_construction(name: str) -> None:
    with pytest.raises(ExternalAuthError) as caught:
        acme_provider(authorization_params={name: "value"})
    assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
    assert f'"{name}"' in str(caught.value)


@pytest.mark.parametrize("name", ["client_secret", "nonce", "code_challenge"])
def test_refuses_a_reserved_param_in_the_authorization_endpoints_query(name: str) -> None:
    with pytest.raises(ExternalAuthError) as caught:
        acme_provider(authorization_endpoint=f"{ISSUER}/oauth/authorize?x=1&{name}=leaked")
    assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
    assert "leaked" not in str(caught.value)


async def test_compares_reserved_names_exactly() -> None:
    provider = acme_provider(authorization_params={"Client_Secret": "kept", "NONCE": "kept"})
    url = URL(
        await provider.build_authorization_url(
            ExternalAuthorizationUrlInput(redirect_uri=REDIRECT_URI, scopes=("profile",), state="s")
        )
    )
    query = URLSearchParams(url.search)
    assert query.get("Client_Secret") == "kept"
    assert query.get("NONCE") == "kept"
    assert not query.has("client_secret")


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("authorization_endpoint", "http://acme.example/oauth/authorize"),
        ("token_endpoint", "http://acme.example/oauth/token"),
        ("user_info_endpoint", "http://acme.example/userinfo"),
        ("issuer", "http://acme.example"),
        ("token_endpoint", "http://localhost.acme.example/token"),
        ("token_endpoint", "http://127.1/token"),
        ("token_endpoint", "http://[0:0:0:0:0:0:0:1]/token"),
        ("token_endpoint", "https://user:pass@acme.example/token"),
        ("token_endpoint", "https://acme.example/token#fragment"),
        ("token_endpoint", "https://acme.example\\token"),
        ("token_endpoint", "/token"),
    ],
)
def test_refuses_an_insecure_endpoint_at_construction(name: str, value: str) -> None:
    with pytest.raises(ExternalAuthError) as caught:
        acme_provider(**{name: value})
    assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
    assert name in str(caught.value)


def test_allows_plain_http_on_the_exact_loopback_hosts() -> None:
    acme_provider(
        authorization_endpoint="http://localhost:8080/authorize",
        token_endpoint="http://127.0.0.1:8080/token",
        user_info_endpoint="http://[::1]:8080/userinfo",
        issuer="http://LOCALHOST:8080",
    )


async def test_raw_is_empty_without_a_user_info_endpoint() -> None:
    transport = RouteTransport(
        routes={
            TOKEN_URL: lambda _r: json_response({"access_token": "acme-token", "user_id": "acme-1"})
        }
    )
    provider = acme_provider(map_profile=by_user_id, transport=transport)
    profile = await provider.fetch_profile(
        ExternalProfileInput(code=Secret("c"), redirect_uri=REDIRECT_URI)
    )
    assert profile.subject == "acme-1"
    assert profile.raw == {}


async def test_joins_scopes_with_the_configured_separator() -> None:
    provider = acme_provider(scope_separator=",")
    url = URL(
        await provider.build_authorization_url(
            ExternalAuthorizationUrlInput(redirect_uri=REDIRECT_URI, scopes=("a", "b"), state="s")
        )
    )
    assert URLSearchParams(url.search).get("scope") == "a,b"


async def test_maps_the_user_info_response_and_posts_the_client_secret() -> None:
    transport = RouteTransport(
        routes={
            TOKEN_URL: lambda _r: json_response({"access_token": "acme-token"}),
            USERINFO_URL: lambda _r: json_response({"id": 42, "name": "Ada"}),
        }
    )

    def mapper(profile: Mapping[str, object], tokens: OAuth2TokenResult) -> OAuth2ProfileMapping:
        assert tokens.access_token.expose() == "acme-token"
        name = profile.get("name")
        return OAuth2ProfileMapping(
            subject=str(profile["id"]),
            email="ada@acme.example",
            email_verified=True,
            name=name if isinstance(name, str) else None,
        )

    provider = acme_provider(
        user_info_endpoint=USERINFO_URL, map_profile=mapper, transport=transport
    )
    profile = await provider.fetch_profile(
        ExternalProfileInput(code=Secret("acme-code"), redirect_uri=REDIRECT_URI)
    )
    assert profile.subject == "42"
    assert profile.email_verified is True
    assert profile.name == "Ada"
    assert profile.raw == {"id": 42, "name": "Ada"}
    form = form_of(transport.to(TOKEN_URL)[0])
    assert form["client_secret"] == "acme-client-secret"
    assert form["grant_type"] == "authorization_code"
    assert transport.to(USERINFO_URL)[0].header("authorization") == "Bearer acme-token"


@pytest.mark.parametrize("body", [["not", "an", "object"], None, "text"])
async def test_refuses_a_user_info_body_that_is_not_an_object(body: object) -> None:
    transport = RouteTransport(
        routes={
            TOKEN_URL: lambda _r: json_response({"access_token": "acme-token"}),
            USERINFO_URL: lambda _r: json_response(body),
        }
    )
    provider = acme_provider(user_info_endpoint=USERINFO_URL, transport=transport)
    with pytest.raises(ExternalAuthError) as caught:
        await provider.fetch_profile(
            ExternalProfileInput(code=Secret("c"), redirect_uri=REDIRECT_URI)
        )
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR


async def test_refuses_a_mapping_without_a_subject() -> None:
    transport = RouteTransport(
        routes={TOKEN_URL: lambda _r: json_response({"access_token": "acme-token"})}
    )
    provider = acme_provider(map_profile=by_user_id, transport=transport)
    with pytest.raises(ExternalAuthError) as caught:
        await provider.fetch_profile(
            ExternalProfileInput(code=Secret("c"), redirect_uri=REDIRECT_URI)
        )
    assert "subject" in str(caught.value)


class IssuerHarness:
    def __init__(self, **options: object) -> None:
        self.transport = RouteTransport(
            routes={
                TOKEN_URL: lambda _r: json_response(
                    {"access_token": "acme-token", "user_id": "acme-1"}
                )
            }
        )
        self.flow = ExternalAuthFlow(
            provider=acme_provider(map_profile=by_user_id, transport=self.transport, **options)
        )

    @property
    def token_calls(self) -> int:
        return self.transport.count(TOKEN_URL)

    async def finish(self, iss: str | None = None) -> ExternalProfile:
        started = await self.flow.start(redirect_uri=REDIRECT_URI)
        params = URLSearchParams("")
        params.append("code", "acme-code")
        params.append("state", started.transient.state)
        if iss is not None:
            params.append("iss", iss)
        return await self.flow.finish(params=params, transient=started.transient)


class TestAuthorizationResponseIssuer:
    async def test_refuses_an_iss_other_than_the_configured_issuer(self) -> None:
        harness = IssuerHarness(issuer=ISSUER)
        with pytest.raises(ExternalAuthError) as caught:
            await harness.finish("https://evil.example")
        assert caught.value.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "[acme]" in str(caught.value)
        assert harness.token_calls == 0

    async def test_accepts_an_iss_equal_to_the_configured_issuer(self) -> None:
        harness = IssuerHarness(issuer=ISSUER)
        assert (await harness.finish(ISSUER)).subject == "acme-1"
        assert harness.token_calls == 1

    async def test_accepts_a_missing_iss_unless_configured_as_sending_it(self) -> None:
        assert (await IssuerHarness(issuer=ISSUER).finish()).subject == "acme-1"

    async def test_refuses_a_missing_iss_when_configured_as_sending_it(self) -> None:
        harness = IssuerHarness(issuer=ISSUER, authorization_response_iss_parameter_supported=True)
        with pytest.raises(ExternalAuthError) as caught:
            await harness.finish()
        assert caught.value.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "missing `iss`" in str(caught.value)
        assert harness.token_calls == 0

    async def test_refuses_an_iss_when_no_issuer_is_configured_without_echoing_it(self) -> None:
        harness = IssuerHarness()
        with pytest.raises(ExternalAuthError) as caught:
            await harness.finish("https://anything.example")
        assert caught.value.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "anything.example" not in str(caught.value)
        assert '"issuer"' in str(caught.value)
        assert harness.token_calls == 0

    async def test_refuses_an_empty_iss_when_no_issuer_is_configured(self) -> None:
        harness = IssuerHarness()
        with pytest.raises(ExternalAuthError) as caught:
            await harness.finish("")
        assert caught.value.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert harness.token_calls == 0

    def test_rejects_iss_parameter_supported_without_an_issuer(self) -> None:
        with pytest.raises(ExternalAuthError) as caught:
            acme_provider(authorization_response_iss_parameter_supported=True)
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
        assert "issuer" in str(caught.value)
