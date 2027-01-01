"""Python-only checks on the connectors: closing, header-unsafe tokens, pickling, options."""

from __future__ import annotations

import pickle
import traceback
from collections.abc import Callable, Mapping

import pytest

from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalConnector,
    ExternalProfileInput,
    OAuth2ProfileMapping,
    OAuth2TokenResult,
    apple_provider,
    discord_provider,
    github_provider,
    google_provider,
    oauth2_provider,
    oidc_provider,
)
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import AiohttpTransport, HttpLimits, HttpTransport

from ._external import (
    RouteTransport,
    discovery_routes,
    json_response,
    now_seconds,
    sign_test_id_token,
)

CALLBACK = ExternalProfileInput(code=Secret("c"), redirect_uri="https://app.example/cb")
BAD_TOKEN = "tokĀx"


def by_id(profile: Mapping[str, object], _tokens: OAuth2TokenResult) -> OAuth2ProfileMapping:
    return OAuth2ProfileMapping(subject=str(profile.get("id", "")))


FACTORIES: dict[str, Callable[[HttpTransport | None], ExternalConnector]] = {
    "oidc": lambda t: oidc_provider(issuer="https://sso.example", client_id="c", transport=t),
    "google": lambda t: google_provider(client_id="c", client_secret="s", transport=t),
    "github": lambda t: github_provider(client_id="c", client_secret="s", transport=t),
    "discord": lambda t: discord_provider(client_id="c", client_secret="s", transport=t),
    "oauth2": lambda t: oauth2_provider(
        id="acme",
        display_name="Acme",
        authorization_endpoint="https://acme.example/authorize",
        token_endpoint="https://acme.example/token",
        client_id="c",
        client_secret="s",
        map_profile=by_id,
        default_scopes=(),
        transport=t,
    ),
    "apple": lambda t: apple_provider(
        client_id="c", team_id="T", key_id="K", private_key="unused", transport=t
    ),
}


class ClosableTransport:
    closed = False

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        raise AssertionError("not sent")

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.parametrize("name", FACTORIES)
async def test_aclose_leaves_a_given_transport_open(name: str) -> None:
    given = ClosableTransport()
    async with FACTORIES[name](given) as connector:
        assert isinstance(connector.id, str)
    await connector.aclose()
    assert given.closed is False


@pytest.mark.parametrize("name", FACTORIES)
async def test_aclose_closes_a_transport_the_connector_created(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[AiohttpTransport] = []
    original = AiohttpTransport.__init__

    def track(self: AiohttpTransport, *args: object, **kwargs: object) -> None:
        original(self, *args, **kwargs)  # type: ignore[arg-type]
        created.append(self)

    monkeypatch.setattr(AiohttpTransport, "__init__", track)
    closed: list[AiohttpTransport] = []
    original_close = AiohttpTransport.aclose

    async def record(self: AiohttpTransport) -> None:
        closed.append(self)
        await original_close(self)

    monkeypatch.setattr(AiohttpTransport, "aclose", record)
    connector = FACTORIES[name](None)
    # The connector creates its transport on first use; ask for it directly.
    holder = connector._transport  # type: ignore[attr-defined]  # pyright: ignore[reportAttributeAccessIssue, reportUnknownMemberType, reportUnknownVariableType]
    holder.get()  # pyright: ignore[reportUnknownMemberType]
    assert len(created) == 1
    await connector.aclose()
    assert closed == created
    await connector.aclose()
    assert len(closed) == 1


async def test_refuses_an_access_token_that_cannot_go_in_a_header_github() -> None:
    transport = RouteTransport(
        routes={
            "https://github.com/login/oauth/access_token": lambda _r: json_response(
                {"access_token": BAD_TOKEN}
            )
        }
    )
    provider = github_provider(client_id="c", client_secret="s", transport=transport)
    with pytest.raises(ExternalAuthError) as caught:
        await provider.fetch_profile(CALLBACK)
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert BAD_TOKEN not in str(caught.value)


async def test_refuses_an_access_token_that_cannot_go_in_a_header_oauth2() -> None:
    transport = RouteTransport(
        routes={"https://acme.example/token": lambda _r: json_response({"access_token": "a\nb"})}
    )
    provider = oauth2_provider(
        id="acme",
        display_name="Acme",
        authorization_endpoint="https://acme.example/authorize",
        token_endpoint="https://acme.example/token",
        user_info_endpoint="https://acme.example/me",
        client_id="c",
        client_secret="s",
        map_profile=by_id,
        default_scopes=(),
        transport=transport,
    )
    with pytest.raises(ExternalAuthError) as caught:
        await provider.fetch_profile(CALLBACK)
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR


async def test_oidc_keeps_the_id_token_claims_when_the_token_cannot_go_in_a_header() -> None:
    issuer = "https://sso.example"
    transport = RouteTransport(routes=discovery_routes(issuer))

    def token(_request: Request) -> Response:
        claims = {
            "iss": issuer,
            "aud": "c",
            "sub": "sso-1",
            "exp": now_seconds() + 60,
            "iat": now_seconds(),
        }
        return json_response(
            {
                "access_token": BAD_TOKEN,
                "token_type": "Bearer",
                "id_token": sign_test_id_token(claims),
            }
        )

    transport.routes[f"{issuer}/token"] = token
    transport.fallback = lambda _r: json_response({}, 404)
    provider = oidc_provider(issuer=issuer, client_id="c", transport=transport)
    profile = await provider.fetch_profile(CALLBACK)
    assert profile.subject == "sso-1"
    assert transport.count(f"{issuer}/userinfo") == 0


def test_external_auth_error_pickles() -> None:
    error = ExternalAuthError("google", ExternalAuthErrorCode.STATE_MISMATCH, "bad state")
    copy = pickle.loads(pickle.dumps(error))
    assert isinstance(copy, ExternalAuthError)
    assert copy.code is ExternalAuthErrorCode.STATE_MISMATCH
    assert copy.provider == "google"
    assert str(copy) == "[google] bad state"


def test_external_auth_error_refuses_an_unknown_code() -> None:
    with pytest.raises(ValueError, match="bogus"):
        ExternalAuthError("p", "bogus", "m")


async def test_start_refuses_a_single_string_for_scopes() -> None:
    flow = ExternalAuthFlow(provider=FACTORIES["github"](RouteTransport()))
    with pytest.raises(TypeError, match="sequence"):
        await flow.start(redirect_uri="https://app.example/cb", scopes="openid")


def test_oidc_refuses_an_unknown_azp_policy() -> None:
    with pytest.raises(ExternalAuthError) as caught:
        oidc_provider(issuer="https://sso.example", client_id="c", azp="sometimes")  # type: ignore[arg-type]
    assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION


def test_refuses_an_unknown_token_endpoint_auth_method() -> None:
    with pytest.raises(ExternalAuthError) as oidc:
        oidc_provider(
            issuer="https://sso.example",
            client_id="c",
            client_secret="s",
            token_endpoint_auth_method="none",  # type: ignore[arg-type]
        )
    with pytest.raises(ExternalAuthError) as plain:
        oauth2_provider(
            id="acme",
            display_name="Acme",
            authorization_endpoint="https://acme.example/authorize",
            token_endpoint="https://acme.example/token",
            client_id="c",
            client_secret="s",
            token_endpoint_auth_method="none",  # type: ignore[arg-type]
            map_profile=by_id,
            default_scopes=(),
        )
    assert oidc.value.code is plain.value.code is ExternalAuthErrorCode.CONFIGURATION


async def test_oidc_keeps_an_echoed_secret_out_of_the_whole_exception_chain() -> None:
    def refuse(_request: Request) -> Response:
        return json_response(
            {"error": "invalid_client", "error_description": "no client has acme-secret"}, 401
        )

    transport = RouteTransport(
        {**discovery_routes("https://sso.example"), "https://sso.example/token": refuse}
    )
    provider = oidc_provider(
        issuer="https://sso.example",
        client_id="c",
        client_secret="acme-secret",
        transport=transport,
    )
    with pytest.raises(ExternalAuthError, match=r"no client has \[REDACTED\]") as caught:
        await provider.fetch_profile(CALLBACK)
    assert "acme-secret" not in "".join(traceback.format_exception(caught.value))
