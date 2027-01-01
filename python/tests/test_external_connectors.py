"""Python-only checks on the connectors: closing, header-unsafe tokens, pickling, options."""

from __future__ import annotations

import pickle
import time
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
from udibo.oauth2.identity.external._shared import SentCredentials
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import AiohttpTransport, HttpLimits, HttpTransport, TransportError

from ._external import (
    RouteTransport,
    discovery_routes,
    json_response,
    now_seconds,
    sign_test_id_token,
    text_response,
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
    with pytest.raises(ExternalAuthError, match="needs a client_secret") as public:
        oidc_provider(
            issuer="https://sso.example",
            client_id="c",
            token_endpoint_auth_method="client_secret_post",
        )
    assert oidc.value.code is plain.value.code is ExternalAuthErrorCode.CONFIGURATION
    assert public.value.code is ExternalAuthErrorCode.CONFIGURATION


@pytest.mark.parametrize(
    "answer",
    [
        {"error_description": "no client has acme-secret"},
        {"error_description": "no client has acme%2dsecret, sent Basic YzphY21lLXNlY3JldA=="},
        {"error_description": "x" * 189 + " acme-secret"},
        {"error_description": "x" * 300 + " acme-secret"},
        {"error_uri": "https://sso.example/e?s=acme-secret"},
    ],
)
async def test_oidc_keeps_an_echoed_secret_out_of_the_whole_exception_chain(
    answer: dict[str, str],
) -> None:
    def refuse(_request: Request) -> Response:
        return json_response({"error": "invalid_client", **answer}, 401)

    transport = RouteTransport(
        {**discovery_routes("https://sso.example"), "https://sso.example/token": refuse}
    )
    provider = oidc_provider(
        issuer="https://sso.example",
        client_id="c",
        client_secret="acme-secret",
        transport=transport,
    )
    with pytest.raises(ExternalAuthError) as caught:
        await provider.fetch_profile(CALLBACK)
    assert "acme-sec" not in "".join(traceback.format_exception(caught.value))
    cause = caught.value.__cause__ or caught.value.__context__
    assert cause is None or "acme-sec" not in repr(getattr(cause, "error_uri", None))


async def test_oauth2_keeps_an_echoed_basic_header_out_of_the_error() -> None:
    def refuse(request: Request) -> Response:
        sent = request.header("authorization")
        return json_response({"error": "invalid_client", "error_description": f"got {sent}"}, 401)

    provider = oauth2_provider(
        id="acme",
        display_name="Acme",
        client_id="c",
        client_secret="acme-secret",
        authorization_endpoint="https://acme.example/authorize",
        token_endpoint="https://acme.example/token",
        token_endpoint_auth_method="client_secret_basic",
        map_profile=by_id,
        default_scopes=(),
        transport=RouteTransport({"https://acme.example/token": refuse}),
    )
    with pytest.raises(ExternalAuthError, match=r"got Basic \[REDACTED\]"):
        await provider.fetch_profile(CALLBACK)


@pytest.mark.parametrize("credential", ["acme-access-token", "acme-secret"])
async def test_oauth2_keeps_an_echoed_credential_out_of_a_failed_profile_request(
    credential: str,
) -> None:
    provider = oauth2_provider(
        id="acme",
        display_name="Acme",
        client_id="c",
        client_secret="acme-secret",
        authorization_endpoint="https://acme.example/authorize",
        token_endpoint="https://acme.example/token",
        user_info_endpoint="https://acme.example/me",
        map_profile=by_id,
        default_scopes=(),
        transport=RouteTransport(
            {
                "https://acme.example/token": lambda _: json_response(
                    {"access_token": "acme-access-token"}, 200
                ),
                "https://acme.example/me": lambda _: json_response(
                    {"message": f"no access for {credential}"}, 403
                ),
            }
        ),
    )
    with pytest.raises(ExternalAuthError, match=r"no access for \[REDACTED\]"):
        await provider.fetch_profile(CALLBACK)


class GarbledError(Exception):
    """An error that shows less than it holds, as aiohttp's ``ClientResponseError`` does."""

    def __str__(self) -> str:
        """Show the reason alone."""
        return "garbled"


@pytest.mark.parametrize("failing", ["token", "me"])
@pytest.mark.parametrize("shown", ["in the message", "in the arguments"])
async def test_oauth2_drops_a_transport_error_that_holds_a_credential(
    failing: str, shown: str
) -> None:
    def garbled(request: Request) -> Response:
        held = request.header("authorization") or request.body
        text = f"bad status line {held!r}" if shown == "in the message" else "bad status line"
        raise TransportError(text) from GarbledError("garbled", {"request": held})

    def answer(_request: Request) -> Response:
        return json_response({"access_token": "acme-access-token"}, 200)

    provider = oauth2_provider(
        id="acme",
        display_name="Acme",
        client_id="c",
        client_secret="acme-secret",
        authorization_endpoint="https://acme.example/authorize",
        token_endpoint="https://acme.example/token",
        user_info_endpoint="https://acme.example/me",
        map_profile=by_id,
        default_scopes=(),
        transport=RouteTransport(
            {
                "https://acme.example/token": garbled if failing == "token" else answer,
                "https://acme.example/me": garbled,
            }
        ),
    )
    with pytest.raises(ExternalAuthError, match="bad status line") as caught:
        await provider.fetch_profile(CALLBACK)
    assert "acme-secret" not in str(caught.value)
    assert "acme-access" not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


async def test_oauth2_keeps_the_body_of_an_unreadable_profile_out_of_the_exception_chain() -> None:
    provider = oauth2_provider(
        id="acme",
        display_name="Acme",
        client_id="c",
        client_secret="acme-secret",
        authorization_endpoint="https://acme.example/authorize",
        token_endpoint="https://acme.example/token",
        user_info_endpoint="https://acme.example/me",
        map_profile=by_id,
        default_scopes=(),
        transport=RouteTransport(
            {
                "https://acme.example/token": lambda _: json_response(
                    {"access_token": "acme-access-token"}, 200
                ),
                "https://acme.example/me": lambda _: text_response("acme-access-token"),
            }
        ),
    )
    with pytest.raises(ExternalAuthError, match="not valid JSON") as caught:
        await provider.fetch_profile(CALLBACK)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    "written",
    [
        "abc~def+ghij/kl",
        "abc%7Edef%2Bghij%2Fkl",
        "abc~def%2Bghij%2Fkl",
        "abc~def%2bghij%2fkl",
        "abc~def+ghij\\/kl",
    ],
)
def test_redacts_a_credential_however_the_provider_writes_it(written: str) -> None:
    assert SentCredentials("abc~def+ghij/kl").redact(f"sent {written}.") == "sent [REDACTED]."


@pytest.mark.parametrize("credential", ["at\\live\\0123", "at'live\\0123", "at'live\\0123\"45"])
def test_redacts_a_credential_inside_a_python_repr(credential: str) -> None:
    shown = repr({"authorization": f"Bearer {credential}"})
    redacted = SentCredentials(credential).redact(shown)
    assert redacted.strip("{}") in (
        "'authorization': 'Bearer [REDACTED]'",
        "'authorization': \"Bearer [REDACTED]\"",
    )


def test_redacts_quickly_when_the_callback_code_is_very_long() -> None:
    sent = SentCredentials("/" * 100_000)
    started = time.perf_counter()
    sent.redact("x" * 200)
    assert time.perf_counter() - started < 1
