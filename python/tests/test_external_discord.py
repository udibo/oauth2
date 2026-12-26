"""Ported from ``typescript/src/identity/external/discord.test.ts``."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalProfile,
    discord_provider,
)
from udibo.oauth2.transport import HttpLimits

from ._external import RouteTransport, form_of, json_response, text_response

CLIENT_ID = "discord-client-id"
CLIENT_SECRET = "discord-client-secret"
REDIRECT_URI = "https://app.example/auth/social/discord/callback"
TOKEN_URL = "https://discord.com/api/oauth2/token"
USER_URL = "https://discord.com/api/users/@me"
DISCORD_USER: dict[str, object] = {
    "id": "80351110224678912",
    "username": "nelly",
    "global_name": "Nelly",
    "avatar": "8342729096ea3675442027381ff50dfe",
    "email": "nelly@example.com",
    "verified": True,
}


@dataclass
class DiscordStub:
    token_response: object = field(
        default_factory=lambda: {"access_token": "discord-token", "token_type": "Bearer"}
    )
    token_status: int | None = None
    user: object = field(default_factory=lambda: DISCORD_USER)
    user_status: int | None = None
    transport: RouteTransport = field(init=False)

    def __post_init__(self) -> None:
        self.transport = RouteTransport(routes={TOKEN_URL: self._token, USER_URL: self._user})

    def _token(self, _request: Request) -> Response:
        if self.token_status is not None:
            return text_response("bad", self.token_status)
        return json_response(self.token_response)

    def _user(self, _request: Request) -> Response:
        if self.user_status is not None:
            return text_response("nope", self.user_status)
        return json_response(self.user)


async def sign_in(stub: DiscordStub) -> ExternalProfile:
    flow = ExternalAuthFlow(
        provider=discord_provider(
            client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=stub.transport
        )
    )
    started = await flow.start(redirect_uri=REDIRECT_URI)
    url = URL(started.url)
    assert url.origin + url.pathname == "https://discord.com/api/oauth2/authorize"
    query = URLSearchParams(url.search)
    assert query.get("response_type") == "code"
    assert query.get("client_id") == CLIENT_ID
    assert query.get("redirect_uri") == REDIRECT_URI
    assert query.get("scope") == "identify email"
    assert query.get("state") == started.transient.state
    assert query.get("code_challenge_method") == "S256"
    assert started.transient.code_verifier is not None
    assert started.transient.nonce is None
    return await flow.finish(
        params=f"code=discord-code&iss=https%3A%2F%2Fdiscord.com&state={started.transient.state}",
        transient=started.transient,
    )


async def refused(stub: DiscordStub) -> ExternalAuthError:
    with pytest.raises(ExternalAuthError) as caught:
        await sign_in(stub)
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    return caught.value


async def test_builds_the_profile_and_exchanges_via_client_secret_post() -> None:
    stub = DiscordStub()
    profile = await sign_in(stub)
    assert profile.provider == "discord"
    assert profile.subject == "80351110224678912"
    assert profile.email == "nelly@example.com"
    assert profile.email_verified is True
    assert profile.name == "Nelly"
    assert profile.picture == (
        "https://cdn.discordapp.com/avatars/80351110224678912/8342729096ea3675442027381ff50dfe.png"
    )
    assert profile.raw["username"] == "nelly"
    [token_request] = stub.transport.to(TOKEN_URL)
    assert token_request.header("authorization") is None
    form = form_of(token_request)
    assert form["grant_type"] == "authorization_code"
    assert form["client_id"] == CLIENT_ID
    assert form["client_secret"] == CLIENT_SECRET
    assert form["code"] == "discord-code"
    assert form["redirect_uri"] == REDIRECT_URI
    [user_request] = stub.transport.to(USER_URL)
    assert user_request.header("authorization") == "Bearer discord-token"


async def test_falls_back_to_the_username_when_global_name_is_absent() -> None:
    user = {key: value for key, value in DISCORD_USER.items() if key != "global_name"}
    assert (await sign_in(DiscordStub(user=user))).name == "nelly"


async def test_reports_email_verified_false_when_discord_has_not_verified_it() -> None:
    profile = await sign_in(DiscordStub(user={**DISCORD_USER, "verified": False}))
    assert profile.email == "nelly@example.com"
    assert profile.email_verified is False


async def test_uses_an_animated_avatars_gif_extension() -> None:
    profile = await sign_in(DiscordStub(user={**DISCORD_USER, "avatar": "a_1234567890"}))
    assert profile.picture is not None
    assert ".gif" in profile.picture


@pytest.mark.parametrize("avatar", ["../../evil", "A1B2", "a_", "abc?x=1", "", "abc\n", "a" * 65])
async def test_gives_no_picture_for_an_avatar_that_is_not_a_hex_image_hash(avatar: str) -> None:
    assert (await sign_in(DiscordStub(user={**DISCORD_USER, "avatar": avatar}))).picture is None


async def test_gives_no_picture_for_a_user_id_that_is_not_digits() -> None:
    profile = await sign_in(DiscordStub(user={**DISCORD_USER, "id": "../80351110224678912"}))
    assert profile.subject == "../80351110224678912"
    assert profile.picture is None


async def test_refuses_a_wrong_callback_iss_before_redeeming_the_code() -> None:
    stub = DiscordStub()
    flow = ExternalAuthFlow(
        provider=discord_provider(
            client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=stub.transport
        )
    )
    started = await flow.start(redirect_uri=REDIRECT_URI)
    with pytest.raises(ExternalAuthError) as caught:
        await flow.finish(
            params=f"code=c&state={started.transient.state}&iss=https%3A%2F%2Fwrong.example",
            transient=started.transient,
        )
    assert caught.value.code is ExternalAuthErrorCode.INVALID_CALLBACK
    assert stub.transport.requests == []


async def test_leaves_the_picture_out_without_an_avatar() -> None:
    assert (await sign_in(DiscordStub(user={**DISCORD_USER, "avatar": None}))).picture is None


async def test_surfaces_a_token_endpoint_failure_diagnosably() -> None:
    error = await refused(DiscordStub(token_status=401))
    assert "[discord]" in str(error)
    assert "401" in str(error)


async def test_surfaces_a_missing_access_token_diagnosably() -> None:
    assert "invalid_grant" in str(
        await refused(DiscordStub(token_response={"error": "invalid_grant"}))
    )


async def test_surfaces_a_profile_endpoint_failure_diagnosably() -> None:
    assert "[discord]" in str(await refused(DiscordStub(user_status=403)))


@pytest.mark.parametrize("user", [{**DISCORD_USER, "id": 803}, {"username": "nelly"}])
async def test_refuses_a_profile_without_a_text_id(user: object) -> None:
    assert "subject" in str(await refused(DiscordStub(user=user)))


async def test_wraps_a_network_failure_instead_of_leaking_it() -> None:
    class Down:
        async def send(self, request: Request, limits: HttpLimits, /) -> Response:
            raise OSError("network down")

    flow = ExternalAuthFlow(
        provider=discord_provider(
            client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=Down()
        )
    )
    started = await flow.start(redirect_uri=REDIRECT_URI)
    with pytest.raises(ExternalAuthError) as caught:
        await flow.finish(
            params=f"code=discord-code&iss=https%3A%2F%2Fdiscord.com&state={started.transient.state}",
            transient=started.transient,
        )
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "[discord]" in str(caught.value)
