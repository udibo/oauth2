"""Ported from ``typescript/src/identity/external/github.test.ts``.

Python takes a GitHub user ``id`` that is an integer (not a boolean) or a
non-empty string; TypeScript turns any value into text.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalAuthorizationUrlInput,
    ExternalProfile,
    ExternalProfileInput,
    github_provider,
)
from udibo.oauth2.pkce import s256_challenge
from udibo.oauth2.transport import HttpLimits

from ._external import RouteTransport, form_of, json_response, text_response

CLIENT_ID = "github-client-id"
CLIENT_SECRET = "github-client-secret"
REDIRECT_URI = "https://app.example/auth/social/github/callback"
TOKEN_URL = "https://github.com/login/oauth/access_token"
USER_URL = "https://api.github.com/user"
EMAILS_URL = "https://api.github.com/user/emails"
OCTOCAT: dict[str, object] = {
    "id": 583231,
    "login": "octocat",
    "name": "The Octocat",
    "avatar_url": "https://avatars.example/octocat.png",
    "email": None,
}


@dataclass
class GithubStub:
    token_response: object = field(
        default_factory=lambda: {"access_token": "gh-token", "token_type": "bearer"}
    )
    token_status: int | None = None
    token_body: str = ""
    user: object = field(default_factory=lambda: OCTOCAT)
    emails: object = field(default_factory=lambda: [])
    emails_status: int | None = None
    transport: RouteTransport = field(init=False)

    def __post_init__(self) -> None:
        self.transport = RouteTransport(
            routes={
                TOKEN_URL: self._token,
                USER_URL: lambda _r: json_response(self.user),
                EMAILS_URL: self._emails,
            }
        )

    def _token(self, _request: Request) -> Response:
        if self.token_status is not None:
            return text_response(self.token_body, self.token_status)
        return json_response(self.token_response)

    def _emails(self, _request: Request) -> Response:
        if self.emails_status is not None:
            return text_response("Forbidden", self.emails_status)
        return json_response(self.emails)

    @property
    def token_request(self) -> Request:
        [request] = self.transport.to(TOKEN_URL)
        return request


async def sign_in(stub: GithubStub) -> ExternalProfile:
    flow = ExternalAuthFlow(
        provider=github_provider(
            client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=stub.transport
        )
    )
    started = await flow.start(redirect_uri=REDIRECT_URI)
    authorize_url = URL(started.url)
    assert (
        authorize_url.origin + authorize_url.pathname == "https://github.com/login/oauth/authorize"
    )
    assert URLSearchParams(authorize_url.search).get("scope") == "read:user user:email"
    assert started.transient.nonce is None
    return await flow.finish(
        params=f"code=gh-code&state={started.transient.state}", transient=started.transient
    )


async def refused(stub: GithubStub) -> ExternalAuthError:
    with pytest.raises(ExternalAuthError) as caught:
        await sign_in(stub)
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    return caught.value


def test_names_the_connector() -> None:
    provider = github_provider(client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
    assert provider.id == "github"
    assert provider.display_name == "GitHub"
    assert provider.uses_pkce is True
    assert provider.uses_nonce is False


async def test_sends_no_pkce_parameters_for_an_attempt_without_a_verifier() -> None:
    stub = GithubStub()
    provider = github_provider(
        client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=stub.transport
    )
    url = URL(
        await provider.build_authorization_url(
            ExternalAuthorizationUrlInput(
                redirect_uri=REDIRECT_URI, scopes=("read:user",), state="s"
            )
        )
    )
    query = URLSearchParams(url.search)
    assert not query.has("code_challenge")
    assert not query.has("code_challenge_method")
    await provider.fetch_profile(ExternalProfileInput(code="gh-code", redirect_uri=REDIRECT_URI))
    assert "code_verifier" not in form_of(stub.token_request)


async def test_binds_the_code_with_an_s256_challenge_and_verifier() -> None:
    stub = GithubStub()
    flow = ExternalAuthFlow(
        provider=github_provider(
            client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=stub.transport
        )
    )
    started = await flow.start(redirect_uri=REDIRECT_URI)
    verifier = started.transient.code_verifier
    assert verifier is not None
    query = URLSearchParams(URL(started.url).search)
    assert query.get("code_challenge") == s256_challenge(verifier.expose())
    assert query.get("code_challenge_method") == "S256"
    await flow.finish(
        params=f"code=gh-code&state={started.transient.state}", transient=started.transient
    )
    assert form_of(stub.token_request)["code_verifier"] == verifier.expose()


async def test_selects_the_verified_primary_email() -> None:
    stub = GithubStub(
        emails=[
            {"email": "octocat@users.noreply.github.com", "primary": False, "verified": True},
            {"email": "octocat@example.com", "primary": True, "verified": True},
        ]
    )
    profile = await sign_in(stub)
    assert profile.provider == "github"
    assert profile.subject == "583231"
    assert profile.email == "octocat@example.com"
    assert profile.email_verified is True
    assert profile.name == "The Octocat"
    assert profile.picture == "https://avatars.example/octocat.png"
    assert profile.raw["login"] == "octocat"
    assert isinstance(profile.raw["emails"], list)
    request = stub.token_request
    assert request.header("accept") == "application/json"
    form = form_of(request)
    assert form["client_id"] == CLIENT_ID
    assert form["client_secret"] == CLIENT_SECRET
    assert form["code"] == "gh-code"
    assert form["redirect_uri"] == REDIRECT_URI
    for profile_request in (*stub.transport.to(USER_URL), *stub.transport.to(EMAILS_URL)):
        assert profile_request.header("authorization") == "Bearer gh-token"


async def test_reports_email_verified_false_when_the_primary_is_unverified() -> None:
    profile = await sign_in(
        GithubStub(emails=[{"email": "octocat@example.com", "primary": True, "verified": False}])
    )
    assert profile.email == "octocat@example.com"
    assert profile.email_verified is False


async def test_falls_back_to_the_public_email_unverified_when_emails_is_unavailable() -> None:
    profile = await sign_in(
        GithubStub(user={**OCTOCAT, "email": "octocat@public.example"}, emails_status=403)
    )
    assert profile.email == "octocat@public.example"
    assert profile.email_verified is False


async def test_ignores_emails_entries_that_carry_no_string_email() -> None:
    profile = await sign_in(
        GithubStub(
            emails=[
                None,
                "octocat@example.com",
                {"primary": True, "verified": True},
                {"email": "octocat@example.com", "primary": True, "verified": True},
            ]
        )
    )
    assert profile.email == "octocat@example.com"
    assert profile.email_verified is True


@pytest.mark.parametrize("emails", [[None, {"verified": True}], {"message": "Not Found"}])
async def test_falls_back_to_the_public_email_when_emails_is_malformed(emails: object) -> None:
    profile = await sign_in(
        GithubStub(user={**OCTOCAT, "email": "octocat@public.example"}, emails=emails)
    )
    assert profile.email == "octocat@public.example"
    assert profile.email_verified is False


@pytest.mark.parametrize(
    ("value", "subject"),
    [
        (7, "7"),
        ("583231", "583231"),
        (2.0, "2"),
        (2**53 - 1, str(2**53 - 1)),
        ("18446744073709551615", "18446744073709551615"),
    ],
)
async def test_takes_a_numeric_or_text_user_id(value: object, subject: str) -> None:
    assert (await sign_in(GithubStub(user={**OCTOCAT, "id": value}))).subject == subject


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        "",
        1.5,
        [1],
        "abc",
        "octocat",
        0,
        -1,
        "0583231",
        "-1",
        " 1",
        "1\n",
        "\uff11",
        2**53,
        "18446744073709551616",
        "123456789012345678901",
    ],
)
async def test_refuses_a_user_without_a_usable_id(value: object) -> None:
    await refused(GithubStub(user={**OCTOCAT, "id": value}))


async def test_does_not_request_the_email_list_when_the_user_cannot_be_read() -> None:
    stub = GithubStub(user=None)
    stub.transport.routes[USER_URL] = lambda _r: text_response("no", 401)
    await refused(stub)
    assert [request.url for request in stub.transport.requests] == [TOKEN_URL, USER_URL]


async def test_does_not_request_the_email_list_for_an_invalid_user_id() -> None:
    stub = GithubStub(user={**OCTOCAT, "id": 0})
    await refused(stub)
    assert stub.transport.count(EMAILS_URL) == 0


async def test_reads_the_user_before_the_email_list() -> None:
    stub = GithubStub()
    await sign_in(stub)
    assert [request.url for request in stub.transport.requests] == [
        TOKEN_URL,
        USER_URL,
        EMAILS_URL,
    ]


async def finish_with_iss(stub: GithubStub, iss: str) -> ExternalProfile:
    flow = ExternalAuthFlow(
        provider=github_provider(
            client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=stub.transport
        )
    )
    started = await flow.start(redirect_uri=REDIRECT_URI)
    params = URLSearchParams("")
    params.append("code", "gh-code")
    params.append("state", started.transient.state)
    params.append("iss", iss)
    return await flow.finish(params=params, transient=started.transient)


@pytest.mark.parametrize("iss", ["https://evil.example", "https://github.com/", ""])
async def test_refuses_a_callback_iss_other_than_github_before_redeeming_the_code(
    iss: str,
) -> None:
    stub = GithubStub()
    with pytest.raises(ExternalAuthError) as caught:
        await finish_with_iss(stub, iss)
    assert caught.value.code is ExternalAuthErrorCode.INVALID_CALLBACK
    assert stub.transport.requests == []


async def test_accepts_githubs_own_callback_iss() -> None:
    assert (await finish_with_iss(GithubStub(), "https://github.com")).subject == "583231"


async def test_refuses_a_user_body_that_is_not_an_object() -> None:
    await refused(GithubStub(user=["octocat"]))


async def test_wraps_a_network_failure_instead_of_leaking_it() -> None:
    class Down:
        async def send(self, request: Request, limits: HttpLimits, /) -> Response:
            raise OSError("network down")

    flow = ExternalAuthFlow(
        provider=github_provider(client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=Down())
    )
    started = await flow.start(redirect_uri=REDIRECT_URI)
    with pytest.raises(ExternalAuthError) as caught:
        await flow.finish(
            params=f"code=gh-code&state={started.transient.state}", transient=started.transient
        )
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "[github]" in str(caught.value)


async def test_keeps_the_upstream_body_when_the_token_endpoint_fails() -> None:
    error = await refused(GithubStub(token_status=502, token_body="upstream unavailable"))
    assert "HTTP 502" in str(error)
    assert "upstream unavailable" in str(error)


async def test_surfaces_a_token_endpoint_error_body_diagnosably() -> None:
    error = await refused(
        GithubStub(
            token_response={
                "error": "bad_verification_code",
                "error_description": "The code passed is incorrect or expired.",
            }
        )
    )
    message = str(error)
    assert "[github]" in message
    assert "bad_verification_code" in message
    assert "The code passed is incorrect or expired." in message
    assert "start" in message
