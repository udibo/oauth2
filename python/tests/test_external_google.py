"""Ported from ``typescript/src/identity/external/google.test.ts``."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest
from ada_url import URLSearchParams

from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external import (
    AzpPolicy,
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalProfile,
    google_provider,
)

from ._external import (
    RouteTransport,
    form_of,
    json_response,
    now_seconds,
    sign_test_id_token,
    test_jwks,
    text_response,
)

CLIENT_ID = "google-client-id"
CLIENT_SECRET = "google-client-secret"
REDIRECT_URI = "https://app.example/auth/social/google/callback"
GOOGLE = "https://accounts.google.com"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"


@dataclass
class GoogleStub:
    claims: dict[str, object]
    userinfo: dict[str, object] | None = None
    advertises_iss: bool = False
    nonce: str | None = None
    transport: RouteTransport = field(init=False)

    def __post_init__(self) -> None:
        document: dict[str, object] = {
            "issuer": GOOGLE,
            "authorization_endpoint": f"{GOOGLE}/o/oauth2/v2/auth",
            "token_endpoint": TOKEN_URL,
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
        }
        if self.advertises_iss:
            document["authorization_response_iss_parameter_supported"] = True
        if self.userinfo is not None:
            document["userinfo_endpoint"] = USERINFO_URL
        self.transport = RouteTransport(
            routes={
                f"{GOOGLE}/.well-known/oauth-authorization-server": lambda _r: text_response(
                    "Not Found", 404
                ),
                f"{GOOGLE}/.well-known/openid-configuration": lambda _r: json_response(document),
                TOKEN_URL: self._token,
                "https://www.googleapis.com/oauth2/v3/certs": lambda _r: json_response(test_jwks()),
                USERINFO_URL: lambda _r: json_response(self.userinfo),
            }
        )

    def _token(self, _request: Request) -> Response:
        claims = {
            "iss": GOOGLE,
            "aud": CLIENT_ID,
            "exp": now_seconds() + 3600,
            "iat": now_seconds(),
            "nonce": self.nonce,
            **self.claims,
        }
        return json_response(
            {
                "token_type": "Bearer",
                "access_token": "google-access-token",
                "expires_in": 3600,
                "id_token": sign_test_id_token(claims),
            }
        )

    @property
    def token_calls(self) -> int:
        return self.transport.count(TOKEN_URL)


async def sign_in(
    stub: GoogleStub, azp: AzpPolicy = AzpPolicy.CONDITIONAL, iss: str | None = None
) -> ExternalProfile:
    flow = ExternalAuthFlow(
        provider=google_provider(
            client_id=CLIENT_ID, client_secret=CLIENT_SECRET, transport=stub.transport, azp=azp
        )
    )
    started = await flow.start(redirect_uri=REDIRECT_URI)
    assert started.url.startswith(f"{GOOGLE}/o/oauth2/v2/auth?")
    stub.nonce = started.transient.nonce
    params = URLSearchParams("")
    params.append("code", "google-code")
    params.append("state", started.transient.state)
    if iss is not None:
        params.append("iss", iss)
    return await flow.finish(params=params, transient=started.transient)


async def refused(stub: GoogleStub, iss: str | None = None) -> ExternalAuthError:
    with pytest.raises(ExternalAuthError) as caught:
        await sign_in(stub, iss=iss)
    return caught.value


def test_names_the_connector() -> None:
    provider = google_provider(client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
    assert provider.id == "google"
    assert provider.display_name == "Google"
    assert tuple(provider.default_scopes) == ("openid", "email", "profile")


async def test_maps_google_claims_and_keeps_hd_in_raw() -> None:
    stub = GoogleStub(
        claims={
            "sub": "g-123",
            "email": "ada@example.com",
            "email_verified": True,
            "name": "Ada Lovelace",
            "given_name": "Ada",
            "family_name": "Lovelace",
            "picture": "https://img.example/ada.png",
            "hd": "example.com",
        }
    )
    profile = await sign_in(stub)
    assert profile.provider == "google"
    assert profile.subject == "g-123"
    assert profile.email == "ada@example.com"
    assert profile.email_verified is True
    assert profile.name == "Ada Lovelace"
    assert profile.given_name == "Ada"
    assert profile.family_name == "Lovelace"
    assert profile.picture == "https://img.example/ada.png"
    assert profile.raw["hd"] == "example.com"
    [token_request] = stub.transport.to(TOKEN_URL)
    authorization = token_request.header("authorization")
    assert authorization is not None
    assert authorization.startswith("Basic ")
    form = form_of(token_request)
    assert form["code"] == "google-code"
    assert form["redirect_uri"] == REDIRECT_URI
    assert form["code_verifier"]


async def test_maps_email_verified_false() -> None:
    stub = GoogleStub(
        claims={"sub": "g-456", "email": "grace@example.com", "email_verified": False}
    )
    profile = await sign_in(stub)
    assert profile.email == "grace@example.com"
    assert profile.email_verified is False


@pytest.mark.parametrize("value", [None, "true", 1])
async def test_treats_email_verified_as_false_unless_it_is_true(value: object) -> None:
    claims: dict[str, object] = {"sub": "g-789", "email": "joan@example.com"}
    if value is not None:
        claims["email_verified"] = value
    assert (await sign_in(GoogleStub(claims=claims))).email_verified is False


async def test_rejects_an_expired_id_token() -> None:
    error = await refused(
        GoogleStub(claims={"sub": "g-exp", "email": "old@example.com", "exp": now_seconds() - 3600})
    )
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "expired" in str(error)


async def test_rejects_multiple_audiences_and_a_foreign_azp() -> None:
    error = await refused(
        GoogleStub(
            claims={
                "sub": "g-azp",
                "email": "azp@example.com",
                "aud": [CLIENT_ID, "another-client"],
                "azp": "another-client",
            }
        )
    )
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "azp" in str(error)


async def test_accepts_a_cross_client_azp_when_the_config_opts_out() -> None:
    stub = GoogleStub(
        claims={
            "sub": "g-cross-client",
            "email": "cross@example.com",
            "azp": "another-client-of-the-same-project",
        }
    )
    assert (await sign_in(stub, azp=AzpPolicy.IGNORE)).subject == "g-cross-client"


async def test_accepts_a_single_element_aud_array_with_no_azp() -> None:
    stub = GoogleStub(
        claims={
            "sub": "g-single-aud",
            "email": "single@example.com",
            "email_verified": True,
            "aud": [CLIENT_ID],
        }
    )
    profile = await sign_in(stub)
    assert profile.subject == "g-single-aud"
    assert profile.email == "single@example.com"


async def test_merges_userinfo_claims_when_the_sub_matches() -> None:
    stub = GoogleStub(
        claims={
            "sub": "g-123",
            "email": "ada@example.com",
            "email_verified": True,
            "picture": "https://img.example/stale.png",
        },
        userinfo={"sub": "g-123", "picture": "https://img.example/fresh.png", "locale": "en-GB"},
    )
    profile = await sign_in(stub)
    assert profile.picture == "https://img.example/fresh.png"
    assert profile.raw["locale"] == "en-GB"
    assert profile.email == "ada@example.com"


async def test_refuses_userinfo_whose_sub_does_not_match() -> None:
    error = await refused(
        GoogleStub(
            claims={"sub": "g-123", "email": "ada@example.com", "email_verified": True},
            userinfo={"sub": "g-999", "email": "attacker@example.com"},
        )
    )
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "attacker@example.com" not in str(error)


async def test_verifies_a_different_userinfo_address_only_when_userinfo_says_so() -> None:
    profile = await sign_in(
        GoogleStub(
            claims={"sub": "g-123", "email": "ada@example.com", "email_verified": True},
            userinfo={"sub": "g-123", "email": "ada@new.example"},
        )
    )
    assert profile.email == "ada@new.example"
    assert profile.email_verified is False


async def test_keeps_the_id_tokens_verification_when_userinfo_repeats_its_address() -> None:
    profile = await sign_in(
        GoogleStub(
            claims={"sub": "g-123", "email": "ada@example.com", "email_verified": True},
            userinfo={"sub": "g-123", "email": "ada@example.com"},
        )
    )
    assert profile.email == "ada@example.com"
    assert profile.email_verified is True


async def test_takes_a_userinfo_address_with_its_own_verification() -> None:
    profile = await sign_in(
        GoogleStub(
            claims={"sub": "g-123", "email": "ada@example.com", "email_verified": False},
            userinfo={"sub": "g-123", "email": "ada@new.example", "email_verified": True},
        )
    )
    assert profile.email == "ada@new.example"
    assert profile.email_verified is True


async def test_keeps_the_id_tokens_pair_when_userinfo_sends_email_verified_alone() -> None:
    profile = await sign_in(
        GoogleStub(
            claims={"sub": "g-123", "email": "ada@example.com", "email_verified": False},
            userinfo={"sub": "g-123", "email_verified": True},
        )
    )
    assert profile.email == "ada@example.com"
    assert profile.email_verified is False


async def test_keeps_the_id_tokens_protocol_claims_over_userinfo() -> None:
    profile = await sign_in(
        GoogleStub(
            claims={"sub": "g-123"},
            userinfo={"sub": "g-123", "iss": "https://evil.example", "aud": "other"},
        )
    )
    assert profile.raw["iss"] == GOOGLE
    assert profile.raw["aud"] != "other"


async def test_refuses_a_callback_iss_naming_another_issuer() -> None:
    stub = GoogleStub(claims={"sub": "g-mixup"})
    error = await refused(stub, iss="https://evil.example")
    assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
    assert "[google]" in str(error)
    assert stub.token_calls == 0


async def test_refuses_a_missing_callback_iss_once_discovery_advertises_it() -> None:
    stub = GoogleStub(claims={"sub": "g-no-iss"}, advertises_iss=True)
    error = await refused(stub)
    assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
    assert stub.token_calls == 0


async def test_accepts_a_callback_iss_of_accounts_google_com() -> None:
    stub = GoogleStub(claims={"sub": "g-iss"}, advertises_iss=True)
    assert (await sign_in(stub, iss=GOOGLE)).subject == "g-iss"
