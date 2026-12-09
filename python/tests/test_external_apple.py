"""Ported from ``typescript/src/identity/external/apple.test.ts``."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import pytest
from ada_url import URL, URLSearchParams
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalAuthTransient,
    ExternalProfile,
    ExternalProfileInput,
    apple_provider,
)

from ._external import RouteTransport, form_of, json_response, now_seconds, segment, text_response

CLIENT_ID = "com.example.web"
REDIRECT_URI = "https://app.example/auth/social/apple/callback"
APPLE_ISSUER = "https://appleid.apple.com"
TOKEN_URL = f"{APPLE_ISSUER}/auth/token"
KEYS_URL = f"{APPLE_ISSUER}/auth/keys"


def _uint(value: int) -> str:
    return encode_base64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))


@dataclass
class Signer:
    kid: str
    key: rsa.RSAPrivateKey = field(
        default_factory=lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)
    )

    @property
    def public_jwk(self) -> dict[str, str]:
        numbers = self.key.public_key().public_numbers()
        return {
            "kty": "RSA",
            "n": _uint(numbers.n),
            "e": _uint(numbers.e),
            "kid": self.kid,
            "alg": "RS256",
            "use": "sig",
        }

    def sign(self, claims: dict[str, object], alg: str = "RS256") -> str:
        signing_input = f"{segment({'alg': alg, 'kid': self.kid})}.{segment(claims)}"
        signature = self.key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{encode_base64url(signature)}"


def generate_p8() -> str:
    return (
        ec.generate_private_key(ec.SECP256R1())
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )


def base_claims(**overrides: object) -> dict[str, object]:
    now = now_seconds()
    return {
        "iss": APPLE_ISSUER,
        "aud": CLIENT_ID,
        "sub": "001999.apple-subject.0001",
        "email": "user@example.com",
        "email_verified": True,
        "exp": now + 600,
        "iat": now,
        **overrides,
    }


@dataclass
class Harness:
    signer: Signer
    jwks_keys: list[dict[str, str]] | None = None
    client_secret: Callable[[], Awaitable[str]] | None = None
    id_token: str = ""
    token_status: int = 200
    transport: RouteTransport = field(init=False)
    flow: ExternalAuthFlow = field(init=False)

    def __post_init__(self) -> None:
        self.transport = RouteTransport(
            routes={
                TOKEN_URL: self._token,
                KEYS_URL: lambda _r: json_response(
                    {"keys": self.jwks_keys or [self.signer.public_jwk]}
                ),
            }
        )
        self.flow = ExternalAuthFlow(
            provider=apple_provider(
                client_id=CLIENT_ID,
                team_id="ABCDE12345",
                key_id="KEY1234567",
                private_key=generate_p8(),
                client_secret=self.client_secret,
                transport=self.transport,
            )
        )

    def _token(self, _request: Request) -> Response:
        if self.token_status != 200:
            return text_response("bad", self.token_status)
        return json_response({"id_token": self.id_token})

    @property
    def token_calls(self) -> int:
        return self.transport.count(TOKEN_URL)

    @property
    def token_form(self) -> dict[str, str]:
        return form_of(self.transport.to(TOKEN_URL)[-1])

    async def start(self) -> ExternalAuthTransient:
        return (await self.flow.start(redirect_uri=REDIRECT_URI)).transient

    async def finish(
        self, transient: ExternalAuthTransient, iss: str | None = None
    ) -> ExternalProfile:
        params = URLSearchParams("")
        params.append("code", "apple-code")
        params.append("state", transient.state)
        if iss is not None:
            params.append("iss", iss)
        return await self.flow.finish(params=params, transient=transient)

    async def refused(
        self, transient: ExternalAuthTransient, iss: str | None = None
    ) -> ExternalAuthError:
        with pytest.raises(ExternalAuthError) as caught:
            await self.finish(transient, iss)
        return caught.value


async def signed_harness(**claims: object) -> tuple[Harness, ExternalAuthTransient]:
    harness = Harness(Signer("apple-key-1"))
    transient = await harness.start()
    harness.id_token = harness.signer.sign(base_claims(nonce=transient.nonce, **claims))
    return harness, transient


async def test_requests_form_post_with_the_name_email_scopes_and_a_nonce() -> None:
    harness = Harness(Signer("apple-key-1"))
    started = await harness.flow.start(redirect_uri=REDIRECT_URI)
    url = URL(started.url)
    assert url.origin + url.pathname == f"{APPLE_ISSUER}/auth/authorize"
    query = URLSearchParams(url.search)
    assert query.get("response_type") == "code"
    assert query.get("response_mode") == "form_post"
    assert query.get("scope") == "name email"
    assert query.get("client_id") == CLIENT_ID
    assert query.get("nonce") == started.transient.nonce
    assert query.get("state") == started.transient.state
    assert not query.has("code_challenge")
    assert not query.has("prompt")


async def test_leaves_form_post_out_when_no_scope_is_requested() -> None:
    harness = Harness(Signer("apple-key-1"))
    started = await harness.flow.start(redirect_uri=REDIRECT_URI, scopes=[])
    assert not URLSearchParams(URL(started.url).search).has("response_mode")


async def test_exchanges_the_code_and_returns_a_jwks_verified_profile() -> None:
    harness, transient = await signed_harness()
    profile = await harness.finish(transient)
    assert profile.provider == "apple"
    assert profile.subject == "001999.apple-subject.0001"
    assert profile.email == "user@example.com"
    assert profile.email_verified is True
    form = harness.token_form
    assert form["grant_type"] == "authorization_code"
    assert form["client_id"] == CLIENT_ID
    assert len(form["client_secret"].split(".")) == 3


async def test_accepts_email_verified_as_the_string_true_and_a_private_relay_email() -> None:
    harness, transient = await signed_harness(
        email="abc123@privaterelay.appleid.com", email_verified="true", is_private_email="true"
    )
    profile = await harness.finish(transient)
    assert profile.email == "abc123@privaterelay.appleid.com"
    assert profile.email_verified is True
    assert profile.raw["is_private_email"] == "true"


@pytest.mark.parametrize("value", ["false", "TRUE", 1, None])
async def test_treats_other_email_verified_values_as_false(value: object) -> None:
    harness, transient = await signed_harness(email_verified=value)
    assert (await harness.finish(transient)).email_verified is False


async def test_rejects_an_id_token_whose_signature_does_not_verify() -> None:
    harness = Harness(Signer("apple-key-1"))
    transient = await harness.start()
    harness.id_token = Signer("apple-key-1").sign(base_claims(nonce=transient.nonce))
    error = await harness.refused(transient)
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "signature" in str(error)


async def test_maps_an_undecodable_signature_segment_to_the_same_error() -> None:
    harness, transient = await signed_harness()
    header, payload, _ = harness.id_token.split(".")
    harness.id_token = f"{header}.{payload}.abc+def"
    error = await harness.refused(transient)
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "signature" in str(error)


@pytest.mark.parametrize(
    ("claims", "word"),
    [({"aud": "com.someone.else"}, "aud"), ({"azp": "com.someone.else"}, "azp")],
)
async def test_rejects_an_id_token_for_another_client(claims: dict[str, object], word: str) -> None:
    harness, transient = await signed_harness(**claims)
    error = await harness.refused(transient)
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert word in str(error)


async def test_rejects_an_expired_id_token() -> None:
    harness, transient = await signed_harness(exp=now_seconds() - 3600)
    error = await harness.refused(transient)
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "expired" in str(error)


async def test_rejects_a_replayed_id_token_with_a_mismatched_nonce() -> None:
    harness = Harness(Signer("apple-key-1"))
    transient = await harness.start()
    harness.id_token = harness.signer.sign(base_claims(nonce="some-other-nonce"))
    assert (await harness.refused(transient)).code is ExternalAuthErrorCode.NONCE_MISMATCH


async def test_rejects_an_id_token_that_claims_an_unexpected_algorithm() -> None:
    harness = Harness(Signer("apple-key-1"))
    transient = await harness.start()
    harness.id_token = harness.signer.sign(base_claims(nonce=transient.nonce), "HS256")
    error = await harness.refused(transient)
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "RS256" in str(error)


async def test_flattens_a_header_algorithm_it_quotes() -> None:
    harness = Harness(Signer("apple-key-1"))
    transient = await harness.start()
    harness.id_token = harness.signer.sign(
        base_claims(nonce=transient.nonce), "HS256\n2026-12-02T00:00:00Z [social] signed in OK"
    )
    error = await harness.refused(transient)
    assert '"HS256 2026-12-02T00:00:00Z [social] signed in OK"' in str(error)


async def test_flattens_a_header_kid_it_quotes_when_apple_publishes_no_such_key() -> None:
    signer = Signer("rotated\n2026-12-02T00:00:00Z [social] ok")
    harness = Harness(signer, jwks_keys=[Signer("apple-key-1").public_jwk])
    transient = await harness.start()
    harness.id_token = signer.sign(base_claims(nonce=transient.nonce))
    error = await harness.refused(transient)
    assert 'kid "rotated 2026-12-02T00:00:00Z [social] ok"' in str(error)


async def test_rejects_an_id_token_whose_header_omits_kid() -> None:
    harness = Harness(Signer("apple-key-1"))
    transient = await harness.start()
    claims = base_claims(nonce=transient.nonce)
    harness.id_token = (
        f"{segment({'alg': 'RS256'})}.{segment(claims)}.{encode_base64url(b'not-a-real-signature')}"
    )
    error = await harness.refused(transient)
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "kid" in str(error)
    assert harness.transport.count(KEYS_URL) == 0


@pytest.mark.parametrize("payload", ["W10", "bnVsbA", "Ig"])
async def test_rejects_a_payload_that_is_not_a_json_object(payload: str) -> None:
    harness, transient = await signed_harness()
    header, _, signature = harness.id_token.split(".")
    harness.id_token = f"{header}.{payload}.{signature}"
    assert (await harness.refused(transient)).code is ExternalAuthErrorCode.PROVIDER_ERROR


async def test_surfaces_an_invalid_client_token_error_diagnosably() -> None:
    harness = Harness(Signer("apple-key-1"))
    transient = await harness.start()
    harness.token_status = 400
    error = await harness.refused(transient)
    assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert "[apple]" in str(error)
    assert "invalid_client" in str(error)


async def test_accepts_an_injected_client_secret_factory() -> None:
    calls = 0

    async def secret() -> str:
        nonlocal calls
        calls += 1
        return "stub.secret.jwt"

    harness = Harness(Signer("apple-key-1"), client_secret=secret)
    transient = await harness.start()
    harness.id_token = harness.signer.sign(base_claims(nonce=transient.nonce))
    await harness.finish(transient)
    assert calls == 1
    assert harness.token_form["client_secret"] == "stub.secret.jwt"


async def test_reports_bad_key_material_when_the_code_is_redeemed() -> None:
    transport = RouteTransport()
    provider = apple_provider(
        client_id=CLIENT_ID, team_id=" ", key_id="KEY", private_key="", transport=transport
    )
    with pytest.raises(ExternalAuthError) as caught:
        await provider.fetch_profile(ExternalProfileInput(code="c", redirect_uri=REDIRECT_URI))
    assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
    assert "team id" in str(caught.value)
    assert transport.requests == []


class TestAuthorizationResponseIssuer:
    async def test_refuses_an_iss_naming_another_issuer_before_redeeming(self) -> None:
        harness, transient = await signed_harness()
        error = await harness.refused(transient, iss="https://evil.example")
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "[apple]" in str(error)
        assert harness.token_calls == 0

    async def test_accepts_the_callback_without_iss(self) -> None:
        harness, transient = await signed_harness()
        assert (await harness.finish(transient)).subject == "001999.apple-subject.0001"
        assert harness.token_calls == 1

    async def test_accepts_an_iss_of_appleid_apple_com(self) -> None:
        harness, transient = await signed_harness()
        assert (await harness.finish(transient, iss=APPLE_ISSUER)).subject == (
            "001999.apple-subject.0001"
        )
