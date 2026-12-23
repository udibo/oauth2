"""Ported from ``typescript/src/identity/external/apple-client-secret.test.ts``.

A ``timedelta`` cannot be NaN, so ``rejects a NaN TTL`` checks a TTL that is
not a whole number of seconds instead, which Python refuses.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from udibo.oauth2 import Secret
from udibo.oauth2._crypto.encoding import decode_base64url
from udibo.oauth2.identity.external import (
    APPLE_AUDIENCE,
    APPLE_CLIENT_SECRET_MAX_TTL,
    ExternalAuthError,
    ExternalAuthErrorCode,
    create_apple_client_secret_factory,
    generate_apple_client_secret,
)
from udibo.oauth2.testing import ManualClock

TEAM_ID = "ABCDE12345"
KEY_ID = "KEY1234567"
CLIENT_ID = "com.example.web"


def generate_p8(curve: ec.EllipticCurve | None = None) -> tuple[str, ec.EllipticCurvePublicKey]:
    key = ec.generate_private_key(curve or ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return pem, key.public_key()


def decode_segment(segment: str) -> dict[str, object]:
    value = json.loads(decode_base64url(segment))
    assert isinstance(value, dict)
    return value  # pyright: ignore[reportUnknownVariableType]


def configuration_error(**options: object) -> ExternalAuthError:
    settings: dict[str, object] = {"team_id": TEAM_ID, "key_id": KEY_ID, "client_id": CLIENT_ID}
    settings.update(options)
    with pytest.raises(ExternalAuthError) as caught:
        generate_apple_client_secret(**settings)  # type: ignore[arg-type]
    assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
    assert caught.value.provider == "apple"
    return caught.value


class TestGenerateAppleClientSecret:
    @pytest.mark.parametrize("wrap", [str, Secret])
    def test_signs_an_es256_jwt_verifiable_by_the_public_key(self, wrap: type) -> None:
        pem, public_key = generate_p8()
        clock = ManualClock(datetime(2026, 1, 1, tzinfo=UTC))
        jwt = generate_apple_client_secret(
            team_id=TEAM_ID, key_id=KEY_ID, client_id=CLIENT_ID, private_key=wrap(pem), clock=clock
        )
        header_part, payload_part, signature_part = jwt.split(".")
        assert decode_segment(header_part) == {"alg": "ES256", "kid": KEY_ID}
        payload = decode_segment(payload_part)
        assert payload["iss"] == TEAM_ID
        assert payload["sub"] == CLIENT_ID
        assert payload["aud"] == APPLE_AUDIENCE
        assert payload["iat"] == int(clock.now().timestamp())
        assert isinstance(payload["exp"], int)
        assert isinstance(payload["iat"], int)
        assert 0 < payload["exp"] - payload["iat"] <= APPLE_CLIENT_SECRET_MAX_TTL.total_seconds()
        raw = decode_base64url(signature_part)
        assert len(raw) == 64
        signature = encode_dss_signature(
            int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        )
        public_key.verify(
            signature, f"{header_part}.{payload_part}".encode(), ec.ECDSA(hashes.SHA256())
        )
        with pytest.raises(InvalidSignature):
            public_key.verify(signature, b"other", ec.ECDSA(hashes.SHA256()))

    def test_accepts_the_bare_base64_body_of_the_key(self) -> None:
        pem, _ = generate_p8()
        body = "".join(line for line in pem.splitlines() if "PRIVATE KEY" not in line)
        jwt = generate_apple_client_secret(
            team_id=TEAM_ID, key_id=KEY_ID, client_id=CLIENT_ID, private_key=body
        )
        assert len(jwt.split(".")) == 3

    def test_signs_at_exactly_the_cap(self) -> None:
        pem, _ = generate_p8()
        jwt = generate_apple_client_secret(
            team_id=TEAM_ID,
            key_id=KEY_ID,
            client_id=CLIENT_ID,
            private_key=pem,
            expires_in=APPLE_CLIENT_SECRET_MAX_TTL,
        )
        payload = decode_segment(jwt.split(".")[1])
        assert payload["exp"] - payload["iat"] == APPLE_CLIENT_SECRET_MAX_TTL.total_seconds()  # type: ignore[operator]

    def test_rejects_a_ttl_over_apples_six_month_cap(self) -> None:
        pem, _ = generate_p8()
        error = configuration_error(
            private_key=pem, expires_in=APPLE_CLIENT_SECRET_MAX_TTL + timedelta(seconds=1)
        )
        assert "6 months" in str(error)

    @pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1), timedelta(seconds=1.5)])
    def test_rejects_a_ttl_that_is_not_a_positive_whole_number_of_seconds(
        self, ttl: timedelta
    ) -> None:
        pem, _ = generate_p8()
        assert "TTL" in str(configuration_error(private_key=pem, expires_in=ttl))

    @pytest.mark.parametrize(
        ("field", "name"),
        [("team_id", "team id"), ("key_id", "key id"), ("client_id", "Services ID")],
    )
    def test_names_an_empty_id(self, field: str, name: str) -> None:
        pem, _ = generate_p8()
        assert name in str(configuration_error(private_key=pem, **{field: "  "}))

    @pytest.mark.parametrize(
        "pem",
        [
            "-----BEGIN PRIVATE KEY-----\n@@@not base64@@@\n-----END PRIVATE KEY-----",
            "",
            "bm90IGEga2V5",
        ],
    )
    def test_rejects_a_malformed_private_key(self, pem: str) -> None:
        assert ".p8" in str(configuration_error(private_key=pem))

    def test_rejects_a_wrong_curve_key(self) -> None:
        pem, _ = generate_p8(ec.SECP384R1())
        assert "P-256" in str(configuration_error(private_key=pem))


class TestCreateAppleClientSecretFactory:
    async def test_caches_the_secret_and_re_signs_only_near_expiry(self) -> None:
        clock = ManualClock(datetime.fromtimestamp(1_700_000_000, UTC))
        pem, _ = generate_p8()
        factory = create_apple_client_secret_factory(
            team_id=TEAM_ID,
            key_id=KEY_ID,
            client_id=CLIENT_ID,
            private_key=pem,
            expires_in=timedelta(hours=1),
            renew_before=timedelta(minutes=10),
            clock=clock,
        )
        first = await factory()
        assert await factory() is first
        clock.advance(timedelta(seconds=2_999))
        assert await factory() is first
        clock.advance(timedelta(seconds=1))
        assert await factory() != first

    async def test_re_signs_on_every_call_when_the_window_covers_the_ttl(self) -> None:
        clock = ManualClock(datetime.fromtimestamp(1_700_000_000, UTC))
        pem, _ = generate_p8()
        eager = create_apple_client_secret_factory(
            team_id=TEAM_ID,
            key_id=KEY_ID,
            client_id=CLIENT_ID,
            private_key=pem,
            expires_in=timedelta(hours=1),
            renew_before=timedelta(hours=1, seconds=10),
            clock=clock,
        )
        first = await eager()
        clock.advance(timedelta(seconds=1.1))
        assert await eager() != first

    async def test_surfaces_bad_key_material_as_a_configuration_error(self) -> None:
        factory = create_apple_client_secret_factory(
            team_id=TEAM_ID, key_id=KEY_ID, client_id=CLIENT_ID, private_key="not a key"
        )
        with pytest.raises(ExternalAuthError) as caught:
            await factory()
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
