"""DPoP proof verification (RFC 9449)."""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from udibo.oauth2 import InvalidDpopProofError, UseDpopNonceError
from udibo.oauth2._crypto import jose
from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2.server import (
    DPOP_SIGNING_ALGORITHMS,
    DpopNonceOptions,
    DpopOptions,
    DpopProof,
    DpopProofTarget,
    MemoryDpopReplayStore,
    verify_dpop_proof,
)
from udibo.oauth2.testing import ManualClock

NOW = datetime(2026, 1, 1, tzinfo=UTC)
TARGET = DpopProofTarget(method="POST", url="https://auth.example.com/token")
_DROP = object()
_COUNTER = itertools.count()


@dataclass(frozen=True)
class ProofKey:
    key: jose.SigningKey
    public_jwk: dict[str, str]
    jkt: str


def generate_proof_key() -> ProofKey:
    key = jose.generate_signing_key("ES256")
    jwk = {name: key.public_jwk[name] for name in ("kty", "crv", "x", "y")}
    return ProofKey(key, jwk, jose.jwk_thumbprint(jwk))


def segment(value: object) -> str:
    return encode_base64url(json.dumps(value).encode())


def create_proof(
    key: ProofKey,
    claims: Mapping[str, object] | None = None,
    header: Mapping[str, object] | None = None,
) -> str:
    payload: dict[str, object] = {
        "htm": "POST",
        "htu": "https://auth.example.com/token",
        "jti": f"proof-{next(_COUNTER)}",
        "iat": int(NOW.timestamp()),
        **(claims or {}),
    }
    protected: dict[str, object] = {
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": key.public_jwk,
        **(header or {}),
    }
    payload = {k: v for k, v in payload.items() if v is not _DROP}
    protected = {k: v for k, v in protected.items() if v is not _DROP}
    signing_input = f"{segment(protected)}.{segment(payload)}"
    private = cast("ec.EllipticCurvePrivateKey", key.key.private_key)
    r, s = decode_dss_signature(private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{encode_base64url(signature)}"


def headers(proof: str) -> tuple[tuple[str, str], ...]:
    return (("DPoP", proof),)


def options(**overrides: Any) -> DpopOptions:
    clock = overrides.pop("clock", ManualClock(NOW))
    settings: dict[str, Any] = {
        "replay_store": MemoryDpopReplayStore(clock=clock),
        "clock": clock,
    }
    settings.update(overrides)
    return DpopOptions(**settings)


def ath(token: str) -> str:
    return encode_base64url(hashlib.sha256(token.encode()).digest())


def test_signing_algorithms() -> None:
    assert DPOP_SIGNING_ALGORITHMS == ("ES256",)


async def test_answers_none_when_the_request_carries_no_proof() -> None:
    assert await verify_dpop_proof((), TARGET, options()) is None
    assert await verify_dpop_proof({"authorization": "x"}, TARGET, options()) is None


async def test_accepts_a_valid_proof_and_returns_its_key_thumbprint() -> None:
    key = generate_proof_key()
    proof = await verify_dpop_proof(headers(create_proof(key)), TARGET, options())
    assert proof == DpopProof(jkt=key.jkt, jwk=key.public_jwk)


async def test_matches_htu_after_normalizing_case_default_port_and_query() -> None:
    key = generate_proof_key()
    proof = create_proof(key, {"htu": "HTTPS://Auth.Example.com:443/token?ignored=1#frag"})
    found = await verify_dpop_proof(headers(proof), TARGET, options())
    assert found is not None
    assert found.jkt == key.jkt


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"htm": "GET"}, "htm does not match"),
        ({"htm": _DROP}, "htm does not match"),
        ({"htm": "post"}, "htm does not match"),
        ({"htu": "https://auth.example.com/other"}, "htu"),
        ({"htu": "https://evil.example.com/token"}, "htu"),
        ({"htu": "ftp://auth.example.com/token"}, "htu"),
        ({"htu": "not a url"}, "htu"),
        ({"htu": 5}, "htu"),
        ({"jti": ""}, "jti"),
        ({"jti": "j" * 257}, "jti"),
        ({"jti": "\U0001f600" * 129}, "jti"),
        ({"jti": 7}, "jti"),
        ({"jti": _DROP}, "jti"),
        ({"iat": int(NOW.timestamp()) - 61}, "window"),
        ({"iat": int(NOW.timestamp()) + 6}, "window"),
        ({"iat": "now"}, "iat is invalid"),
        ({"iat": True}, "iat is invalid"),
        ({"iat": None}, "iat is invalid"),
    ],
    ids=repr,
)
async def test_refuses_a_proof_with_bad_claims(claims: dict[str, object], reason: str) -> None:
    proof = create_proof(generate_proof_key(), claims)
    with pytest.raises(InvalidDpopProofError, match=reason):
        await verify_dpop_proof(headers(proof), TARGET, options())


async def test_honours_a_configured_iat_window() -> None:
    key = generate_proof_key()
    old = create_proof(key, {"iat": int(NOW.timestamp()) - 100})
    assert await verify_dpop_proof(headers(old), TARGET, options(max_age=timedelta(seconds=120)))
    future = create_proof(key, {"iat": int(NOW.timestamp()) + 20})
    assert await verify_dpop_proof(
        headers(future), TARGET, options(max_future=timedelta(seconds=30))
    )
    for window in (timedelta(seconds=-1), timedelta(days=2)):
        with pytest.raises(ValueError, match="between zero and one day"):
            options(max_age=window)
        with pytest.raises(ValueError, match="between zero and one day"):
            options(max_future=window)


async def test_uses_the_system_clock_without_one() -> None:
    proof = create_proof(generate_proof_key(), {"iat": int(datetime.now(UTC).timestamp())})
    dpop = DpopOptions(replay_store=MemoryDpopReplayStore())
    assert dpop.clock is None
    assert await verify_dpop_proof(headers(proof), TARGET, dpop) is not None


async def test_accepts_a_jti_of_256_utf16_units() -> None:
    proof = create_proof(generate_proof_key(), {"jti": "\U0001f600" * 128})
    assert await verify_dpop_proof(headers(proof), TARGET, options()) is not None


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        ({"typ": "JWT"}, "typ"),
        ({"typ": _DROP}, "typ"),
        ({"alg": "RS256"}, "alg"),
        ({"alg": "ES384"}, "alg"),
        ({"jwk": _DROP}, "jwk is missing"),
        ({"jwk": []}, "jwk is missing"),
        ({"jwk": {"kty": "RSA", "n": "AQAB", "e": "AQAB"}}, "P-256 EC key"),
        ({"jwk": {"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"}}, "P-256 EC key"),
        ({"jwk": {"kty": "EC", "crv": "P-256", "x": 1, "y": "AA"}}, "P-256 EC key"),
    ],
    ids=repr,
)
async def test_refuses_a_bad_header(header: dict[str, object], reason: str) -> None:
    proof = create_proof(generate_proof_key(), header=header)
    with pytest.raises(InvalidDpopProofError, match=reason):
        await verify_dpop_proof(headers(proof), TARGET, options())


@pytest.mark.parametrize("member", ["d", "p", "q", "dp", "dq", "qi", "k"])
async def test_refuses_a_jwk_that_carries_a_private_member(member: str) -> None:
    key = generate_proof_key()
    proof = create_proof(key, header={"jwk": {**key.public_jwk, member: "secret"}})
    with pytest.raises(InvalidDpopProofError, match="public key"):
        await verify_dpop_proof(headers(proof), TARGET, options())


async def test_refuses_a_proof_signed_by_another_key_than_its_jwk() -> None:
    key, other = generate_proof_key(), generate_proof_key()
    proof = create_proof(other, header={"jwk": key.public_jwk})
    with pytest.raises(InvalidDpopProofError, match="signature is invalid"):
        await verify_dpop_proof(headers(proof), TARGET, options())


async def test_refuses_a_jwk_that_cannot_be_imported() -> None:
    proof = create_proof(
        generate_proof_key(), header={"jwk": {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}}
    )
    with pytest.raises(InvalidDpopProofError, match="signature is invalid"):
        await verify_dpop_proof(headers(proof), TARGET, options())


async def test_refuses_a_signature_spelled_non_canonically() -> None:
    proof = create_proof(generate_proof_key())
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    respelled = proof[:-1] + alphabet[alphabet.index(proof[-1]) | 1]
    assert respelled != proof
    with pytest.raises(InvalidDpopProofError, match="single compact JWS"):
        await verify_dpop_proof(headers(respelled), TARGET, options())


@pytest.mark.parametrize(
    "value",
    ["a.b.c, d.e.f", "not-a-jws", f"{'a' * 8 * 1024}.b.c", "a.b.c ", "a..c"],
)
async def test_refuses_values_that_are_not_one_compact_jws(value: str) -> None:
    with pytest.raises(InvalidDpopProofError, match="single compact JWS"):
        await verify_dpop_proof(headers(value), TARGET, options())


async def test_refuses_two_dpop_headers() -> None:
    proof = create_proof(generate_proof_key())
    with pytest.raises(InvalidDpopProofError, match="single compact JWS"):
        await verify_dpop_proof((("dpop", proof), ("dpop", proof)), TARGET, options())


@pytest.mark.parametrize("first", ["bm90IGpzb24", encode_base64url(b"[]")])
async def test_refuses_a_header_segment_that_is_not_a_json_object(first: str) -> None:
    with pytest.raises(InvalidDpopProofError, match="not a JSON JWS"):
        await verify_dpop_proof(headers(f"{first}.e30.c2ln"), TARGET, options())


async def test_spends_a_proof_once() -> None:
    proof = headers(create_proof(generate_proof_key()))
    dpop = options()
    await verify_dpop_proof(proof, TARGET, dpop)
    with pytest.raises(InvalidDpopProofError, match="already used"):
        await verify_dpop_proof(proof, TARGET, dpop)


@dataclass
class RecordingStore:
    calls: list[tuple[str, datetime]] = field(default_factory=lambda: [])

    async def spend(self, key: str, expires_at: datetime, /) -> bool:
        self.calls.append((key, expires_at))
        return True


async def test_spends_the_key_and_jti_until_the_window_closes() -> None:
    key = generate_proof_key()
    iat = int(NOW.timestamp())
    store = RecordingStore()
    await verify_dpop_proof(
        headers(create_proof(key, {"jti": "proof-1", "iat": iat})),
        TARGET,
        options(replay_store=store),
    )
    assert store.calls == [(f"{key.jkt}:proof-1", NOW + timedelta(seconds=120))]


async def test_refuses_a_replay_at_the_last_instant_of_the_window() -> None:
    clock = ManualClock(NOW)
    proof = headers(create_proof(generate_proof_key()))
    dpop = options(clock=clock)
    await verify_dpop_proof(proof, TARGET, dpop)
    clock.advance(timedelta(seconds=60))
    with pytest.raises(InvalidDpopProofError, match="already used"):
        await verify_dpop_proof(proof, TARGET, dpop)


async def test_does_not_spend_a_proof_that_fails_another_check() -> None:
    store = RecordingStore()
    with pytest.raises(InvalidDpopProofError):
        await verify_dpop_proof(
            headers(create_proof(generate_proof_key(), {"htm": "GET"})),
            TARGET,
            options(replay_store=store),
        )
    assert store.calls == []


async def test_requires_the_hash_of_the_presented_access_token() -> None:
    key = generate_proof_key()
    with_ath = DpopProofTarget(method="POST", url=TARGET.url, access_token="token-1")
    valid = create_proof(key, {"ath": ath("token-1")})
    found = await verify_dpop_proof(headers(valid), with_ath, options())
    assert found is not None
    assert found.jkt == key.jkt
    for claims in ({}, {"ath": ath("token-2")}, {"ath": None}):
        with pytest.raises(InvalidDpopProofError, match="ath"):
            await verify_dpop_proof(headers(create_proof(key, claims)), with_ath, options())


def nonce_options(issued: list[int]) -> DpopNonceOptions:
    def issue() -> str:
        issued.append(1)
        return "nonce-2"

    async def check(value: str) -> bool:
        return value == "nonce-1"

    return DpopNonceOptions(issue=issue, check=check)


async def test_asks_for_the_server_nonce_when_a_proof_lacks_a_current_one() -> None:
    key = generate_proof_key()
    required = DpopProofTarget(method="POST", url=TARGET.url, nonce_required=True)
    for claims in ({}, {"nonce": "stale"}, {"nonce": 5}):
        with pytest.raises(UseDpopNonceError) as raised:
            await verify_dpop_proof(
                headers(create_proof(key, claims)), required, options(nonce=nonce_options([]))
            )
        assert dict(raised.value.headers)["dpop-nonce"] == "nonce-2"


async def test_accepts_a_proof_with_a_current_nonce_and_ignores_unrequired_nonces() -> None:
    key = generate_proof_key()
    required = DpopProofTarget(method="POST", url=TARGET.url, nonce_required=True)
    assert await verify_dpop_proof(
        headers(create_proof(key, {"nonce": "nonce-1"})), required, options(nonce=nonce_options([]))
    )
    issued: list[int] = []
    assert await verify_dpop_proof(
        headers(create_proof(key)), TARGET, options(nonce=nonce_options(issued))
    )
    assert issued == []
