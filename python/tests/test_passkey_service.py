"""PasskeyService algorithms, management and configuration, ported from the TypeScript suite."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from udibo.oauth2.crypto import base64url_decode, base64url_encode
from udibo.oauth2.identity._cbor import Encoding, decode
from udibo.oauth2.identity.events import (
    PasskeyRegistrationFailedEvent,
    PasskeyRemovedEvent,
    PasskeyRenamedEvent,
)
from udibo.oauth2.identity.passkeys import (
    DEFAULT_PASSKEY_ALGORITHMS,
    PASSKEY_AMR,
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    Passkey,
    PasskeyAlgorithm,
    PasskeyRegistered,
    PasskeyRegistrationFailureReason,
    PasskeyRegistrationRefused,
    PasskeyRejected,
    PasskeyRelyingParty,
    PasskeyService,
    PasskeyUserVerification,
    PasskeyVerified,
    PasskeyVerifyFailureReason,
)
from udibo.oauth2.identity.passkeys.service import _ml_dsa_supported  # pyright: ignore[reportPrivateUsage]

from ._passkeys import ADA, BOB, ORIGIN, RP, authenticator, register, setup, sign_in


def cose_algorithm_of(passkey: Passkey) -> object:
    key = decode(passkey.public_key, Encoding.MINIMAL)
    assert isinstance(key, dict)
    return key[3]


def base() -> dict[str, Any]:
    return {"store": MemoryPasskeyStore(), "challenges": MemoryPasskeyChallengeStore()}


async def test_offers_eddsa_es256_and_rs256_by_default() -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    assert ceremony.options["pubKeyCredParams"] == [
        {"alg": -8, "type": "public-key"},
        {"alg": -7, "type": "public-key"},
        {"alg": -257, "type": "public-key"},
    ]
    assert DEFAULT_PASSKEY_ALGORITHMS == ("EdDSA", "ES256", "RS256")


async def test_offers_the_configured_algorithms_in_preference_order() -> None:
    s = setup(algorithms=["ML-DSA-65", "ML-DSA-44", "ES256"])
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    assert [param["alg"] for param in ceremony.options["pubKeyCredParams"]] == [-49, -48, -7]


@pytest.mark.parametrize(
    ("algorithm", "cose", "public_bytes"),
    [("ML-DSA-44", -48, 1312), ("ML-DSA-65", -49, 1952), ("ML-DSA-87", -50, 2592)],
)
async def test_registers_and_signs_in_with_an_ml_dsa_passkey(
    algorithm: Any, cose: int, public_bytes: int
) -> None:
    s = setup(algorithms=[algorithm, "ES256"])
    device = authenticator(algorithms=("ES256", algorithm))
    passkey = await register(s.passkeys, device)
    assert cose_algorithm_of(passkey) == cose
    assert len(passkey.public_key) > public_bytes
    result = await sign_in(s.passkeys, device)
    assert isinstance(result, PasskeyVerified)
    assert result.user_id == ADA.id


async def test_refuses_an_ml_dsa_assertion_whose_signature_does_not_verify() -> None:
    s = setup(algorithms=[PasskeyAlgorithm.ML_DSA_44])
    device = authenticator(algorithms=("ML-DSA-44",))
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    response = device.authenticate(ceremony.options)
    signature = bytearray(base64url_decode(response["response"]["signature"]))
    signature[0] ^= 0xFF
    response["response"]["signature"] = base64url_encode(bytes(signature))
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)


async def test_refuses_a_new_passkey_made_with_an_algorithm_it_did_not_offer() -> None:
    s = setup(algorithms=["EdDSA"])
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options, algorithm=PasskeyAlgorithm.ES256),
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)
    assert (
        PasskeyRegistrationFailedEvent(
            user_id=ADA.id, reason=PasskeyRegistrationFailureReason.INVALID
        )
        in s.events
    )


@pytest.mark.parametrize(
    ("algorithm", "cose", "offered"),
    [
        ("EdDSA", -48, ["ML-DSA-44"]),
        ("ES256", -48, ["ML-DSA-44"]),
        ("EdDSA", -7, ["ES256"]),
        ("ES256", -8, ["EdDSA"]),
        ("ES256", -257, ["RS256"]),
        ("RS256", -7, ["ES256"]),
        ("ML-DSA-44", -49, ["ML-DSA-65"]),
        ("ML-DSA-87", -48, ["ML-DSA-44"]),
    ],
)
async def test_refuses_a_key_that_declares_an_offered_cose_algorithm_it_is_not(
    algorithm: Any, cose: int, offered: list[Any]
) -> None:
    s = setup(algorithms=offered)
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    response = authenticator(algorithms=(algorithm,)).register(
        ceremony.options, algorithm=algorithm, cose_algorithm=cose
    )
    result = await s.passkeys.finish_registration(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, user_id=ADA.id, response=response
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)
    assert await s.store.list_passkeys(ADA.id) == []


async def test_keeps_signing_in_passkeys_whose_algorithm_is_no_longer_offered() -> None:
    store, challenges = MemoryPasskeyStore(), MemoryPasskeyChallengeStore()
    before = PasskeyService(store=store, challenges=challenges)
    device = authenticator()
    passkey = await register(before, device)
    assert cose_algorithm_of(passkey) == -7
    after = PasskeyService(
        store=store, challenges=challenges, algorithms=[PasskeyAlgorithm.ML_DSA_44]
    )
    result = await sign_in(after, device)
    assert isinstance(result, PasskeyVerified)
    assert result.user_id == ADA.id


@pytest.mark.parametrize(
    ("algorithms", "message"),
    [
        ([], "algorithms"),
        ("ES256", "algorithms"),
        (["ES256", "RS1"], "RS1"),
        (["constructor"], "constructor"),
        (["ES256", "ES256"], "ES256"),
    ],
)
def test_rejects_an_unusable_algorithm_list_at_construction(algorithms: Any, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        PasskeyService(**base(), algorithms=algorithms)


def test_refuses_ml_dsa_on_an_openssl_that_cannot_verify_it(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    def unsupported() -> mldsa.MLDSA65PrivateKey:
        raise UnsupportedAlgorithm("ML-DSA is not supported by this backend")

    monkeypatch.setattr(mldsa.MLDSA65PrivateKey, "generate", unsupported)
    _ml_dsa_supported.cache_clear()
    request.addfinalizer(_ml_dsa_supported.cache_clear)
    with pytest.raises(ValueError, match=r"ML-DSA-65 needs an OpenSSL"):
        PasskeyService(**base(), algorithms=[PasskeyAlgorithm.ML_DSA_65, PasskeyAlgorithm.ES256])
    PasskeyService(**base(), algorithms=[PasskeyAlgorithm.ML_DSA_44, PasskeyAlgorithm.ES256])


async def test_test_authenticator_refuses_algorithms_it_lacks() -> None:
    s = setup(algorithms=["RS256"])
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    with pytest.raises(ValueError, match="none of the requested algorithms"):
        authenticator().register(ceremony.options)
    with pytest.raises(ValueError, match=r"rp\.id"):
        authenticator().register({})
    with pytest.raises(LookupError, match="no matching test passkey"):
        authenticator().authenticate({"rpId": RP.id, "challenge": "c"})


async def test_signs_in_with_an_eddsa_passkey() -> None:
    s = setup()
    device = authenticator(algorithms=("EdDSA",))
    passkey = await register(s.passkeys, device)
    assert cose_algorithm_of(passkey) == -8
    assert device.credentials[0].algorithm == "EdDSA"
    assert device.credentials[0].user_handle == "dXNlci1hZGE"
    assert isinstance(await sign_in(s.passkeys, device), PasskeyVerified)


async def test_renames_with_a_trimmed_bounded_name_and_removes_only_the_owners_passkey() -> None:
    s = setup()
    device = authenticator()
    passkey = await register(s.passkeys, device)
    assert await s.passkeys.rename_passkey(BOB.id, passkey.credential_id, "x") is False
    assert await s.passkeys.rename_passkey(ADA.id, passkey.credential_id, f"  {'p' * 80}  ")
    assert (await s.passkeys.list_passkeys(ADA.id))[0].name == "p" * 64
    await s.passkeys.rename_passkey(ADA.id, passkey.credential_id, "   ")
    assert (await s.passkeys.list_passkeys(ADA.id, RP.id))[0].name == "Passkey"
    assert await s.passkeys.remove_passkey(BOB.id, passkey.credential_id) is False
    assert await s.passkeys.remove_passkey(ADA.id, passkey.credential_id) is True
    assert await s.passkeys.list_passkeys(ADA.id) == []
    renamed = PasskeyRenamedEvent(user_id=ADA.id, credential_id=passkey.credential_id)
    removed = PasskeyRemovedEvent(user_id=ADA.id, credential_id=passkey.credential_id)
    assert [e for e in s.events if isinstance(e, PasskeyRenamedEvent | PasskeyRemovedEvent)] == [
        renamed,
        renamed,
        removed,
    ]
    assert await sign_in(s.passkeys, device) == PasskeyRejected(
        PasskeyVerifyFailureReason.UNKNOWN_PASSKEY
    )


@pytest.mark.parametrize(
    "options",
    [
        {"max_passkeys_per_user": 0},
        {"max_passkeys_per_user": True},
        {"max_passkeys_per_user": 1.5},
        {"challenge_ttl": timedelta(microseconds=1500)},
        {"challenge_ttl": timedelta(0)},
        {"challenge_ttl": 60_000},
        {"user_verification": "discouraged"},
        {"protection_mode": "Enforce"},
    ],
)
def test_rejects_unusable_configuration_at_construction(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - each option names itself
        PasskeyService(**base(), **options)


def test_defaults_to_25_passkeys_and_names_the_amr() -> None:
    assert PasskeyService(**base()).max_passkeys_per_user == 25
    assert PASSKEY_AMR == "pop"


async def test_requires_user_verification_when_configured() -> None:
    s = setup(user_verification=PasskeyUserVerification.REQUIRED)
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    assert ceremony.options["authenticatorSelection"]["userVerification"] == "required"
    unverified = authenticator(user_verified=False)
    refused = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=unverified.register(ceremony.options),
    )
    assert refused == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)
    device = authenticator()
    await register(s.passkeys, device)
    login = await s.passkeys.start_authentication(relying_party=RP)
    assert login.options["userVerification"] == "required"
    assert await sign_in(s.passkeys, device, user_verified=False) == PasskeyRejected(
        PasskeyVerifyFailureReason.INVALID
    )
    assert isinstance(await sign_in(s.passkeys, device), PasskeyVerified)


def _with_client_data(response: dict[str, Any], **extra: object) -> dict[str, Any]:
    client = json.loads(base64url_decode(response["response"]["clientDataJSON"]))
    client.update(extra)
    encoded = base64url_encode(json.dumps(client).encode())
    return {**response, "response": {**response["response"], "clientDataJSON": encoded}}


async def test_refuses_a_cross_origin_registration_whose_browser_reports_no_top_origin() -> None:
    s = setup()
    portal = "https://portal.example.net"
    relying_party = PasskeyRelyingParty(
        id=RP.id, name=RP.name, origins=RP.origins, top_origins=(portal,)
    )

    async def attempt(**extra: object) -> object:
        ceremony = await s.passkeys.start_registration(relying_party=relying_party, user=ADA)
        response = _with_client_data(authenticator().register(ceremony.options), **extra)
        return await s.passkeys.finish_registration(
            relying_party=relying_party,
            ceremony_id=ceremony.ceremony_id,
            user_id=ADA.id,
            response=response,
        )

    invalid = PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)
    assert await attempt(crossOrigin=True) == invalid
    assert await attempt(crossOrigin="yes") == invalid
    assert isinstance(await attempt(crossOrigin=1, topOrigin=portal), PasskeyRegistered)
    assert await attempt(crossOrigin=False, topOrigin=portal) == invalid
    assert await attempt(crossOrigin=True, topOrigin="https://evil.example") == invalid
    assert isinstance(await attempt(crossOrigin=True, topOrigin=portal), PasskeyRegistered)
    assert isinstance(await attempt(crossOrigin=0, topOrigin=""), PasskeyRegistered)


async def test_signs_in_cross_origin_only_from_an_allowed_top_origin() -> None:
    portal = "https://portal.example.net"
    relying_party = PasskeyRelyingParty(
        id=RP.id, name=RP.name, origins=RP.origins, top_origins=(portal,)
    )
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    for top_origin, verified in ((portal, True), ("https://evil.example", False)):
        ceremony = await s.passkeys.start_authentication(relying_party=relying_party)
        result = await s.passkeys.finish_authentication(
            relying_party=relying_party,
            ceremony_id=ceremony.ceremony_id,
            response=device.authenticate(ceremony.options, top_origin=top_origin),
        )
        assert isinstance(result, PasskeyVerified) is verified
    assert await sign_in(s.passkeys, device, top_origin=portal) == PasskeyRejected(
        PasskeyVerifyFailureReason.INVALID
    )


@pytest.mark.parametrize(
    "top_origin",
    [
        "https://app.example.net/",
        "HTTPS://app.example.net",
        "https://app.example.net/embed",
        "app.example.net",
        "ftp://app.example.net",
        "https://app.example.net:443",
    ],
)
def test_refuses_top_origins_that_are_not_serialised_origins(top_origin: str) -> None:
    with pytest.raises(ValueError, match="top_origins"):
        PasskeyRelyingParty(id=RP.id, name=RP.name, origins=(ORIGIN,), top_origins=(top_origin,))


def test_accepts_a_serialised_http_origin_and_freezes_lists() -> None:
    relying_party = PasskeyRelyingParty(
        id=RP.id,
        name=RP.name,
        origins=[ORIGIN],  # type: ignore[arg-type]
        top_origins=["http://localhost:8080"],  # type: ignore[arg-type]
    )
    assert relying_party.origins == (ORIGIN,)
    assert relying_party.top_origins == ("http://localhost:8080",)


def test_algorithm_cose_ids_round_trip() -> None:
    for algorithm in PasskeyAlgorithm:
        assert PasskeyAlgorithm.from_cose(algorithm.cose_id) is algorithm
    assert PasskeyAlgorithm.from_cose(-999) is None
    assert PasskeyAlgorithm.from_cose(None) is None


@pytest.mark.parametrize(
    "related_origin",
    [
        "http://login.shop.example",
        "https://login.shop.example/",
        "https://login.shop.example:443",
        "login.shop.example",
    ],
)
def test_refuses_related_origins_that_are_not_secure_serialised_origins(
    related_origin: str,
) -> None:
    with pytest.raises(ValueError, match="related_origins"):
        PasskeyRelyingParty(
            id=RP.id, name=RP.name, origins=(ORIGIN,), related_origins=(related_origin,)
        )


def test_accepts_related_origins_on_other_domains_and_localhost_subdomains() -> None:
    relying_party = PasskeyRelyingParty(
        id=RP.id,
        name=RP.name,
        origins=(ORIGIN,),
        related_origins=["https://login.shop.example", "http://shop.localhost:3000"],  # type: ignore[arg-type]
    )
    assert relying_party.related_origins == (
        "https://login.shop.example",
        "http://shop.localhost:3000",
    )
    localhost = PasskeyRelyingParty(
        id="app.localhost", name=RP.name, origins=("http://app.localhost:3000",)
    )
    assert localhost.origins == ("http://app.localhost:3000",)


@pytest.mark.parametrize("field", ["origins", "top_origins", "related_origins"])
def test_refuses_one_string_in_place_of_a_list_of_origins(field: str) -> None:
    options: dict[str, Any] = {"id": RP.id, "name": RP.name, "origins": RP.origins}
    options[field] = "https://portal.example.net"
    with pytest.raises(ValueError, match="list of origins"):
        PasskeyRelyingParty(**options)
