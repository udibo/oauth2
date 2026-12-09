"""Replay passkey-ceremonies.json through the public PasskeyService."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any

import pytest

from tests._shared import spec, vector
from udibo.oauth2.identity.passkeys import (
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    Passkey,
    PasskeyRegistered,
    PasskeyRelyingParty,
    PasskeyService,
    PasskeyVerified,
)
from udibo.oauth2.identity.passkeys.service import PasskeyUserVerification
from udibo.oauth2.identity.passkeys.store import PasskeyCeremonyKind, PasskeyChallenge
from udibo.oauth2.testing import ManualClock

CEREMONIES = vector("passkey-ceremonies.json")
FAR_FUTURE = datetime(2100, 1, 1, tzinfo=UTC)


def _bytes(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


async def _replay(case: dict[str, Any]) -> dict[str, Any]:
    clock = ManualClock(datetime(2026, 1, 1, tzinfo=UTC))
    store = MemoryPasskeyStore()
    challenges = MemoryPasskeyChallengeStore(clock=clock)
    service = PasskeyService(
        store=store,
        challenges=challenges,
        clock=clock,
        user_verification=PasskeyUserVerification(case["user_verification"]),
    )
    try:
        relying_party = PasskeyRelyingParty(
            id=case["relying_party"]["id"],
            name="Vectors",
            origins=tuple(case["relying_party"]["origins"]),
        )
    except ValueError:
        return {"configuration_refused": True}
    challenge = case["challenge"]
    await challenges.put(
        "vector-ceremony",
        PasskeyChallenge(
            challenge=challenge["challenge"],
            ceremony=PasskeyCeremonyKind(challenge["ceremony"]),
            rp_id=case["relying_party"]["id"],
            expires_at=FAR_FUTURE,
            user_id=challenge.get("user_id"),
        ),
    )
    if case["ceremony"] == "registration":
        registration = await service.finish_registration(
            relying_party=relying_party,
            ceremony_id="vector-ceremony",
            user_id=case["user_id"],
            response=case["response"],
        )
        if not isinstance(registration, PasskeyRegistered):
            return {"registered": False, "reason": str(registration.reason)}
        passkey = registration.passkey
        return {
            "registered": True,
            "credential_id": passkey.credential_id,
            "public_key": _b64(passkey.public_key),
            "sign_count": passkey.sign_count,
            "multi_device": passkey.multi_device,
            "backed_up": passkey.backed_up,
            "user_verified": registration.user_verified,
            "transports": list(passkey.transports),
        }
    stored = case["stored"]
    await store.add_passkey(
        Passkey(
            credential_id=stored["credential_id"],
            user_id=stored["user_id"],
            rp_id=stored["rp_id"],
            public_key=_bytes(stored["public_key"]),
            sign_count=stored["sign_count"],
            transports=(),
            aaguid="00000000-0000-0000-0000-000000000000",
            multi_device=stored["multi_device"],
            backed_up=False,
            name="Passkey",
            created_at=datetime(1970, 1, 1, tzinfo=UTC),
        ),
        25,
    )
    verification = await service.finish_authentication(
        relying_party=relying_party,
        ceremony_id="vector-ceremony",
        response=case["response"],
    )
    if not isinstance(verification, PasskeyVerified):
        return {"valid": False, "reason": str(verification.reason)}
    return {
        "valid": True,
        "user_id": verification.user_id,
        "sign_count": verification.passkey.sign_count,
        "user_verified": verification.user_verified,
        "backed_up": verification.passkey.backed_up,
    }


@pytest.mark.parametrize("case", CEREMONIES["cases"], ids=[c["name"] for c in CEREMONIES["cases"]])
async def test_passkey_ceremony(case: dict[str, Any]) -> None:
    answer = await _replay(case)
    assert {key: answer.get(key) for key in case["expected"]} == case["expected"]


RULE_VECTORS = [
    (rule["id"], name)
    for rule in spec("passkeys.yaml")["rules"]
    for name in rule.get("vectors", [])
]


@pytest.mark.parametrize(("rule", "name"), RULE_VECTORS, ids=[f"{r}:{n}" for r, n in RULE_VECTORS])
async def test_follows_the_spec_rules_that_name_vectors(rule: str, name: str) -> None:
    case = next((c for c in CEREMONIES["cases"] if c["name"] == name), None)
    assert case is not None, f"{rule}: no ceremony vector {name}"
    answer = await _replay(case)
    assert {key: answer.get(key) for key in case["expected"]} == case["expected"]
