"""PasskeyService registration, ported from the TypeScript suite."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, cast

import pytest

from udibo.oauth2.identity import IdentityError
from udibo.oauth2.identity.events import PasskeyRegisteredEvent, PasskeyRegistrationFailedEvent
from udibo.oauth2.identity.passkeys import (
    MemoryPasskeyStore,
    Passkey,
    PasskeyAddResult,
    PasskeyRegistered,
    PasskeyRegistrationFailureReason,
    PasskeyRegistrationRefused,
    PasskeyRelyingParty,
    PasskeyUser,
)
from udibo.oauth2.testing import TestPasskeyAttestation

from ._passkeys import ADA, BOB, ORIGIN, OTHER_RP, RP, authenticator, register, setup


async def test_asks_for_a_discoverable_credential_without_attestation_and_stores_it() -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    options = ceremony.options
    assert options["attestation"] == "none"
    assert options["rp"] == {"id": RP.id, "name": RP.name}
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["authenticatorSelection"]["requireResidentKey"] is True
    assert options["authenticatorSelection"]["userVerification"] == "preferred"
    assert [param["alg"] for param in options["pubKeyCredParams"]] == [-8, -7, -257]
    assert options["user"] == {
        "id": "dXNlci1hZGE",
        "name": ADA.name,
        "displayName": "Ada",
    }
    assert options["timeout"] == 300_000
    assert options["extensions"] == {"credProps": True}
    assert options["excludeCredentials"] == []
    assert len(options["challenge"]) == 43
    assert ceremony.ceremony_id not in repr(ceremony)

    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(options),
    )
    assert isinstance(result, PasskeyRegistered)
    assert result.user_verified is True
    passkey = result.passkey
    assert (passkey.user_id, passkey.rp_id, passkey.sign_count) == (ADA.id, RP.id, 0)
    assert (passkey.multi_device, passkey.backed_up) == (True, True)
    assert (passkey.name, passkey.last_used_at, passkey.created_at) == (
        "Passkey",
        None,
        s.clock.now(),
    )
    assert passkey.transports == ("internal", "hybrid")
    assert passkey.aaguid == "00000000-0000-0000-0000-000000000000"
    assert await s.store.find_passkey(passkey.credential_id) == passkey
    assert (
        PasskeyRegisteredEvent(
            user_id=ADA.id, credential_id=passkey.credential_id, multi_device=True
        )
        in s.events
    )


async def test_display_name_defaults_to_the_name() -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(
        relying_party=RP, user=PasskeyUser(id="u", name="ann@example.com")
    )
    assert ceremony.options["user"]["displayName"] == "ann@example.com"


@pytest.mark.parametrize(
    "attestation",
    [
        TestPasskeyAttestation("packed", {"alg": -7, "sig": b"\x01\x02\x03"}),
        TestPasskeyAttestation("made-up", {"x": "y"}),
    ],
)
async def test_ignores_an_attestation_statement_the_authenticator_volunteers(
    attestation: TestPasskeyAttestation,
) -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options, attestation=attestation),
    )
    assert isinstance(result, PasskeyRegistered)


@pytest.mark.parametrize(
    "attestation",
    [TestPasskeyAttestation("packed", "not a map"), TestPasskeyAttestation("packed", [1])],
)
async def test_refuses_an_attestation_object_that_is_not_well_formed(
    attestation: TestPasskeyAttestation,
) -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options, attestation=attestation),
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)


async def test_cuts_a_long_name_at_64_code_points_without_splitting_one() -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options),
        name="\U0001f511" * 70,
    )
    assert isinstance(result, PasskeyRegistered)
    assert result.passkey.name == "\U0001f511" * 64


async def test_records_a_security_key_as_bound_to_one_device() -> None:
    s = setup()
    passkey = await register(s.passkeys, authenticator(synced=False))
    assert (passkey.multi_device, passkey.backed_up) == (False, False)


async def test_excludes_the_users_existing_passkeys_under_the_same_relying_party() -> None:
    s = setup()
    first = await register(s.passkeys, authenticator())
    await register(s.passkeys, authenticator(origin="https://other.example.com"), ADA, OTHER_RP)
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    assert ceremony.options["excludeCredentials"] == [
        {"id": first.credential_id, "type": "public-key", "transports": ["internal", "hybrid"]}
    ]


async def test_spends_the_challenge_so_a_ceremony_cannot_be_finished_twice() -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    response = authenticator().register(ceremony.options)
    first = await s.passkeys.finish_registration(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, user_id=ADA.id, response=response
    )
    assert isinstance(first, PasskeyRegistered)
    again = await s.passkeys.finish_registration(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, user_id=ADA.id, response=response
    )
    assert again == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE)


async def test_refuses_a_ceremony_finished_for_a_different_user() -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=BOB.id,
        response=authenticator().register(ceremony.options),
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)
    assert (
        PasskeyRegistrationFailedEvent(
            user_id=BOB.id, reason=PasskeyRegistrationFailureReason.INVALID
        )
        in s.events
    )


async def test_refuses_a_ceremony_finished_under_another_relying_party() -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=OTHER_RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options),
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)


async def test_refuses_a_response_created_on_another_origin() -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options, origin="https://login.examp1e.com"),
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)


async def test_refuses_a_challenge_that_has_expired() -> None:
    s = setup(challenge_ttl=timedelta(minutes=1))
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    assert ceremony.options["timeout"] == 60_000
    s.clock.advance(timedelta(minutes=1))
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options),
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE)


@pytest.mark.parametrize("ceremony_id", ["", "unknown"])
async def test_refuses_an_unknown_or_empty_ceremony(ceremony_id: str) -> None:
    s = setup()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options),
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE)


async def test_stops_at_the_per_user_limit_before_and_after_the_browser_step() -> None:
    s = setup(max_passkeys_per_user=1)
    assert s.passkeys.max_passkeys_per_user == 1
    device = authenticator()
    pending = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    await register(s.passkeys, device)
    with pytest.raises(IdentityError) as raised:
        await s.passkeys.start_registration(relying_party=RP, user=ADA)
    assert raised.value.code == "passkey_limit_reached"
    late = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=pending.ceremony_id,
        user_id=ADA.id,
        response=device.register(pending.options),
    )
    assert late == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.LIMIT_REACHED)


class _AnsweringStore(MemoryPasskeyStore):
    def __init__(self, answer: object) -> None:
        super().__init__()
        self.answer = answer

    async def add_passkey(self, passkey: Passkey, limit: int, /) -> PasskeyAddResult:
        return cast("PasskeyAddResult", self.answer)


@pytest.mark.parametrize(
    ("answer", "reason"),
    [(PasskeyAddResult.DUPLICATE, "duplicate"), ("limit_reached", "limit_reached")],
)
async def test_reports_what_the_store_refused(answer: object, reason: str) -> None:
    s = setup(store=_AnsweringStore(answer))
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(ceremony.options),
    )
    assert result == PasskeyRegistrationRefused(cast("Any", reason))
    assert PasskeyRegistrationFailedEvent(user_id=ADA.id, reason=cast("Any", reason)) in s.events


async def test_raises_on_a_store_answer_it_does_not_know() -> None:
    s = setup(store=_AnsweringStore(True))
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    with pytest.raises(TypeError, match="add_passkey"):
        await s.passkeys.finish_registration(
            relying_party=RP,
            ceremony_id=ceremony.ceremony_id,
            user_id=ADA.id,
            response=authenticator().register(ceremony.options),
        )


async def test_refuses_an_authentication_ceremonys_challenge() -> None:
    s = setup()
    registration = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    authentication = await s.passkeys.start_authentication(relying_party=RP)
    result = await s.passkeys.finish_registration(
        relying_party=RP,
        ceremony_id=authentication.ceremony_id,
        user_id=ADA.id,
        response=authenticator().register(registration.options),
    )
    assert result == PasskeyRegistrationRefused(PasskeyRegistrationFailureReason.INVALID)


def test_rejects_a_relying_party_with_no_origins_or_id() -> None:
    with pytest.raises(ValueError, match="origin"):
        PasskeyRelyingParty(id=RP.id, name=RP.name, origins=())
    with pytest.raises(ValueError, match="id"):
        PasskeyRelyingParty(id="", name=RP.name, origins=(ORIGIN,))


@pytest.mark.parametrize(
    "origin",
    [
        "http://login.example.com",
        "https://example.com",
        "https://login.example.com.evil.test",
        "https://evillogin.example.com",
        "https://login.example.com/",
        "HTTPS://login.example.com",
        "https://login.example.com:443",
        "https://LOGIN.example.com",
        "http://localhost:3000",
    ],
)
def test_rejects_origins_that_are_not_https_on_the_rp_id_or_a_subdomain_of_it(origin: str) -> None:
    with pytest.raises(ValueError, match=r"relying_party\.origins"):
        PasskeyRelyingParty(id=RP.id, name=RP.name, origins=(ORIGIN, origin))


@pytest.mark.parametrize(
    ("rp_id", "origins"),
    [
        ("example.com", ("https://login.example.com", "https://example.com:8443")),
        ("localhost", ("http://localhost:3000", "https://localhost")),
        ("LOGIN.example.com", (ORIGIN,)),
    ],
)
def test_accepts_https_subdomains_of_the_rp_id_and_http_on_localhost(
    rp_id: str, origins: tuple[str, ...]
) -> None:
    assert PasskeyRelyingParty(id=rp_id, name="Example", origins=origins).origins == origins


@pytest.mark.parametrize("user_id", ["x" * 65, "", "é" * 33, "\ud800"])
async def test_rejects_user_ids_that_cannot_be_a_user_handle(user_id: str) -> None:
    s = setup()
    with pytest.raises(ValueError, match="64"):
        await s.passkeys.start_registration(
            relying_party=RP, user=PasskeyUser(id=user_id, name="long")
        )


async def test_accepts_a_64_byte_user_handle() -> None:
    s = setup()
    await s.passkeys.start_registration(relying_party=RP, user=PasskeyUser(id="é" * 32, name="e"))
