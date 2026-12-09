"""PasskeyService sign-in, ported from the TypeScript suite."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import timedelta
from typing import Any, TypeAlias

import pytest

from udibo.oauth2.crypto import base64url_decode, base64url_encode
from udibo.oauth2.identity import (
    DefaultRateLimiter,
    IdentityError,
    MemoryRateLimitStore,
    ProtectionMode,
)
from udibo.oauth2.identity.events import (
    PasskeyVerifyFailedEvent,
    PasskeyVerifyRateLimitedEvent,
    PasskeyVerifySucceededEvent,
)
from udibo.oauth2.identity.passkeys import (
    MemoryPasskeyStore,
    Passkey,
    PasskeyRejected,
    PasskeyRelyingParty,
    PasskeyVerified,
    PasskeyVerifyFailureReason,
)

from ._passkeys import ADA, BOB, ORIGIN, RP, authenticator, register, setup, sign_in


def limiter(limit: int = 1) -> DefaultRateLimiter:
    return DefaultRateLimiter(
        store=MemoryRateLimitStore(), limit=limit, window=timedelta(minutes=1)
    )


async def test_signs_in_without_an_identifier_and_reports_user_verification() -> None:
    s = setup()
    device = authenticator()
    passkey = await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    assert "allowCredentials" not in ceremony.options
    assert ceremony.options["userVerification"] == "preferred"
    assert ceremony.options["rpId"] == RP.id
    assert ceremony.options["timeout"] == 300_000
    s.clock.advance(timedelta(seconds=5))
    result = await s.passkeys.finish_authentication(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        response=device.authenticate(ceremony.options),
    )
    assert isinstance(result, PasskeyVerified)
    assert (result.user_id, result.user_verified) == (ADA.id, True)
    assert result.passkey.credential_id == passkey.credential_id
    assert result.passkey.last_used_at == s.clock.now()
    stored = await s.store.find_passkey(passkey.credential_id)
    assert stored is not None
    assert stored.last_used_at == s.clock.now()
    assert (
        PasskeyVerifySucceededEvent(
            user_id=ADA.id, credential_id=passkey.credential_id, user_verified=True
        )
        in s.events
    )


async def test_reports_a_passkey_used_without_user_verification() -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    result = await sign_in(s.passkeys, device, user_verified=False)
    assert isinstance(result, PasskeyVerified)
    assert result.user_verified is False


async def test_refuses_an_assertion_made_for_a_lookalike_origin() -> None:
    s = setup()
    device = authenticator()
    passkey = await register(s.passkeys, device)
    result = await sign_in(s.passkeys, device, origin="https://login.examp1e.com")
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)
    assert (
        PasskeyVerifyFailedEvent(
            reason=PasskeyVerifyFailureReason.INVALID,
            credential_id=passkey.credential_id,
            user_id=ADA.id,
        )
        in s.events
    )


async def test_refuses_a_passkey_registered_under_another_relying_party() -> None:
    s = setup()
    other = PasskeyRelyingParty(id="other.example.com", name="Other", origins=(ORIGIN,))
    device = authenticator()
    passkey = await register(s.passkeys, device, ADA, other)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    response = device.authenticate(
        {**ceremony.options, "rpId": other.id}, credential_id=passkey.credential_id
    )
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.UNKNOWN_PASSKEY)


async def test_refuses_an_unknown_credential() -> None:
    s = setup()
    stranger = authenticator()
    ceremony = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    stranger.register(ceremony.options)
    assert await sign_in(s.passkeys, stranger) == PasskeyRejected(
        PasskeyVerifyFailureReason.UNKNOWN_PASSKEY
    )


async def test_spends_the_challenge_so_an_assertion_cannot_be_replayed() -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    response = device.authenticate(ceremony.options)
    first = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert isinstance(first, PasskeyVerified)
    again = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert again == PasskeyRejected(PasskeyVerifyFailureReason.EXPIRED_CHALLENGE)


async def test_refuses_an_expired_challenge() -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    s.clock.advance(timedelta(minutes=5))
    result = await s.passkeys.finish_authentication(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        response=device.authenticate(ceremony.options),
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.EXPIRED_CHALLENGE)


@pytest.mark.parametrize("algorithm", ["ES256", "EdDSA", "RS256"])
async def test_refuses_an_assertion_whose_signature_does_not_verify(algorithm: Any) -> None:
    s = setup()
    device = authenticator(algorithms=(algorithm,))
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    response = device.authenticate(ceremony.options)
    signature = bytearray(base64url_decode(response["response"]["signature"]))
    signature[-1] ^= 0xFF
    response["response"]["signature"] = base64url_encode(bytes(signature))
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)


async def test_still_signs_in_when_resetting_the_rate_limit_window_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class FailingReset(DefaultRateLimiter):
        resets = 0

        async def reset(self, key: str) -> None:
            FailingReset.resets += 1
            raise RuntimeError("down")

    s = setup(rate_limiter=FailingReset(store=MemoryRateLimitStore(), limit=5))
    device = authenticator()
    await register(s.passkeys, device)
    with caplog.at_level(logging.ERROR, "udibo.oauth2.identity"):
        result = await sign_in(s.passkeys, device, ADA.id)
    assert isinstance(result, PasskeyVerified)
    assert FailingReset.resets == 1
    assert "rate-limit reset failed" in caplog.text


async def test_refuses_an_assertion_signed_over_a_different_challenge() -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    first = await s.passkeys.start_authentication(relying_party=RP)
    second = await s.passkeys.start_authentication(relying_party=RP)
    result = await s.passkeys.finish_authentication(
        relying_party=RP,
        ceremony_id=second.ceremony_id,
        response=device.authenticate(first.options),
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)


async def test_refuses_a_registration_ceremonys_challenge_for_sign_in() -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    registration = await s.passkeys.start_registration(relying_party=RP, user=ADA)
    response = device.authenticate({"challenge": registration.options["challenge"], "rpId": RP.id})
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=registration.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)


async def test_lists_only_the_bound_users_passkeys_for_a_second_factor() -> None:
    s = setup()
    ada_key, bob_key = authenticator(), authenticator()
    ada_passkey = await register(s.passkeys, ada_key)
    bob_passkey = await register(s.passkeys, bob_key, BOB)
    ceremony = await s.passkeys.start_authentication(relying_party=RP, user_id=ADA.id)
    assert [item["id"] for item in ceremony.options.get("allowCredentials", [])] == [
        ada_passkey.credential_id
    ]
    response = bob_key.authenticate(ceremony.options, credential_id=bob_passkey.credential_id)
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)
    assert s.events[-1] == PasskeyVerifyFailedEvent(
        reason=PasskeyVerifyFailureReason.INVALID,
        user_id=ADA.id,
        credential_id=bob_passkey.credential_id,
    )


async def test_refuses_another_accounts_passkey_on_an_unbound_ceremony_when_a_user_is_expected() -> (
    None
):
    s = setup()
    ada_key, bob_key = authenticator(), authenticator()
    await register(s.passkeys, ada_key)
    await register(s.passkeys, bob_key, BOB)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    result = await s.passkeys.finish_authentication(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        response=bob_key.authenticate(ceremony.options),
        user_id=ADA.id,
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)
    last = s.events[-1]
    assert isinstance(last, PasskeyVerifyFailedEvent)
    assert (last.reason, last.user_id) == ("invalid", ADA.id)


async def test_accepts_the_expected_users_own_passkey_on_a_ceremony_bound_to_them() -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP, user_id=ADA.id)
    result = await s.passkeys.finish_authentication(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        response=device.authenticate(ceremony.options),
        user_id=ADA.id,
    )
    assert isinstance(result, PasskeyVerified)


async def test_throttles_finishes_without_a_live_ceremony_by_the_callers_key() -> None:
    s = setup(rate_limiter=limiter())
    device = authenticator()
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    forged = device.authenticate(ceremony.options)
    first = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id="forged-0", response=forged, rate_limit_key="203.0.113.9"
    )
    assert first == PasskeyRejected(PasskeyVerifyFailureReason.EXPIRED_CHALLENGE)
    with pytest.raises(IdentityError) as raised:
        await s.passkeys.finish_authentication(
            relying_party=RP,
            ceremony_id="forged-1",
            response=forged,
            rate_limit_key="203.0.113.9",
        )
    assert raised.value.code == "rate_limited"
    assert len([e for e in s.events if isinstance(e, PasskeyVerifyFailedEvent)]) == 1
    limited = s.events[-1]
    assert isinstance(limited, PasskeyVerifyRateLimitedEvent)
    assert (limited.user_id, limited.credential_id, limited.enforced) == (
        None,
        forged["id"],
        True,
    )
    elsewhere = await s.passkeys.start_authentication(relying_party=RP)
    result = await s.passkeys.finish_authentication(
        relying_party=RP,
        ceremony_id=elsewhere.ceremony_id,
        response=device.authenticate(elsewhere.options),
        rate_limit_key="198.51.100.7",
    )
    assert isinstance(result, PasskeyVerified)


async def test_throttles_passkey_sign_in_by_the_callers_key() -> None:
    s = setup(rate_limiter=limiter())
    device = authenticator()
    await register(s.passkeys, device)

    async def attempt(origin: str) -> object:
        ceremony = await s.passkeys.start_authentication(relying_party=RP)
        return await s.passkeys.finish_authentication(
            relying_party=RP,
            ceremony_id=ceremony.ceremony_id,
            response=device.authenticate(ceremony.options, origin=origin),
            rate_limit_key="203.0.113.9",
        )

    assert isinstance(await attempt("https://evil.test"), PasskeyRejected)
    with pytest.raises(IdentityError) as raised:
        await attempt(ORIGIN)
    assert raised.value.code == "rate_limited"


async def test_does_not_throttle_a_discoverable_sign_in_without_a_key() -> None:
    s = setup(rate_limiter=limiter())
    device = authenticator()
    await register(s.passkeys, device)
    for _ in range(3):
        assert isinstance(
            await sign_in(s.passkeys, device, origin="https://evil.test"), PasskeyRejected
        )


@pytest.mark.parametrize(
    "credential_id",
    ["A" * 100_000, "not base64url!", "AB=", "AB", "", 42, None],
)
async def test_ignores_a_credential_id_that_is_not_short_canonical_base64url(
    credential_id: object,
) -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    response = device.authenticate(ceremony.options)
    response["id"] = credential_id
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.UNKNOWN_PASSKEY)
    last = s.events[-1]
    assert isinstance(last, PasskeyVerifyFailedEvent)
    assert last.credential_id is None


async def test_refuses_a_second_factor_ceremony_for_a_user_with_no_passkey() -> None:
    s = setup()
    with pytest.raises(IdentityError) as raised:
        await s.passkeys.start_authentication(relying_party=RP, user_id=BOB.id)
    assert raised.value.code == "passkey_not_registered"


@pytest.mark.parametrize("handle", ["dXNlci1ib2I", None, 7])
async def test_refuses_a_user_handle_that_does_not_match_the_passkeys_account(
    handle: object,
) -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    response = device.authenticate(ceremony.options)
    response["response"]["userHandle"] = handle
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)


@pytest.mark.parametrize("handle", ["", "absent"])
async def test_accepts_an_absent_or_empty_user_handle(handle: str) -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    response = device.authenticate(ceremony.options)
    if handle == "absent":
        del response["response"]["userHandle"]
    else:
        response["response"]["userHandle"] = handle
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert isinstance(result, PasskeyVerified)


async def test_refuses_an_assertion_whose_backup_eligibility_changed_since_registration() -> None:
    s = setup()
    synced = authenticator()
    await register(s.passkeys, synced)
    assert await sign_in(s.passkeys, synced, synced=False) == PasskeyRejected(
        PasskeyVerifyFailureReason.INVALID
    )
    key = authenticator(synced=False)
    await register(s.passkeys, key, BOB)
    assert await sign_in(s.passkeys, key, synced=True) == PasskeyRejected(
        PasskeyVerifyFailureReason.INVALID
    )
    assert isinstance(await sign_in(s.passkeys, key), PasskeyVerified)


async def test_accepts_an_increasing_counter_and_refuses_one_that_goes_backwards() -> None:
    s = setup()
    key = authenticator(synced=False, count_signatures=True)
    await register(s.passkeys, key)
    used = await sign_in(s.passkeys, key)
    assert isinstance(used, PasskeyVerified)
    assert used.passkey.sign_count == 2
    assert await sign_in(s.passkeys, key, sign_count=2) == PasskeyRejected(
        PasskeyVerifyFailureReason.SIGN_COUNT
    )
    last = s.events[-1]
    assert isinstance(last, PasskeyVerifyFailedEvent)
    assert last.reason == "sign_count"


class _YieldingStore(MemoryPasskeyStore):
    """Yields to the event loop on reads, so concurrent sign-ins interleave."""

    async def find_passkey(self, credential_id: str, /) -> Passkey | None:
        found = await super().find_passkey(credential_id)
        await asyncio.sleep(0)
        return found


async def test_lets_only_one_of_two_concurrent_uses_of_a_counting_key_through() -> None:
    s = setup(store=_YieldingStore())
    key = authenticator(synced=False, count_signatures=True)
    await register(s.passkeys, key)
    first = await s.passkeys.start_authentication(relying_party=RP)
    second = await s.passkeys.start_authentication(relying_party=RP)
    responses = [
        key.authenticate(first.options, sign_count=5),
        key.authenticate(second.options, sign_count=6),
    ]
    results = await asyncio.gather(
        s.passkeys.finish_authentication(
            relying_party=RP, ceremony_id=first.ceremony_id, response=responses[0]
        ),
        s.passkeys.finish_authentication(
            relying_party=RP, ceremony_id=second.ceremony_id, response=responses[1]
        ),
    )
    assert len([r for r in results if isinstance(r, PasskeyVerified)]) == 1
    assert PasskeyRejected(PasskeyVerifyFailureReason.REPLAYED) in results


async def test_throws_rate_limited_per_user_when_enforcing() -> None:
    s = setup(rate_limiter=limiter())
    device = authenticator()
    await register(s.passkeys, device)
    rejected = await sign_in(s.passkeys, device, ADA.id, origin="https://evil.test")
    assert isinstance(rejected, PasskeyRejected)
    with pytest.raises(IdentityError) as raised:
        await sign_in(s.passkeys, device, ADA.id)
    assert raised.value.code == "rate_limited"


async def test_resets_the_window_after_a_sign_in() -> None:
    s = setup(rate_limiter=limiter(2))
    device = authenticator()
    await register(s.passkeys, device)
    await sign_in(s.passkeys, device, ADA.id, origin="https://evil.test")
    assert isinstance(await sign_in(s.passkeys, device, ADA.id), PasskeyVerified)
    await sign_in(s.passkeys, device, ADA.id, origin="https://evil.test")
    assert isinstance(await sign_in(s.passkeys, device, ADA.id), PasskeyVerified)


async def test_lets_attempts_through_in_log_only_protection_mode() -> None:
    s = setup(rate_limiter=limiter(), protection_mode=ProtectionMode.LOG_ONLY)
    device = authenticator()
    await register(s.passkeys, device)
    await sign_in(s.passkeys, device, ADA.id, origin="https://evil.test")
    assert isinstance(await sign_in(s.passkeys, device, ADA.id), PasskeyVerified)
    limited = next(e for e in s.events if isinstance(e, PasskeyVerifyRateLimitedEvent))
    assert (limited.enforced, limited.user_id) == (False, ADA.id)


_Mangle: TypeAlias = Callable[[dict[str, Any]], object]
_MANGLES: list[_Mangle] = [
    lambda r: r.pop("response"),
    lambda r: r.update(response="text"),
    lambda r: r["response"].pop("signature"),
    lambda r: r["response"].update(authenticatorData=5),
    lambda r: r.update(rawId="other"),
    lambda r: r.update(type="password"),
    lambda r: r["response"].update(clientDataJSON="!!"),
    lambda r: r["response"].update(authenticatorData="A" * 70_000),
]


@pytest.mark.parametrize("mangle", _MANGLES)
async def test_refuses_a_malformed_response(mangle: _Mangle) -> None:
    s = setup()
    device = authenticator()
    await register(s.passkeys, device)
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    response = device.authenticate(ceremony.options)
    mangle(response)
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)


async def test_refuses_a_response_that_is_not_a_mapping() -> None:
    s = setup()
    ceremony = await s.passkeys.start_authentication(relying_party=RP)
    result = await s.passkeys.finish_authentication(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        response=[],  # type: ignore[arg-type]
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.UNKNOWN_PASSKEY)


@pytest.mark.parametrize("malformed", [False, True])
async def test_names_the_bound_user_not_the_credentials_owner_when_the_wrong_passkey_answers(
    malformed: bool,
) -> None:
    s = setup()
    await register(s.passkeys, authenticator())
    bob_key = authenticator()
    bob_passkey = await register(s.passkeys, bob_key, BOB)
    ceremony = await s.passkeys.start_authentication(relying_party=RP, user_id=ADA.id)
    response = bob_key.authenticate(ceremony.options, credential_id=bob_passkey.credential_id)
    if malformed:
        del response["response"]["signature"]
    result = await s.passkeys.finish_authentication(
        relying_party=RP, ceremony_id=ceremony.ceremony_id, response=response
    )
    assert result == PasskeyRejected(PasskeyVerifyFailureReason.INVALID)
    failed = next(e for e in s.events if isinstance(e, PasskeyVerifyFailedEvent))
    assert (failed.user_id, failed.credential_id) == (ADA.id, bob_passkey.credential_id)
