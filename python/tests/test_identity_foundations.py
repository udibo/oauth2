"""Ported from the TypeScript identity leaf modules' tests.

``password.test.ts``, ``errors.test.ts``, ``identifier.test.ts``,
``password-policy.test.ts``, ``captcha.test.ts``, ``hibp.test.ts``,
``delivery.test.ts``, ``session.test.ts`` and ``sign-in-link-binding.test.ts``.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from udibo.oauth2._crypto import password as password_crypto
from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2._url import parse_url
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.captcha import (
    CaptchaVerifyContext,
    CaptchaVerifyResult,
    verify_captcha,
)
from udibo.oauth2.identity.delivery import (
    DeliveryHooks,
    build_reset_url,
    build_sign_in_url,
    build_token_url,
    build_unlock_url,
    build_verification_url,
)
from udibo.oauth2.identity.errors import IdentityError, IdentityErrorCode, identity_error_status
from udibo.oauth2.identity.events import (
    IdentityEvent,
    PasswordPolicyCheckUnavailableEvent,
    SignUpEvent,
    dispatch_identity_event,
)
from udibo.oauth2.identity.hibp import breached_password_validator
from udibo.oauth2.identity.identifier import create_identifier_resolver
from udibo.oauth2.identity.password import (
    DEFAULT_PBKDF2_ITERATIONS,
    LEGACY_PBKDF2_ITERATIONS,
    PBKDF2_SHA256,
    PasswordCredential,
    PasswordHashParams,
    Pbkdf2PasswordHasher,
    generate_salt,
    hash_password,
    verify_password,
)
from udibo.oauth2.identity.password_policy import (
    PasswordPolicy,
    assert_password_policy,
    check_password_policy,
)
from udibo.oauth2.identity.session import (
    RevocableSessionService,
    SessionSummary,
    is_recently_authenticated,
    supports_session_listing,
)
from udibo.oauth2.identity.sign_in_link_binding import (
    SIGN_IN_LINK_BINDING_PARAM,
    create_sign_in_link_binding,
    verify_sign_in_link_binding,
)
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import HttpLimits, ResponseTooLargeError

FAST = Pbkdf2PasswordHasher(iterations=1_000)


# Password hashing


class TestPbkdf2PasswordHasher:
    async def test_hashes_to_a_hex_digest_and_salt(self) -> None:
        credential = await FAST.hash("hunter2hunter2")
        assert re.fullmatch("[0-9a-f]{64}", credential.hash)
        assert re.fullmatch("[0-9a-f]{32}", credential.salt)

    async def test_verifies_the_correct_password_and_rejects_a_wrong_one(self) -> None:
        credential = await FAST.hash("correct horse")
        assert await FAST.verify("correct horse", credential)
        assert not await FAST.verify("Correct Horse", credential)
        assert not await FAST.verify("", credential)

    async def test_uses_a_fresh_salt_per_hash(self) -> None:
        a = await FAST.hash("same-password")
        b = await FAST.hash("same-password")
        assert a.salt != b.salt
        assert a.hash != b.hash
        assert await FAST.verify("same-password", a)
        assert await FAST.verify("same-password", b)

    async def test_records_the_algorithm_and_iteration_count(self) -> None:
        credential = await FAST.hash("hunter2hunter2")
        assert credential.params == PasswordHashParams(algorithm=PBKDF2_SHA256, iterations=1_000)

    def test_mints_at_600000_iterations_by_default(self) -> None:
        assert DEFAULT_PBKDF2_ITERATIONS == 600_000
        assert Pbkdf2PasswordHasher().iterations == 600_000

    async def test_verifies_a_credential_stored_without_params_as_100000_iterations(
        self,
    ) -> None:
        salt = generate_salt()
        legacy = PasswordCredential(
            salt=salt, hash=hash_password("hunter2hunter2", salt, LEGACY_PBKDF2_ITERATIONS)
        )
        assert await FAST.verify("hunter2hunter2", legacy)
        assert not await FAST.verify("wrong-password", legacy)
        assert Pbkdf2PasswordHasher().needs_rehash(legacy)

    async def test_fills_lower_cost_verification_to_the_current_work_budget(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[int] = []
        original_hash_password = password_crypto.hash_password

        def recording_hash_password(password: str, salt: str, iterations: int) -> str:
            calls.append(iterations)
            return original_hash_password(password, salt, iterations)

        salt = "equalization-test-salt"
        credential = PasswordCredential(
            salt=salt,
            hash=original_hash_password("right-password", salt, 2),
            params=PasswordHashParams(algorithm=PBKDF2_SHA256, iterations=2),
        )
        monkeypatch.setattr(password_crypto, "hash_password", recording_hash_password)
        current = Pbkdf2PasswordHasher(iterations=6)

        assert not await current.verify("wrong-password", credential)
        assert calls == [2, 5]
        calls.clear()
        assert await current.verify("right-password", credential)
        assert calls == [2, 5]
        calls.clear()
        await current.hash("new-password")
        assert calls == [6, 1]

    async def test_refuses_a_credential_recorded_under_another_algorithm(self) -> None:
        credential = await FAST.hash("hunter2hunter2")
        other = replace(credential, params=PasswordHashParams(algorithm="argon2id", iterations=3))
        assert not await FAST.verify("hunter2hunter2", other)

    def test_keeps_hash_password_and_verify_password_agreeing_on_the_default(self) -> None:
        salt = generate_salt()
        digest = hash_password("hunter2hunter2", salt, 1_000)
        assert verify_password("hunter2hunter2", salt, digest, 1_000)
        assert not verify_password("hunter2hunter2", salt, digest, 1_001)


# Errors


class TestIdentityError:
    def test_carries_a_code_and_optional_retry_after(self) -> None:
        error = IdentityError("rate_limited", "slow down", retry_after=timedelta(seconds=5))
        assert error.code is IdentityErrorCode.RATE_LIMITED
        assert error.retry_after == timedelta(seconds=5)
        assert error.message == "slow down"
        assert str(error) == "slow down"
        assert error.status == 429

    @pytest.mark.parametrize(
        ("code", "status"),
        [
            ("invalid_credentials", 401),
            ("invalid_token", 400),
            ("rate_limited", 429),
            ("weak_password", 422),
            ("identifier_taken", 409),
            ("email_not_verified", 403),
            ("mfa_not_enrolled", 409),
            ("mfa_already_enrolled", 409),
            ("passkey_limit_reached", 409),
            ("passkey_not_registered", 409),
            ("captcha_failed", 403),
            ("forbidden_origin", 403),
        ],
    )
    def test_maps_codes_to_conventional_statuses(self, code: str, status: int) -> None:
        assert identity_error_status(code) == status
        assert IdentityError(code).message == code

    def test_maps_an_unknown_code_to_400_and_refuses_to_raise_one(self) -> None:
        assert identity_error_status("nope") == 400
        with pytest.raises(ValueError, match="nope"):
            IdentityError("nope")

    def test_refuses_a_retry_after_that_is_not_a_timedelta(self) -> None:
        with pytest.raises(TypeError, match="retry_after"):
            IdentityError("rate_limited", retry_after=5000)  # type: ignore[arg-type]

    def test_repr_names_code_and_message(self) -> None:
        assert (
            repr(IdentityError("captcha_failed"))
            == "IdentityError('captcha_failed', 'captcha_failed')"
        )


# Identifiers


USERS = {
    "alice@example.com": "u-email",
    "alice": "u-name",
    "5551234567": "u-phone",
}


class TestCreateIdentifierResolver:
    def resolver(self) -> Any:
        async def by_email(value: str) -> str | None:
            return USERS.get(value) if "@" in value else None

        def by_username(value: str) -> str | None:
            return USERS.get(value)

        async def by_phone(value: str) -> str | None:
            return USERS.get(value)

        return create_identifier_resolver(email=by_email, username=by_username, phone=by_phone)

    async def test_dispatches_to_the_matching_lookup(self) -> None:
        resolve = self.resolver()
        assert await resolve("alice@example.com") == "u-email"
        assert await resolve("alice") == "u-name"
        assert await resolve("5551234567") == "u-phone"

    async def test_trims_before_dispatching(self) -> None:
        assert await self.resolver()("  alice@example.com　") == "u-email"

    async def test_returns_none_when_the_kind_has_no_lookup(self) -> None:
        email_only = create_identifier_resolver(email=lambda _value: "x")
        assert await email_only("alice") is None

    async def test_returns_none_when_the_user_is_not_found(self) -> None:
        assert await self.resolver()("nobody@example.com") is None


# Password policy


def _needs_digit(password: str) -> str | None:
    return None if re.search("[0-9]", password) else "Needs a digit."


class TestCheckPasswordPolicy:
    async def test_enforces_the_default_length_floor(self) -> None:
        assert not (await check_password_policy("short")).ok
        assert (await check_password_policy("longenough")).ok

    async def test_enforces_min_and_max_and_collects_validator_issues(self) -> None:
        result = await check_password_policy(
            "abc", PasswordPolicy(min_length=10, validators=[_needs_digit])
        )
        assert not result.ok
        assert len(result.issues) == 2
        assert not (await check_password_policy("x" * 5, PasswordPolicy(max_length=4))).ok

    async def test_counts_utf16_code_units_as_typescript_does(self) -> None:
        policy = PasswordPolicy(min_length=8, max_length=8)
        assert (await check_password_policy("\U0001f600" * 4, policy)).ok
        assert not (await check_password_policy("\U0001f600" * 5, policy)).ok
        assert not (await check_password_policy("\U0001f600" * 3 + "a", policy)).ok

    async def test_awaits_async_validators(self) -> None:
        async def known(password: str) -> str | None:
            return "Known." if password == "longenough" else None

        result = await check_password_policy("longenough", PasswordPolicy(validators=[known]))
        assert not result.ok
        assert result.issues == ("Known.",)

    @pytest.mark.parametrize("password", [12345678901234, ["x" * 20], True, None, b"x" * 20])
    async def test_fails_closed_on_a_non_string_password_without_running_validators(
        self, password: object
    ) -> None:
        calls: list[str] = []

        def record(value: str) -> None:
            calls.append(value)

        result = await check_password_policy(password, PasswordPolicy(validators=[record]))  # type: ignore[arg-type]
        assert not result.ok
        assert calls == []

    @pytest.mark.parametrize(
        ("options", "error"),
        [
            ({"min_length": -1}, ValueError),
            ({"min_length": 8.0}, TypeError),
            ({"max_length": True}, TypeError),
            ({"validators": "abc"}, TypeError),
            ({"validators": [1]}, TypeError),
        ],
    )
    def test_refuses_a_malformed_policy(
        self, options: dict[str, Any], error: type[Exception]
    ) -> None:
        with pytest.raises(error):
            PasswordPolicy(**options)


async def test_fails_a_password_whose_validator_returns_a_truthy_non_string() -> None:
    def odd(_password: str) -> str | None:
        return True  # type: ignore[return-value]

    result = await check_password_policy("longenough1", PasswordPolicy(validators=[odd]))
    assert result.issues == ("Password did not pass validation.",)
    with pytest.raises(IdentityError, match="did not pass"):
        await assert_password_policy("longenough1", PasswordPolicy(validators=[odd]))


class TestAssertPasswordPolicy:
    async def test_raises_weak_password_on_failure_and_passes_otherwise(self) -> None:
        with pytest.raises(IdentityError) as caught:
            await assert_password_policy("x", PasswordPolicy(min_length=8))
        assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD
        await assert_password_policy("longenough1")

    async def test_refuses_a_non_string_password_as_weak(self) -> None:
        with pytest.raises(IdentityError) as caught:
            await assert_password_policy(12345678901234)  # type: ignore[arg-type]
        assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD

    async def test_traps_a_raising_validator_as_weak_password(self) -> None:
        def explode(_password: str) -> str | None:
            raise RuntimeError("breach service exploded")

        with pytest.raises(IdentityError) as caught:
            await assert_password_policy("longenough1", PasswordPolicy(validators=[explode]))
        assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD
        assert caught.value.message == "Password could not be validated."

    async def test_preserves_an_identity_error_a_validator_raises(self) -> None:
        def limited(_password: str) -> str | None:
            raise IdentityError("rate_limited", "slow down")

        with pytest.raises(IdentityError) as caught:
            await assert_password_policy("longenough1", PasswordPolicy(validators=[limited]))
        assert caught.value.code is IdentityErrorCode.RATE_LIMITED


# CAPTCHA


class RecordingProvider:
    def __init__(self, result: CaptchaVerifyResult | Exception) -> None:
        self.result = result
        self.calls: list[tuple[str, CaptchaVerifyContext | None]] = []

    async def verify(
        self, token: str, context: CaptchaVerifyContext | None = None, /
    ) -> CaptchaVerifyResult:
        self.calls.append((token, context))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class TestVerifyCaptcha:
    async def test_passes_unchallenged_when_no_provider_is_configured(self) -> None:
        outcome = await verify_captcha(None, "anything")
        assert (outcome.decision, outcome.challenged, outcome.degraded) == ("pass", False, False)

    async def test_hands_the_token_and_context_to_the_provider_on_a_pass(self) -> None:
        provider = RecordingProvider(CaptchaVerifyResult(success=True, score=0.9))
        context = CaptchaVerifyContext(ip="203.0.113.7", action="signin")
        outcome = await verify_captcha(provider, "solved-token", context=context)
        assert (outcome.decision, outcome.challenged, outcome.degraded) == ("pass", True, False)
        assert outcome.score == 0.9
        assert provider.calls == [("solved-token", context)]

    async def test_fails_a_token_the_provider_rejects(self) -> None:
        provider = RecordingProvider(CaptchaVerifyResult(success=False))
        outcome = await verify_captcha(provider, "forged")
        assert (outcome.decision, outcome.challenged, outcome.degraded) == ("fail", True, False)
        assert len(provider.calls) == 1

    async def test_fails_a_truthy_non_true_success_as_a_rejection(self) -> None:
        provider = RecordingProvider(CaptchaVerifyResult(success=1))  # type: ignore[arg-type]
        assert (await verify_captcha(provider, "token")).decision == "fail"

    @pytest.mark.parametrize("token", [None, ""])
    async def test_fails_a_missing_token_without_calling_the_provider(
        self, token: str | None
    ) -> None:
        provider = RecordingProvider(CaptchaVerifyResult(success=True))
        outcome = await verify_captcha(provider, token)
        assert (outcome.decision, outcome.challenged) == ("fail", True)
        assert provider.calls == []

    async def test_fails_open_on_a_provider_outage_by_default(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        outcome = await verify_captcha(RecordingProvider(OSError("network down")), "token")
        assert (outcome.decision, outcome.challenged, outcome.degraded) == ("pass", True, True)
        assert "fail-open, allowing" in caplog.text

    async def test_fails_closed_on_a_provider_outage_when_configured(self) -> None:
        outcome = await verify_captcha(
            RecordingProvider(OSError("network down")), "token", fail_open=False
        )
        assert (outcome.decision, outcome.challenged, outcome.degraded) == ("fail", True, True)


# Breached passwords


def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest().upper()


class RangeTransport:
    def __init__(self, reply: Response | Exception | None = None) -> None:
        self.reply = reply
        self.requests: list[tuple[Request, HttpLimits]] = []

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        self.requests.append((request, limits))
        if self.reply is None:
            await asyncio.Event().wait()
        if isinstance(self.reply, Exception):
            raise self.reply
        assert self.reply is not None
        return self.reply


def range_reply(lines: list[str], status: int = 200) -> RangeTransport:
    return RangeTransport(Response(status=status, body="\r\n".join(lines).encode()))


class TestBreachedPasswordValidator:
    async def test_rejects_a_password_whose_hash_suffix_appears_in_the_range(self) -> None:
        digest = sha1_hex("password123")
        transport = range_reply(["00000AAAA:2", f"{digest[5:]}:1050", "FFFFFF:1"])
        issue = await breached_password_validator(transport=transport)("password123")
        assert issue is not None
        assert "data breach" in issue
        request, limits = transport.requests[0]
        assert request.url == f"https://api.pwnedpasswords.com/range/{digest[:5]}"
        assert ("add-padding", "true") in request.headers
        assert limits.max_response_bytes == 1024 * 1024

    async def test_allows_a_password_not_in_the_range(self) -> None:
        validate = breached_password_validator(transport=range_reply(["00000AAAA:2"]))
        assert await validate("unique-enough-password") is None

    async def test_honors_the_breach_count_threshold(self) -> None:
        lines = [f"{sha1_hex('borderline')[5:]}:4", "garbage", f"{sha1_hex('borderline')[5:]}"]
        strict = breached_password_validator(transport=range_reply(lines), threshold=5)
        assert await strict("borderline") is None
        loose = breached_password_validator(transport=range_reply(lines), threshold=4)
        assert await loose("borderline") is not None

    async def test_fails_open_on_transport_errors_by_default_and_warns(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        validate = breached_password_validator(transport=RangeTransport(OSError("offline")))
        with caplog.at_level(logging.WARNING, logger="udibo.oauth2.identity"):
            assert await validate("whatever-password") is None
        assert [r.levelno for r in caplog.records] == [logging.WARNING]

    async def test_fails_closed_when_configured(self) -> None:
        validate = breached_password_validator(
            transport=RangeTransport(OSError("offline")), fail_open=False
        )
        issue = await validate("whatever-password")
        assert issue is not None
        assert "try again" in issue

    async def test_reports_a_network_error_as_check_unavailable(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        events: list[IdentityEvent] = []
        validate = breached_password_validator(
            transport=RangeTransport(OSError("offline")), on_event=events.append
        )
        with caplog.at_level(logging.WARNING, logger="udibo.oauth2.identity"):
            assert await validate("whatever-password") is None
        assert events == [
            PasswordPolicyCheckUnavailableEvent(
                validator="breached_password", failed_open=True, error="offline"
            )
        ]
        assert caplog.records == []

    async def test_reports_a_non_2xx_range_response(self) -> None:
        events: list[IdentityEvent] = []
        validate = breached_password_validator(
            transport=range_reply(["nope"], status=503), on_event=events.append
        )
        assert await validate("whatever-password") is None
        assert isinstance(events[0], PasswordPolicyCheckUnavailableEvent)
        assert "503" in events[0].error

    async def test_reports_a_timed_out_range_request(self) -> None:
        events: list[IdentityEvent] = []
        validate = breached_password_validator(
            transport=RangeTransport(None),
            timeout=timedelta(milliseconds=5),
            on_event=events.append,
            fail_open=False,
        )
        assert await validate("whatever-password") is not None
        assert isinstance(events[0], PasswordPolicyCheckUnavailableEvent)
        assert events[0].failed_open is False

    async def test_reads_an_invalid_utf8_body_without_raising(self) -> None:
        digest = sha1_hex("password123")
        body = b"\xff\xfe:9\r\n" + f"{digest[5:]}:2".encode()
        validate = breached_password_validator(
            transport=RangeTransport(Response(status=200, body=body))
        )
        assert await validate("password123") is not None

    async def test_emits_nothing_when_the_lookup_succeeds(self) -> None:
        events: list[IdentityEvent] = []
        validate = breached_password_validator(
            transport=range_reply(["00000AAAA:2"]), on_event=events.append
        )
        assert await validate("unique-enough-password") is None
        assert events == []

    async def test_keeps_the_decision_when_the_hook_itself_raises(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def broken(_event: IdentityEvent) -> None:
            raise RuntimeError("audit sink down")

        validate = breached_password_validator(
            transport=RangeTransport(OSError("offline")), on_event=broken
        )
        assert await validate("whatever-password") is None
        assert "on_event hook failed" in caplog.text

    async def test_treats_a_range_response_over_the_cap_as_unavailable(self) -> None:
        events: list[IdentityEvent] = []
        validate = breached_password_validator(
            transport=RangeTransport(ResponseTooLargeError(2047)),
            max_response_bytes=2047,
            on_event=events.append,
            fail_open=False,
        )
        assert await validate("x" * 10) is not None
        assert events[0] == PasswordPolicyCheckUnavailableEvent(
            validator="breached_password",
            failed_open=False,
            error="range API response exceeded 2047 bytes",
        )

    async def test_refuses_a_body_over_the_cap_a_transport_read_anyway(self) -> None:
        digest = sha1_hex("x" * 10)
        line = f"\r\n{digest[5:]}:3"
        body = "0" * (2048 - len(line)) + line
        reply = Response(status=200, body=body.encode())
        over = breached_password_validator(
            transport=RangeTransport(reply), max_response_bytes=2047, fail_open=False
        )
        assert "couldn't be checked" in (await over("x" * 10) or "")
        at = breached_password_validator(transport=RangeTransport(reply), max_response_bytes=2048)
        assert "data breach" in (await at("x" * 10) or "")

    async def test_default_transport_refuses_a_private_address_and_fails_open(self) -> None:
        events: list[IdentityEvent] = []
        validate = breached_password_validator(
            base_url="http://127.0.0.1:9/range/", on_event=events.append
        )
        assert await validate("whatever-password") is None
        assert isinstance(events[0], PasswordPolicyCheckUnavailableEvent)
        assert events[0].failed_open is True

    @pytest.mark.parametrize("value", [0, -1, 1.5, True, 2**53])
    def test_refuses_a_max_response_bytes_that_is_not_a_positive_integer(
        self, value: object
    ) -> None:
        with pytest.raises(ValueError, match="max_response_bytes must be a positive integer"):
            breached_password_validator(max_response_bytes=value)  # type: ignore[arg-type]

    def test_refuses_a_timeout_that_is_not_a_positive_timedelta(self) -> None:
        with pytest.raises(TypeError, match="timeout"):
            breached_password_validator(timeout=3)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="timeout"):
            breached_password_validator(timeout=timedelta(0))


# Events


async def test_dispatch_awaits_a_coroutine_hook_and_skips_none() -> None:
    seen: list[IdentityEvent] = []

    async def hook(event: IdentityEvent) -> None:
        seen.append(event)

    await dispatch_identity_event(None, "label", SignUpEvent(user_id="u1"))
    await dispatch_identity_event(hook, "label", SignUpEvent(user_id="u1"))
    assert seen == [SignUpEvent(user_id="u1")]
    assert seen[0].type == "sign_up"


# Delivery


class TestUrlBuilders:
    def test_embeds_the_token_as_a_query_param_on_the_given_path(self) -> None:
        assert (
            build_token_url("https://app.example", "/reset-password", "tok123")
            == "https://app.example/reset-password?token=tok123"
        )

    def test_supports_a_custom_param_name_and_an_origin_plus_prefix_base(self) -> None:
        assert (
            build_token_url("https://app.example/app/", "verify", "t", param="code")
            == "https://app.example/app/verify?code=t"
        )

    def test_url_encodes_a_token_with_special_characters(self) -> None:
        url = parse_url(build_reset_url("https://app.example", Secret("a/b+c=d")))
        assert url is not None
        assert url.search == "?token=a%2Fb%2Bc%3Dd"

    def test_uses_sensible_default_paths(self) -> None:
        assert (
            build_sign_in_url("https://app.example", "t")
            == "https://app.example/signin-link?token=t"
        )
        assert build_verification_url("https://app.example", "t") == (
            "https://app.example/verify-email?token=t"
        )
        assert (
            build_reset_url("https://app.example", "t")
            == "https://app.example/reset-password?token=t"
        )
        assert (
            build_unlock_url("https://app.example", "t")
            == "https://app.example/unlock-account?token=t"
        )

    def test_refuses_a_base_that_is_not_a_url(self) -> None:
        with pytest.raises(ValueError, match="not a URL"):
            build_token_url("not a url", "/x", "t")

    def test_refuses_a_hook_that_is_not_callable(self) -> None:
        with pytest.raises(TypeError, match="send_sign_in_code"):
            DeliveryHooks(send_sign_in_code="mail")  # type: ignore[arg-type]


# Sessions

NOW = datetime(2026, 1, 1, tzinfo=UTC)
FIVE_MIN = timedelta(minutes=5)


class TestIsRecentlyAuthenticated:
    def test_is_true_within_the_window_and_false_past_it(self) -> None:
        assert is_recently_authenticated(NOW - timedelta(minutes=1), FIVE_MIN, NOW)
        assert is_recently_authenticated(NOW - FIVE_MIN, FIVE_MIN, NOW)
        assert not is_recently_authenticated(
            NOW - FIVE_MIN - timedelta(milliseconds=1), FIVE_MIN, NOW
        )

    def test_treats_a_missing_timestamp_as_not_recent(self) -> None:
        assert not is_recently_authenticated(None, FIVE_MIN, NOW)

    def test_treats_a_time_at_or_before_the_epoch_as_unset(self) -> None:
        epoch = datetime(1970, 1, 1, tzinfo=UTC)
        assert not is_recently_authenticated(epoch, timedelta(days=30_000), NOW)
        assert is_recently_authenticated(
            epoch + timedelta(milliseconds=1), timedelta(days=30_000), NOW
        )

    def test_treats_a_timestamp_after_now_as_recent_only_within_max_age(self) -> None:
        assert is_recently_authenticated(NOW + FIVE_MIN, FIVE_MIN, NOW)
        assert not is_recently_authenticated(
            NOW + FIVE_MIN + timedelta(milliseconds=1), FIVE_MIN, NOW
        )


class RevokeOnly:
    async def revoke_all_by_user(self, user_id: str, /) -> int:
        return 0

    async def revoke_others(self, user_id: str, keep_session_id: str, /) -> int:
        return 0


class Listable(RevokeOnly):
    async def list_by_user(self, user_id: str, /) -> list[SessionSummary]:
        if user_id != "u1":
            return []
        return [SessionSummary(id="s1", created_at=NOW, last_seen_at=NOW, user_agent="Mozilla/5.0")]


class TestSessionListing:
    async def test_supports_session_listing_narrows_a_store_that_opts_in(self) -> None:
        listable = Listable()
        assert isinstance(listable, RevocableSessionService)
        assert supports_session_listing(listable)
        rows = await listable.list_by_user("u1")
        assert [row.id for row in rows] == ["s1"]
        assert await listable.list_by_user("nobody") == []

    def test_supports_session_listing_rejects_a_revoke_only_store(self) -> None:
        assert not supports_session_listing(RevokeOnly())


# Sign-in link binding

NONCE = re.compile("[A-Za-z0-9_-]{43}")


def binding_of(nonce: str) -> str:
    return encode_base64url(hashlib.sha256(nonce.encode()).digest())


class TestCreateSignInLinkBinding:
    def test_mints_a_43_character_nonce_and_binds_links_to_its_sha256(self) -> None:
        made = create_sign_in_link_binding()
        assert NONCE.fullmatch(made.nonce.expose())
        assert made.binding == binding_of(made.nonce.expose())
        assert SIGN_IN_LINK_BINDING_PARAM == "binding"

    def test_gives_each_browser_without_a_nonce_its_own_binding(self) -> None:
        first = create_sign_in_link_binding()
        second = create_sign_in_link_binding(None)
        assert first.nonce.expose() != second.nonce.expose()
        assert first.binding != second.binding

    def test_keeps_the_nonce_a_browser_already_holds(self) -> None:
        first = create_sign_in_link_binding()
        again = create_sign_in_link_binding(first.nonce)
        assert again.nonce.expose() == first.nonce.expose()
        assert again.binding == first.binding

    @pytest.mark.parametrize("held", ["short", "a" * 44, "a" * 42 + "=", ""])
    def test_replaces_a_malformed_held_nonce(self, held: str) -> None:
        made = create_sign_in_link_binding(held)
        assert made.nonce.expose() != held
        assert NONCE.fullmatch(made.nonce.expose())

    def test_never_puts_the_nonce_in_the_binding(self) -> None:
        made = create_sign_in_link_binding()
        assert made.nonce.expose() not in made.binding


class TestVerifySignInLinkBinding:
    def test_accepts_the_browser_that_asked_for_the_link(self) -> None:
        made = create_sign_in_link_binding()
        assert verify_sign_in_link_binding(made.nonce, made.binding)
        assert verify_sign_in_link_binding(made.nonce.expose(), made.binding)

    @pytest.mark.parametrize("nonce", [None, ""])
    def test_refuses_a_browser_that_holds_no_nonce(self, nonce: str | None) -> None:
        assert not verify_sign_in_link_binding(nonce, create_sign_in_link_binding().binding)

    def test_refuses_a_browser_that_asked_for_a_different_link(self) -> None:
        made = create_sign_in_link_binding()
        other = create_sign_in_link_binding()
        assert not verify_sign_in_link_binding(other.nonce, made.binding)

    @pytest.mark.parametrize("binding", [None, "", "abc"])
    def test_refuses_a_link_whose_binding_is_missing_or_truncated(
        self, binding: str | None
    ) -> None:
        assert not verify_sign_in_link_binding(create_sign_in_link_binding().nonce, binding)

    def test_refuses_a_link_whose_binding_is_the_nonce_itself(self) -> None:
        made = create_sign_in_link_binding()
        assert not verify_sign_in_link_binding(made.nonce, made.nonce.expose())

    def test_refuses_a_malformed_nonce_even_with_its_hash(self) -> None:
        assert not verify_sign_in_link_binding("short", binding_of("short"))
