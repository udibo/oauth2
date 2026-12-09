"""The public TOTP and recovery-code functions in udibo.oauth2.identity.mfa."""

from __future__ import annotations

import base64
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from udibo.oauth2.identity.mfa import (
    RECOVERY_CODE_LENGTH,
    RecoveryCodeMatch,
    TotpAlgorithm,
    TotpMatch,
    build_otpauth_uri,
    decode_totp_secret,
    generate_recovery_codes,
    generate_totp_code,
    generate_totp_secret,
    hash_recovery_code,
    normalize_recovery_code,
    verify_recovery_code,
    verify_totp_code,
)
from udibo.oauth2.secret import Secret

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_STEP = timedelta(seconds=30)
_SEEDS: dict[TotpAlgorithm, bytes] = {
    "SHA-1": b"12345678901234567890",
    "SHA-256": b"12345678901234567890123456789012",
    "SHA-512": b"1234567890123456789012345678901234567890123456789012345678901234",
}
_RFC = [
    (59, {"SHA-1": "94287082", "SHA-256": "46119246", "SHA-512": "90693936"}),
    (1111111109, {"SHA-1": "07081804", "SHA-256": "68084774", "SHA-512": "25091201"}),
    (1111111111, {"SHA-1": "14050471", "SHA-256": "67062674", "SHA-512": "99943326"}),
    (1234567890, {"SHA-1": "89005924", "SHA-256": "91819424", "SHA-512": "93441116"}),
    (2000000000, {"SHA-1": "69279037", "SHA-256": "90698825", "SHA-512": "38618901"}),
    (20000000000, {"SHA-1": "65353130", "SHA-256": "77737706", "SHA-512": "47863826"}),
]
_SECRET = _SEEDS["SHA-1"]


def _at(seconds: float) -> datetime:
    return _EPOCH + timedelta(seconds=seconds)


@pytest.mark.parametrize("algorithm", list(_SEEDS))
def test_matches_the_rfc_6238_vectors(algorithm: TotpAlgorithm) -> None:
    for seconds, codes in _RFC:
        assert (
            generate_totp_code(_SEEDS[algorithm], at=_at(seconds), digits=8, algorithm=algorithm)
            == codes[algorithm]
        )


def test_accepts_the_secret_as_base32_padded_unpadded_or_lowercase() -> None:
    padded = base64.b32encode(_SECRET).decode()
    unpadded = padded.replace("=", "")
    secrets: list[str | Secret] = [padded, unpadded, unpadded.lower(), Secret(unpadded)]
    for secret in secrets:
        assert generate_totp_code(secret, at=_at(59), digits=8) == "94287082"


def test_defaults_to_six_zero_padded_digits() -> None:
    assert generate_totp_code(_SECRET, at=_at(59)) == "287082"


def test_refuses_a_naive_time() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        generate_totp_code(_SECRET, at=datetime(2026, 1, 1))


def test_generates_twenty_random_bytes_with_an_unpadded_base32() -> None:
    generated = generate_totp_secret()
    assert len(generated.secret) == 20
    assert re.fullmatch("[A-Z2-7]{32}", generated.base32.expose())
    assert decode_totp_secret(generated.base32.expose()) == generated.secret
    assert generate_totp_secret().base32.expose() != generated.base32.expose()


def test_decode_tolerates_lowercase_whitespace_and_missing_padding() -> None:
    generated = generate_totp_secret()
    text = generated.base32.expose()
    assert decode_totp_secret(text.lower()) == generated.secret
    assert decode_totp_secret(f"{text[:4]} {text[4:]}") == generated.secret
    assert decode_totp_secret(f"{text}========"[:40]) == generated.secret
    with pytest.raises(ValueError, match="invalid character"):
        decode_totp_secret("not base32!")


def test_accepts_the_exact_step_and_reports_it() -> None:
    assert verify_totp_code(_SECRET, "94287082", at=_at(59), digits=8, windows=0) == TotpMatch(1)


def test_accepts_one_step_of_skew_by_default_and_refuses_beyond() -> None:
    at = _at(1_111_111_111)
    code = generate_totp_code(_SECRET, at=at)
    for skew in (-1, 0, 1):
        assert verify_totp_code(_SECRET, code, at=at + skew * _STEP) == TotpMatch(
            1_111_111_111 // 30
        )
    for skew in (-2, 2):
        assert verify_totp_code(_SECRET, code, at=at + skew * _STEP) is None
    assert verify_totp_code(_SECRET, code, at=at + 2 * _STEP, windows=2) is not None
    previous = generate_totp_code(_SECRET, at=at - _STEP)
    assert verify_totp_code(_SECRET, previous, at=at, windows=0) is None


@pytest.mark.parametrize("code", ["", "12345", "1234567", "94287o82", "castle", "٩" * 8])
def test_refuses_malformed_codes(code: str) -> None:
    assert verify_totp_code(_SECRET, code, at=_at(59), digits=8) is None


def test_accepts_a_code_with_the_spaced_grouping_apps_display() -> None:
    assert verify_totp_code(_SECRET, "9428 7082", at=_at(59), digits=8, windows=0) == TotpMatch(1)


def test_prefers_the_newest_step_when_adjacent_steps_share_a_code() -> None:
    step = 1
    code = generate_totp_code(_SECRET, at=_EPOCH, digits=1)
    while True:
        following = generate_totp_code(_SECRET, at=_EPOCH + step * _STEP, digits=1)
        if following == code:
            break
        code = following
        step += 1
        assert step < 1000
    assert verify_totp_code(_SECRET, code, at=_EPOCH + step * _STEP, digits=1) == TotpMatch(step)


def test_skips_negative_steps_at_the_epoch() -> None:
    code = generate_totp_code(_SECRET, at=_EPOCH)
    assert verify_totp_code(_SECRET, code, at=_EPOCH) == TotpMatch(0)


def test_supports_the_replay_contract() -> None:
    at = _at(1_111_111_111)
    code = generate_totp_code(_SECRET, at=at)
    first = verify_totp_code(_SECRET, code, at=at)
    assert first is not None
    replay = verify_totp_code(_SECRET, code, at=at + _STEP)
    assert replay is not None
    assert replay.step <= first.step
    following = verify_totp_code(_SECRET, generate_totp_code(_SECRET, at=at + _STEP), at=at + _STEP)
    assert following is not None
    assert following.step > first.step


@pytest.mark.parametrize(
    "options",
    [
        {"digits": 0},
        {"digits": 6.5},
        {"digits": True},
        {"period": timedelta(0)},
        {"period": timedelta(seconds=1.5)},
        {"period": 30},
        {"windows": -1},
    ],
)
def test_refuses_unusable_parameters(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"^totp "):
        verify_totp_code(_SECRET, "123456", at=_EPOCH, **options)


def test_refuses_an_unknown_algorithm() -> None:
    algorithm: Any = "MD5"
    with pytest.raises(ValueError, match="algorithm"):
        generate_totp_code(_SECRET, at=_EPOCH, algorithm=algorithm)


def test_otpauth_uri_encodes_the_issuer_in_label_and_query() -> None:
    uri = build_otpauth_uri(
        secret="JBSWY3DPEHPK3PXP", issuer="Udibo App", account_name="user+tag@example.com"
    )
    assert uri == (
        "otpauth://totp/Udibo%20App:user%2Btag%40example.com"
        "?secret=JBSWY3DPEHPK3PXP&issuer=Udibo%20App&algorithm=SHA1&digits=6&period=30"
    )


def test_otpauth_uri_encodes_as_encode_uri_component() -> None:
    uri = build_otpauth_uri(secret="JBSWY3DP", issuer="a!'()*-._~ é/?&=", account_name="x")
    assert uri.startswith("otpauth://totp/a!'()*-._~%20%C3%A9%2F%3F%26%3D:x?")
    with pytest.raises(UnicodeEncodeError):
        build_otpauth_uri(secret="JBSWY3DP", issuer="\ud800", account_name="x")


def test_otpauth_uri_renders_non_default_parameters() -> None:
    uri = build_otpauth_uri(
        secret=Secret("JBSWY3DPEHPK3PXP"),
        issuer="Udibo",
        account_name="a@b.co",
        digits=8,
        period=timedelta(minutes=1),
        algorithm="SHA-256",
    )
    assert "algorithm=SHA256" in uri
    assert "digits=8" in uri
    assert "period=60" in uri


def test_otpauth_uri_normalizes_the_secret() -> None:
    uri = build_otpauth_uri(secret="jbswy3dp ehpk3pxp====", issuer="Udibo", account_name="a@b.co")
    assert "secret=JBSWY3DPEHPK3PXP&" in uri


@pytest.mark.parametrize(
    "secret",
    ["ABC&algorithm=SHA256", "", "====", "JBSW\N{LATIN SMALL LETTER DOTLESS I}Y3DP", "JBSW1Y3DP"],
)
def test_otpauth_uri_refuses_a_secret_that_is_not_base32(secret: str) -> None:
    with pytest.raises(ValueError, match="base32"):
        build_otpauth_uri(secret=secret, issuer="Udibo", account_name="a@b.co")


@pytest.mark.parametrize(
    "options",
    [
        {"digits": 0},
        {"digits": -1},
        {"digits": 6.5},
        {"period": timedelta(0)},
        {"algorithm": "MD5"},
    ],
)
def test_otpauth_uri_refuses_unusable_parameters(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="totp"):
        build_otpauth_uri(
            secret="JBSWY3DPEHPK3PXP", issuer="Udibo", account_name="a@b.co", **options
        )


def test_recovery_codes_round_trip() -> None:
    generated = generate_recovery_codes(count=3)
    assert len(generated.codes) == len(generated.hashes) == 3
    for code in generated.codes:
        assert re.fullmatch("[0-9A-HJKMNP-TV-Z]{8}-[0-9A-HJKMNP-TV-Z]{8}", code.expose())
        assert len(normalize_recovery_code(code.expose())) == RECOVERY_CODE_LENGTH
        assert hash_recovery_code(code.expose()) in generated.hashes
    second = generated.codes[1].expose()
    assert verify_recovery_code(
        second.lower().replace("-", " "), generated.hashes
    ) == RecoveryCodeMatch(1)
    assert verify_recovery_code(generated.codes[0].expose(), generated.hashes) == RecoveryCodeMatch(
        0
    )
    assert verify_recovery_code("0000-0000", generated.hashes) is None
    assert verify_recovery_code(second, []) is None
    assert len(generate_recovery_codes().codes) == 10


@pytest.mark.parametrize("count", [0, -1, True, 2.0])
def test_recovery_codes_refuse_a_count_that_is_not_positive(count: Any) -> None:
    with pytest.raises(ValueError, match="count"):
        generate_recovery_codes(count=count)


def test_refuses_a_time_before_the_epoch_when_generating() -> None:
    with pytest.raises(ValueError, match="before the Unix epoch"):
        generate_totp_code(_SECRET, at=_EPOCH - timedelta(milliseconds=1))
    assert verify_totp_code(_SECRET, "123456", at=_EPOCH - timedelta(days=1)) is None


def test_checks_the_algorithm_before_the_code_shape() -> None:
    algorithm: Any = "MD5"
    with pytest.raises(ValueError, match="algorithm"):
        verify_totp_code(_SECRET, "12345x", at=_EPOCH, algorithm=algorithm)


def test_otpauth_uri_escapes_injection_through_the_account_name() -> None:
    uri = build_otpauth_uri(secret="JBSWY3DP", issuer="Udibo", account_name="u@x\n&secret=AAAA")
    assert uri.startswith("otpauth://totp/Udibo:u%40x%0A%26secret%3DAAAA?secret=JBSWY3DP&")
