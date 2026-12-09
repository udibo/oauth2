"""Ported from ``typescript/src/identity/migration.test.ts`` and the Rust argon2/scrypt verifier tests.

The argon2 and scrypt rows of ``conformance/vectors/legacy-password-hashes.json``
are replayed through the built-in verifiers; bcrypt has none in Python.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
from typing import Any

import pytest

from tests._shared import vector
from udibo.oauth2.identity.migration import (
    Argon2Verifier,
    LegacyPasswordVerifier,
    PasswordNotCheckedError,
    Pbkdf2Verifier,
    ScryptVerifier,
    find_legacy_verifier,
    parse_phc,
    verify_legacy_password,
)

LEGACY: Any = vector("legacy-password-hashes.json")
DJANGO_PASSWORD = "correct horse battery staple"
DJANGO_HASH = "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs="
PHC_HASH = (
    "$pbkdf2-sha256$i=100000$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ"
)
ARGON2_HASH = (
    "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
)
SCRYPT_HASH = (
    "$scrypt$ln=10,r=8,p=1$TmFDbC1zYWx0LTE2Ynl0ZQ$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk"
)


EMOJI = "\U0001f600"


def checksum(size: int) -> str:
    return base64.b64encode(bytes([7]) * size).decode()


def phc_salt(size: int) -> str:
    return base64.b64encode(bytes([3]) * size).decode().rstrip("=")


class TestPbkdf2Verifier:
    verifier = Pbkdf2Verifier()

    def test_has_a_default_id(self) -> None:
        assert self.verifier.id == "pbkdf2"
        assert Pbkdf2Verifier(id="django").id == "django"

    def test_refuses_an_empty_or_non_string_id(self) -> None:
        with pytest.raises(ValueError, match="id"):
            Pbkdf2Verifier(id="")
        with pytest.raises(TypeError, match="id"):
            Pbkdf2Verifier(id=1)  # type: ignore[arg-type]

    def test_satisfies_the_protocol(self) -> None:
        assert isinstance(self.verifier, LegacyPasswordVerifier)

    async def test_verifies_a_correct_django_format_password(self) -> None:
        assert self.verifier.can_verify(DJANGO_HASH)
        assert await self.verifier.verify(DJANGO_PASSWORD, DJANGO_HASH)

    async def test_rejects_a_wrong_password_against_a_django_hash(self) -> None:
        assert not await self.verifier.verify("wrong password", DJANGO_HASH)

    async def test_verifies_a_correct_phc_format_password(self) -> None:
        assert self.verifier.can_verify(PHC_HASH)
        assert await self.verifier.verify(DJANGO_PASSWORD, PHC_HASH)
        assert not await self.verifier.verify("nope", PHC_HASH)

    @pytest.mark.parametrize(
        ("password", "phc"),
        [
            (
                "password",
                "$pbkdf2-sha256$6400$0ZrzXitFSGltTQnBWOsdAw$Y11AchqV4b0sUisdZd0Xr97KWoymNE0LNNrnEgY4H9M",
            ),
            (
                DJANGO_PASSWORD,
                "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
            ),
            (
                DJANGO_PASSWORD,
                "$pbkdf2-sha512$25000$ep1XkerBkkQ9nEqf2h7GMA$OHC.QKuoWT.0XCH3ZICo1XISuV8XWl0/QCT9n37aobxKzOdjc1zmFFVaM0XiKLGJcOV8vojkMdu6SrOpqMcH7Q",
            ),
            (DJANGO_PASSWORD, "$pbkdf2$131000$wReUNvFYXAr3uXZKEzChSw$o/M4.bR5yaQYiGcm4royyrwt4ds"),
        ],
    )
    async def test_verifies_passlib_hashes_whose_salt_and_checksum_write_dot_for_plus(
        self, password: str, phc: str
    ) -> None:
        assert self.verifier.can_verify(phc)
        assert await self.verifier.verify(password, phc)
        assert not await self.verifier.verify("wrong password", phc)

    @pytest.mark.parametrize(
        "phc",
        [
            "$pbkdf2-sha256$029000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
            "$pbkdf2-sha256$0$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
            "$pbkdf2-sha256$2000001$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
            "$pbkdf2-md5$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
            "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk$extra",
            "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EF",
            "$pbkdf2-sha256$29000$abcde$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
            "$pbkdf2-sha256$29000$SZSo+P6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
        ],
    )
    async def test_declines_a_passlib_shaped_hash_with_malformed_parts(self, phc: str) -> None:
        assert not self.verifier.can_verify(phc)
        assert not await self.verifier.verify(DJANGO_PASSWORD, phc)

    @pytest.mark.parametrize(
        "phc",
        [
            "$2b$12$abcdefghijklmnopqrstuv",
            "pbkdf2_sha256$notanumber$salt$aGFzaA==",
            "pbkdf2_sha256$100000$salt",
            "pbkdf2_md5$1000$salt$aGFzaA==",
            "plaintext",
            "",
        ],
    )
    def test_can_verify_is_false_for_malformed_or_foreign_hashes(self, phc: str) -> None:
        assert not self.verifier.can_verify(phc)

    async def test_verify_returns_false_never_raises_for_a_hash_it_cannot_parse(self) -> None:
        assert not await self.verifier.verify(DJANGO_PASSWORD, "garbage")

    async def test_rejects_a_hash_with_an_empty_or_short_checksum(self) -> None:
        empty = "pbkdf2_sha256$100000$saltysaltZ12$"
        assert not self.verifier.can_verify(empty)
        assert not await self.verifier.verify("anything", empty)
        assert not self.verifier.can_verify("pbkdf2_sha256$100000$saltysaltZ12$aGFzaGhhc2g=")

    async def test_bounds_iterations_times_checksum_blocks(self) -> None:
        bits = hashlib.pbkdf2_hmac("sha256", DJANGO_PASSWORD.encode(), b"saltysaltZ12", 10_000, 64)
        two_blocks = f"pbkdf2_sha256$10000$saltysaltZ12${base64.b64encode(bits).decode()}"
        assert self.verifier.can_verify(two_blocks)
        assert await self.verifier.verify(DJANGO_PASSWORD, two_blocks)
        assert self.verifier.can_verify(f"pbkdf2_sha256$1000000$saltysaltZ12${checksum(64)}")
        assert not self.verifier.can_verify(f"pbkdf2_sha256$1000001$saltysaltZ12${checksum(64)}")
        assert self.verifier.can_verify(f"pbkdf2_sha256$2000000$saltysaltZ12${checksum(32)}")
        assert not self.verifier.can_verify(f"pbkdf2_sha256$2000001$saltysaltZ12${checksum(32)}")
        assert not self.verifier.can_verify(f"pbkdf2_sha1$500001$saltysaltZ12${checksum(64)}")

    @pytest.mark.parametrize(
        ("phc", "accepted"),
        [
            (f"pbkdf2_sha512$1000000$saltysaltZ12${checksum(64)}", True),
            (f"pbkdf2_sha512$1000001$saltysaltZ12${checksum(64)}", False),
            (f"pbkdf2_sha1$2000000$saltysaltZ12${checksum(20)}", True),
            (f"pbkdf2_sha1$2000001$saltysaltZ12${checksum(20)}", False),
            (f"pbkdf2_sha1$666666$saltysaltZ12${checksum(60)}", True),
            (f"pbkdf2_sha1$666667$saltysaltZ12${checksum(60)}", False),
        ],
    )
    def test_counts_a_sha512_iteration_as_two_and_a_sha1_iteration_as_one(
        self, phc: str, accepted: bool
    ) -> None:
        assert self.verifier.can_verify(phc) is accepted

    async def test_verifies_djangos_current_and_upcoming_iteration_counts(self) -> None:
        django60 = "pbkdf2_sha256$1200000$saltysaltZ12$C9Ifu/vf0K7rJtbR8AmpoVjsmuYPx6DNvrPlgF9JKWc="
        main = "pbkdf2_sha256$1800000$saltysaltZ12$0KmWmJyDys3Z8//2oLAh7w4d3jPTAc+YCm331V4cTxI="
        assert await self.verifier.verify(DJANGO_PASSWORD, django60)
        assert await self.verifier.verify(DJANGO_PASSWORD, main)

    @pytest.mark.parametrize(
        "phc",
        [
            f"pbkdf2_sha256$1$saltysaltZ12${checksum(65)}",
            f"pbkdf2_sha256$1$saltysaltZ12${checksum(1024 * 1024)}",
            f"$pbkdf2-sha256$i=1${phc_salt(1025)}${checksum(32)}",
            f"$pbkdf2-sha256$i=1${phc_salt(64 * 1024)}${checksum(32)}",
            f"pbkdf2_sha256$1${'s' * 1025}${checksum(32)}",
        ],
    )
    async def test_declines_a_checksum_over_64_bytes_or_a_salt_over_1_kib(self, phc: str) -> None:
        assert not self.verifier.can_verify(phc)
        assert not await self.verifier.verify(DJANGO_PASSWORD, phc)

    def test_accepts_a_salt_of_exactly_1_kib(self) -> None:
        assert self.verifier.can_verify(f"$pbkdf2-sha256$i=1${phc_salt(1024)}${checksum(32)}")

    async def test_declines_a_stored_string_over_2048_code_units_before_decoding(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []
        import udibo.oauth2.identity.migration as migration  # noqa: PLC0415

        real = migration.decode_base64  # type: ignore[attr-defined]

        def counting(text: str) -> bytes:
            calls.append(text)
            return real(text)

        monkeypatch.setattr(migration, "decode_base64", counting)
        for phc in (
            f"pbkdf2_sha256$1$saltysaltZ12${'A' * 2020}",
            f"$pbkdf2-sha256$i=1${'A' * 2030}${'A' * 43}",
            f"pbkdf2_sha256$1$saltysaltZ12${'A' * 1010}{EMOJI * 505}",
        ):
            assert not self.verifier.can_verify(phc)
            assert not await self.verifier.verify(DJANGO_PASSWORD, phc)
        assert calls == []

    def test_rejects_an_implausibly_high_iteration_count(self) -> None:
        huge = "pbkdf2_sha256$99999999999$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs="
        assert not self.verifier.can_verify(huge)


class TestParsePhc:
    def test_parses_an_argon2id_string_with_version_params_salt_and_hash(self) -> None:
        parsed = parse_phc("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$c29tZWhhc2g")
        assert parsed is not None
        assert parsed.id == "argon2id"
        assert parsed.version == 19
        assert dict(parsed.params) == {"m": "65536", "t": "3", "p": "4"}
        assert parsed.salt == b"somesalt"
        assert parsed.hash == b"somehash"

    def test_parses_a_params_less_string(self) -> None:
        parsed = parse_phc("$scrypt$c29tZXNhbHQ$c29tZWhhc2g")
        assert parsed is not None
        assert parsed.id == "scrypt"
        assert parsed.version is None
        assert dict(parsed.params) == {}
        assert parsed.salt
        assert parsed.hash

    @pytest.mark.parametrize("text", ["not-a-phc-string", "", "$"])
    def test_returns_none_for_non_phc_input(self, text: str) -> None:
        assert parse_phc(text) is None


class _Bcryptish:
    id = "bcrypt"

    def can_verify(self, phc: str, /) -> bool:
        return phc.startswith("$2")

    async def verify(self, password: str, phc: str, /) -> bool:
        return password == "secret"


class _Throwing:
    id = "boom"

    def can_verify(self, phc: str, /) -> bool:
        raise RuntimeError("bad connector")

    async def verify(self, password: str, phc: str, /) -> bool:
        return True


class _Raising:
    def __init__(self, error: Exception) -> None:
        self.id = "remote"
        self._error = error

    def can_verify(self, phc: str, /) -> bool:
        return True

    async def verify(self, password: str, phc: str, /) -> bool:
        raise self._error


class TestFindAndVerifyLegacyPassword:
    verifiers: tuple[LegacyPasswordVerifier, ...] = (Pbkdf2Verifier(), _Bcryptish())

    def test_selects_the_verifier_whose_can_verify_matches(self) -> None:
        found = find_legacy_verifier(self.verifiers, DJANGO_HASH)
        assert found is not None
        assert found.id == "pbkdf2"
        found = find_legacy_verifier(self.verifiers, "$2b$12$xyz")
        assert found is not None
        assert found.id == "bcrypt"
        assert find_legacy_verifier(self.verifiers, "$argon2id$x") is None

    def test_skips_a_verifier_that_raises_from_can_verify(self) -> None:
        found = find_legacy_verifier([_Throwing(), _Bcryptish()], "$2b$x")
        assert found is not None
        assert found.id == "bcrypt"

    async def test_routes_to_the_matching_verifier(self) -> None:
        assert await verify_legacy_password(self.verifiers, DJANGO_PASSWORD, DJANGO_HASH)
        assert await verify_legacy_password(self.verifiers, "secret", "$2b$12$x")
        assert not await verify_legacy_password(self.verifiers, "nope", "$2b$12$x")

    async def test_reraises_a_password_that_was_not_checked(self) -> None:
        with pytest.raises(PasswordNotCheckedError, match="budget spent"):
            await verify_legacy_password(
                [_Raising(PasswordNotCheckedError("budget spent"))], "secret", "remote$x"
            )

    def test_password_not_checked_error_carries_no_password_by_default(self) -> None:
        error = PasswordNotCheckedError()
        assert isinstance(error, Exception)
        assert str(error) == "password not checked"

    async def test_still_answers_false_when_a_verifier_raises_anything_else(self) -> None:
        assert not await verify_legacy_password([_Raising(ValueError("malformed"))], "s", "$x")

    async def test_answers_false_when_no_verifier_claims_the_hash(self) -> None:
        phc = "$scrypt$ln=16$c2FsdA$aGFzaA"
        assert find_legacy_verifier([Pbkdf2Verifier()], phc) is None
        assert not await verify_legacy_password([Pbkdf2Verifier()], "any", phc)


Verifier = Argon2Verifier | ScryptVerifier


def _concurrency_cases() -> list[tuple[str, Verifier, str]]:
    return [
        ("argon2", Argon2Verifier(max_concurrent=1), ARGON2_HASH),
        ("scrypt", ScryptVerifier(max_concurrent=1), SCRYPT_HASH),
    ]


@pytest.mark.parametrize(
    ("format_name", "verifier"), [("argon2", Argon2Verifier()), ("scrypt", ScryptVerifier())]
)
async def test_passes_the_shared_legacy_vectors(format_name: str, verifier: Verifier) -> None:
    cases = LEGACY[format_name]
    assert cases
    for case in cases:
        assert verifier.can_verify(case["hash"]), case["name"]
        assert await verifier.verify(case["password"], case["hash"]) is case["matches"], case[
            "name"
        ]


@pytest.mark.parametrize(("format_name", "verifier", "phc"), _concurrency_cases())
async def test_refuses_a_check_past_the_concurrency_limit(
    format_name: str, verifier: Verifier, phc: str
) -> None:
    first = asyncio.create_task(verifier.verify("wrong", phc))
    await asyncio.sleep(0)
    with pytest.raises(
        PasswordNotCheckedError, match=f"{format_name} verifier is at its limit of 1"
    ):
        await verifier.verify("wrong", phc)
    assert await first is False
    assert await verifier.verify("wrong", phc) is False


@pytest.mark.parametrize(("format_name", "verifier", "phc"), _concurrency_cases())
async def test_declines_without_a_slot_when_the_hash_is_not_recognized(
    format_name: str, verifier: Verifier, phc: str
) -> None:
    first = asyncio.create_task(verifier.verify("wrong", phc))
    await asyncio.sleep(0)
    assert await verifier.verify("wrong", "$unknown$x") is False
    assert await first is False


@pytest.mark.parametrize("make", [Argon2Verifier, ScryptVerifier])
@pytest.mark.parametrize("option", ["max_concurrent", "max_parallelism", "max_memory"])
def test_refuses_a_zero_or_non_integer_limit(make: type[Verifier], option: str) -> None:
    name = (
        option
        if option != "max_memory"
        else ("max_memory_kib" if make is Argon2Verifier else "max_memory_bytes")
    )
    with pytest.raises(ValueError, match="at least 1"):
        make(**{name: 0})  # type: ignore[arg-type] # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="int"):
        make(**{name: True})  # type: ignore[arg-type] # pyright: ignore[reportArgumentType]


class TestArgon2Verifier:
    def test_has_a_default_id(self) -> None:
        assert Argon2Verifier().id == "argon2"
        assert Argon2Verifier(id="argon2id").id == "argon2id"

    @pytest.mark.parametrize(
        "phc",
        [
            ARGON2_HASH.replace("argon2id", "argon2x", 1),
            ARGON2_HASH.replace("v=19", "v=18", 1),
            ARGON2_HASH.replace("m=65536,t=2,p=1", "m=65536,t=2", 1),
            ARGON2_HASH.replace("m=65536,t=2,p=1", "m=65536,t=2,p=1,keyid=8PDw8A", 1),
            ARGON2_HASH.replace("m=65536,t=2,p=1", "m=65536,t=2,p=1,data=Dw8PDw8P", 1),
            ARGON2_HASH.replace("m=65536,t=2,p=1", "m=65536,t=2,q=1", 1),
            ARGON2_HASH.replace("m=65536", "m=+65536", 1),
            ARGON2_HASH.replace("m=65536", "m=", 1),
            ARGON2_HASH.replace("t=2", "t=0", 1),
            ARGON2_HASH.replace("p=1", "p=0", 1),
            ARGON2_HASH.replace("m=65536", "m=7", 1),
            ARGON2_HASH.replace("m=65536", "m=99999999999", 1),
            ARGON2_HASH.replace("$c29tZXNhbHQ$", "$c2FsdA$", 1),
            ARGON2_HASH.replace("$c29tZXNhbHQ$", "$$", 1),
            ARGON2_HASH.replace(
                "$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "$CTFhFdXPJO1aFaMaO6Mm", 1
            ),
            ARGON2_HASH.replace("$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "", 1),
            ARGON2_HASH + "A" * 2048,
        ],
    )
    async def test_declines_unknown_ids_versions_and_parameters(self, phc: str) -> None:
        verifier = Argon2Verifier()
        assert not verifier.can_verify(phc)
        assert not await verifier.verify("password", phc)

    @pytest.mark.parametrize(
        "phc",
        [
            ARGON2_HASH + "$extra",
            ARGON2_HASH.replace("m=65536,t=2,p=1", "m=1,t=2,p=1,m=65536", 1),
            ARGON2_HASH.replace("m=65536,t=2,p=1", "m=65536,t=2,p=1,junk", 1),
            ARGON2_HASH.replace("v=19", "v=+19", 1),
            ARGON2_HASH.replace("v=19", "v=019", 1),
            ARGON2_HASH.replace("m=65536", "m=065536", 1),
            ARGON2_HASH.replace("c29tZXNhbHQ", "c29tZXNhbHQ=", 1),
            ARGON2_HASH.replace("c29tZXNhbHQ", phc_salt(1100), 1),
        ],
    )
    def test_declines_lenient_phc_forms(self, phc: str) -> None:
        assert not Argon2Verifier().can_verify(phc)

    def test_accepts_parameters_in_any_order(self) -> None:
        verifier = Argon2Verifier()
        assert verifier.can_verify(ARGON2_HASH)
        assert verifier.can_verify(ARGON2_HASH.replace("m=65536,t=2,p=1", "t=2,p=1,m=65536", 1))

    def test_caps_memory_passes_and_lanes(self) -> None:
        verifier = Argon2Verifier()
        assert verifier.can_verify(ARGON2_HASH.replace("m=65536", "m=262144", 1))
        assert not verifier.can_verify(ARGON2_HASH.replace("m=65536", "m=262145", 1))
        assert verifier.can_verify(ARGON2_HASH.replace("t=2", "t=10", 1))
        assert not verifier.can_verify(ARGON2_HASH.replace("t=2", "t=11", 1))
        assert verifier.can_verify(ARGON2_HASH.replace("p=1", "p=16", 1))
        assert not verifier.can_verify(ARGON2_HASH.replace("p=1", "p=17", 1))
        assert not Argon2Verifier(max_memory_kib=65535).can_verify(ARGON2_HASH)
        assert not Argon2Verifier(max_iterations=1).can_verify(ARGON2_HASH)
        lanes = ARGON2_HASH.replace("p=1", "p=2", 1)
        assert not Argon2Verifier(max_parallelism=1).can_verify(lanes)


class TestScryptVerifier:
    def test_has_a_default_id(self) -> None:
        assert ScryptVerifier().id == "scrypt"
        assert ScryptVerifier(id="firebase").id == "firebase"

    @pytest.mark.parametrize(
        "phc",
        [
            SCRYPT_HASH.replace("$scrypt$", "$scrypt2$", 1),
            SCRYPT_HASH.replace("$scrypt$", "$scrypt$v=1$", 1),
            SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=10,r=8", 1),
            SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=10,r=8,p=1,x=1", 1),
            SCRYPT_HASH.replace("ln=10,r=8,p=1", "n=1024,r=8,p=1", 1),
            SCRYPT_HASH.replace("ln=10", "ln=0", 1),
            SCRYPT_HASH.replace("ln=10", "ln=64", 1),
            SCRYPT_HASH.replace("r=8", "r=0", 1),
            SCRYPT_HASH.replace("p=1", "p=0", 1),
            SCRYPT_HASH.replace("r=8", "r=-8", 1),
            SCRYPT_HASH.replace(
                "$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk", "$mY+0WQT2BY9S6u9B7FUL", 1
            ),
            SCRYPT_HASH.replace("$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk", "", 1),
            SCRYPT_HASH + "A" * 2048,
        ],
    )
    async def test_declines_unknown_ids_versions_and_parameters(self, phc: str) -> None:
        verifier = ScryptVerifier()
        assert not verifier.can_verify(phc)
        assert not await verifier.verify("password", phc)

    async def test_declines_block_size_times_parallelism_of_2_pow_30(self) -> None:
        verifier = ScryptVerifier(max_memory_bytes=2**31 - 1 - 2**21, max_parallelism=2**32 - 1)
        huge = SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=1,r=2147483648,p=2", 1)
        assert not verifier.can_verify(huge)
        assert not await verifier.verify("password", huge)
        assert not verifier.can_verify(
            SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=1,r=536870912,p=2", 1)
        )

    @pytest.mark.parametrize(
        "phc",
        [
            SCRYPT_HASH + "$extra",
            SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=10,r=8,p=1,ln=10", 1),
            SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=10,r=8,p=1,junk", 1),
            SCRYPT_HASH.replace("ln=10", "ln=010", 1),
            SCRYPT_HASH.replace("TmFDbC1zYWx0LTE2Ynl0ZQ", "TmFDbC1zYWx0LTE2Ynl0ZQ==", 1),
            SCRYPT_HASH.replace("TmFDbC1zYWx0LTE2Ynl0ZQ", phc_salt(1100), 1),
        ],
    )
    def test_declines_lenient_phc_forms(self, phc: str) -> None:
        assert not ScryptVerifier().can_verify(phc)

    def test_caps_memory_and_parallelism(self) -> None:
        verifier = ScryptVerifier()
        assert verifier.can_verify(SCRYPT_HASH)
        assert verifier.can_verify(SCRYPT_HASH.replace("ln=10", "ln=17", 1))
        assert not verifier.can_verify(SCRYPT_HASH.replace("ln=10", "ln=18", 1))
        assert not verifier.can_verify(
            SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=1,r=1048576,p=4", 1)
        )
        assert not verifier.can_verify(SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=1,r=524289,p=1", 1))
        assert verifier.can_verify(SCRYPT_HASH.replace("ln=10,r=8,p=1", "ln=1,r=524288,p=1", 1))
        assert not verifier.can_verify(
            SCRYPT_HASH.replace("r=8", "r=4294967295", 1).replace("ln=10", "ln=63", 1)
        )
        assert verifier.can_verify(SCRYPT_HASH.replace("p=1", "p=4", 1))
        assert not verifier.can_verify(SCRYPT_HASH.replace("p=1", "p=5", 1))
        assert not ScryptVerifier(max_memory_bytes=1024 * 1024 - 1).can_verify(SCRYPT_HASH)
        assert not ScryptVerifier(max_parallelism=1).can_verify(
            SCRYPT_HASH.replace("p=1", "p=2", 1)
        )


async def test_keeps_a_cancelled_checks_slot_until_its_thread_finishes() -> None:
    verifier = ScryptVerifier(max_concurrent=1)
    heavy = SCRYPT_HASH.replace("ln=10", "ln=16", 1)
    running = asyncio.create_task(verifier.verify("wrong", heavy))
    await asyncio.sleep(0.01)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running
    with pytest.raises(PasswordNotCheckedError):
        await verifier.verify("wrong", SCRYPT_HASH)
    for _ in range(500):
        await asyncio.sleep(0.01)
        try:
            assert await verifier.verify("wrong", SCRYPT_HASH) is False
            break
        except PasswordNotCheckedError:
            continue
    else:  # pragma: no cover - the derivation takes well under five seconds
        pytest.fail("the slot was never released")


def test_scrypt_refuses_a_memory_limit_hashlib_cannot_use() -> None:
    with pytest.raises(ValueError, match="max_memory_bytes must be at most"):
        ScryptVerifier(max_memory_bytes=2**31)


def test_scrypt_declines_a_cost_rfc_7914_forbids_for_the_block_size() -> None:
    verifier = ScryptVerifier()
    assert not verifier.can_verify(SCRYPT_HASH.replace("ln=10,r=8", "ln=16,r=1", 1))
    assert verifier.can_verify(SCRYPT_HASH.replace("ln=10,r=8", "ln=15,r=1", 1))


def test_argon2_declines_a_salt_one_byte_under_the_floor() -> None:
    seven = base64.b64encode(b"saltsal").decode().rstrip("=")
    eight = base64.b64encode(b"saltsalt").decode().rstrip("=")
    verifier = Argon2Verifier()
    assert not verifier.can_verify(ARGON2_HASH.replace("c29tZXNhbHQ", seven, 1))
    assert verifier.can_verify(ARGON2_HASH.replace("c29tZXNhbHQ", eight, 1))


class _Truthy:
    id = "truthy"

    def __init__(self, answer: object) -> None:
        self.answer = answer

    def can_verify(self, phc: str, /) -> bool:
        return True

    async def verify(self, password: str, phc: str, /) -> bool:
        return self.answer  # type: ignore[return-value]


@pytest.mark.parametrize("answer", ["yes", 1, [True]])
async def test_counts_only_true_from_a_verifier_as_a_match(answer: object) -> None:
    assert await verify_legacy_password([_Truthy(answer)], "pw", "$x") is False
    assert await verify_legacy_password([_Truthy(True)], "pw", "$x") is True
