"""The shared ID token key set and claim rules, below DirectClient and the connectors."""

from __future__ import annotations

from typing import Any

import pytest

from tests._fake_auth_server import ID_TOKEN_JWKS, ISSUER, NOW, id_token
from udibo.oauth2._id_token_claims import OriginalClaims, id_token_claims_problem
from udibo.oauth2._id_token_keys import IdTokenKeySet, static_keys
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.testing import ManualClock

NOW_S = int(NOW.timestamp())


class Refused(Exception):
    pass


def key_set(**options: Any) -> IdTokenKeySet:
    options.setdefault("source", static_keys(ID_TOKEN_JWKS))
    return IdTokenKeySet(
        label="the test issuer",
        clock=ManualClock(NOW),
        fail=lambda message, _cause: Refused(message),
        **options,
    )


def test_refuses_an_algorithm_it_cannot_verify() -> None:
    with pytest.raises(ValueError, match='"PS256" is not supported'):
        key_set(algorithms=["PS256"])


async def test_refuses_a_token_without_three_segments() -> None:
    with pytest.raises(Refused, match=r"malformed id_token\.$"):
        await key_set().verify("a.b")


async def test_requires_a_kid_when_asked() -> None:
    with pytest.raises(Refused, match='no "kid"'):
        await key_set(require_kid=True).verify(
            id_token().replace(id_token().split(".")[0], "eyJhbGciOiJFUzI1NiJ9")
        )


async def test_an_rsa_key_without_a_usable_modulus_is_skipped() -> None:
    keys = [{"kty": "RSA", "n": 7, "e": "AQAB"}, {"kty": "RSA", "n": "+/", "e": "AQAB"}]
    with pytest.raises(Refused, match="has no ES256 key"):
        await key_set(source=keys).verify(id_token())


def claims(**extra: Any) -> dict[str, object]:
    return {"iss": ISSUER, "aud": "app", "sub": "u", "exp": NOW_S + 60, "iat": NOW_S, **extra}


def problem(token_claims: dict[str, object], original: OriginalClaims) -> object:
    return id_token_claims_problem(
        token_claims,
        issuers=[ISSUER],
        client_id="app",
        leeway_seconds=120,
        now=NOW,
        original=original,
    )


@pytest.mark.parametrize(
    ("sub", "original_sub", "same"),
    [
        ("u", "u", True),
        ({"a": 1}, {"a": 1}, False),
        ([1], [1], False),
        (True, True, True),
        (True, 1, False),
        (1, 1, True),
        (ABSENT, ABSENT, True),
        ("u", ABSENT, False),
    ],
)
def test_compares_the_original_subject_as_javascript_does(
    sub: object, original_sub: object, same: bool
) -> None:
    token_claims = claims(sub=sub)
    if sub is ABSENT:
        del token_claims["sub"]
    found = problem(token_claims, OriginalClaims(ISSUER, original_sub))
    assert (found is None) is same
