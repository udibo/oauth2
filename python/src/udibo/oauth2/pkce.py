"""PKCE (RFC 7636): code verifiers and ``S256`` challenges.

>>> from udibo.oauth2 import pkce
>>> pkce.s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import uuid
from collections.abc import Callable, Mapping
from typing import Final

from udibo.oauth2.text import utf8_encode

__all__ = [
    "CHALLENGE_METHODS",
    "CODE_VERIFIER_MAX_LENGTH",
    "CODE_VERIFIER_MIN_LENGTH",
    "CODE_VERIFIER_PATTERN",
    "ChallengeMethod",
    "generate_code_verifier",
    "generate_state",
    "get_challenge_method",
    "s256_challenge",
    "validate_code_challenge",
    "validate_code_verifier",
    "verify_code_challenge",
]

CODE_VERIFIER_MIN_LENGTH: Final = 43
CODE_VERIFIER_MAX_LENGTH: Final = 128
CODE_VERIFIER_PATTERN: Final = re.compile(r"[A-Za-z0-9\-._~]+")
"""The characters a code verifier may hold; use with ``fullmatch``."""

ChallengeMethod = Callable[[str], str]
"""Turns a code verifier into its challenge."""


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def s256_challenge(verifier: str) -> str:
    """Return the ``S256`` challenge of ``verifier``: base64url(SHA-256(verifier))."""
    return _base64url(hashlib.sha256(utf8_encode(verifier)).digest())


CHALLENGE_METHODS: Final[Mapping[str, ChallengeMethod]] = {"S256": s256_challenge}
"""The built-in challenge methods. ``plain`` is not offered."""


def validate_code_verifier(verifier: str) -> bool:
    """Whether ``verifier`` is 43 to 128 unreserved characters (RFC 7636 section 4.1)."""
    return (
        CODE_VERIFIER_MIN_LENGTH <= len(verifier) <= CODE_VERIFIER_MAX_LENGTH
        and CODE_VERIFIER_PATTERN.fullmatch(verifier) is not None
    )


def validate_code_challenge(challenge: str, method: str | None = None) -> bool:
    """Whether a challenge is well formed for ``S256`` or ``plain``.

    A challenge for another method is left to that method to judge.
    """
    if ("S256" if method is None else method) not in ("S256", "plain"):
        return True
    return validate_code_verifier(challenge)


def get_challenge_method(
    methods: Mapping[str, ChallengeMethod], method: str | None = None
) -> ChallengeMethod | None:
    """Look up ``method`` (``S256`` when not given) in ``methods``."""
    return methods.get("S256" if method is None else method)


def verify_code_challenge(verifier: str, challenge: str, method: str = "S256") -> bool:
    """Whether ``verifier`` produces ``challenge`` with ``method``, compared in constant time."""
    challenge_method = get_challenge_method(CHALLENGE_METHODS, method)
    if challenge_method is None or not validate_code_verifier(verifier):
        return False
    expected = challenge_method(verifier)
    # surrogatepass: a lone surrogate in the challenge compares unequal instead of raising.
    return hmac.compare_digest(expected.encode("ascii"), challenge.encode("utf-8", "surrogatepass"))


def generate_code_verifier() -> str:
    """Generate a code verifier from 32 random bytes."""
    return _base64url(secrets.token_bytes(32))


def generate_state() -> str:
    """Generate a ``state`` value for CSRF protection: a random UUID (RFC 6749 section 10.12)."""
    return str(uuid.uuid4())
