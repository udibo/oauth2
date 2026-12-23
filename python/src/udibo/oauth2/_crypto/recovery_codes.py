"""MFA recovery codes, ported from the TypeScript ``identity/mfa/recovery-codes.ts``."""

from __future__ import annotations

import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from udibo.oauth2.crypto import sha256_hash, timing_safe_equal_string
from udibo.oauth2.secret import Secret

RECOVERY_ALPHABET: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
RECOVERY_CODE_LENGTH: Final = 16
DEFAULT_COUNT: Final = 10
_NOT_CODE: Final = re.compile("[^0-9A-Z]")


def normalize_recovery_code(code: str) -> str:
    """Uppercase and drop every character outside 0-9 and A-Z."""
    return _NOT_CODE.sub("", code.upper())


def hash_recovery_code(code: str) -> str:
    """Lowercase hex SHA-256 of the normalized code."""
    return sha256_hash(normalize_recovery_code(code))


@dataclass(frozen=True, slots=True)
class GeneratedRecoveryCodes:
    """New codes to show the user once, and the hashes to store."""

    codes: tuple[Secret, ...]
    """The plaintext codes, e.g. ``"4Q7MB2XW-9ZHT3KVR"``. Show them to the user exactly once; they
    are not recoverable afterwards. Call ``expose()`` on each for its text.
    """
    hashes: tuple[str, ...]
    """The hash of each code, index-aligned with ``codes`` — persist these (see
    ``hash_recovery_code``).
    """


def generate_recovery_codes(count: int = DEFAULT_COUNT) -> GeneratedRecoveryCodes:
    """Generate ``count`` codes of two 8-character groups joined by a hyphen."""
    data = secrets.token_bytes(count * RECOVERY_CODE_LENGTH)
    codes: list[str] = []
    for i in range(count):
        chunk = data[i * RECOVERY_CODE_LENGTH : (i + 1) * RECOVERY_CODE_LENGTH]
        raw = "".join(RECOVERY_ALPHABET[byte % len(RECOVERY_ALPHABET)] for byte in chunk)
        codes.append(f"{raw[:8]}-{raw[8:]}")
    return GeneratedRecoveryCodes(
        tuple(Secret(code) for code in codes), tuple(hash_recovery_code(code) for code in codes)
    )


def verify_recovery_code(code: str, hashes: Sequence[str]) -> int | None:
    """Return the index of the stored hash ``code`` matches, in constant time.

    Index 0 is a match, so test the result with ``is not None``.
    """
    submitted = hash_recovery_code(code)
    index: int | None = None
    for i, stored in enumerate(hashes):
        if timing_safe_equal_string(stored, submitted):
            index = i
    return index
