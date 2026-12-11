"""MFA recovery codes: single-use fallbacks for a lost authenticator, stored as hashes."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from udibo.oauth2._crypto import recovery_codes as _recovery
from udibo.oauth2._crypto.recovery_codes import GeneratedRecoveryCodes

__all__ = [
    "DEFAULT_RECOVERY_CODE_COUNT",
    "RECOVERY_CODE_LENGTH",
    "GeneratedRecoveryCodes",
    "RecoveryCodeMatch",
    "generate_recovery_codes",
    "hash_recovery_code",
    "normalize_recovery_code",
    "verify_recovery_code",
]

RECOVERY_CODE_LENGTH: Final = _recovery.RECOVERY_CODE_LENGTH
"""How many characters a recovery code has once normalized."""

DEFAULT_RECOVERY_CODE_COUNT: Final = _recovery.DEFAULT_COUNT
"""How many recovery codes are issued unless told otherwise."""


@dataclass(frozen=True, slots=True)
class RecoveryCodeMatch:
    """A recovery code that matched, and the position of its stored hash."""

    index: int
    """The position of the matched code's stored hash."""


def normalize_recovery_code(code: str) -> str:
    """Upper-case ``code`` and drop every character outside 0-9 and A-Z."""
    return _recovery.normalize_recovery_code(code)


def hash_recovery_code(code: str) -> str:
    """Return the lowercase hex SHA-256 of the normalized code, the form to store."""
    return _recovery.hash_recovery_code(code)


def generate_recovery_codes(*, count: int = DEFAULT_RECOVERY_CODE_COUNT) -> GeneratedRecoveryCodes:
    """Generate ``count`` codes to show the user once, and the hashes to store.

    Each code is two groups of eight characters from a 32-letter alphabet
    without I, L, O or U, joined by a hyphen: 80 random bits.

    Raises:
        ValueError: When ``count`` is not a positive int.

    """
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ValueError("recovery code count must be a positive integer")
    return _recovery.generate_recovery_codes(count)


def verify_recovery_code(code: str, hashes: Sequence[str]) -> RecoveryCodeMatch | None:
    """Find the stored hash ``code`` matches, comparing every hash in constant time.

    This does not burn the code: remove the hash with a single atomic
    delete, as :class:`MfaService` does.
    """
    index = _recovery.verify_recovery_code(code, hashes)
    return None if index is None else RecoveryCodeMatch(index)
