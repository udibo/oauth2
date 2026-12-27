"""TOTP (RFC 6238) and its HOTP core, ported from the TypeScript ``identity/mfa/totp.ts``."""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
from dataclasses import dataclass
from typing import Final, Literal

from udibo.oauth2._crypto.encoding import decode_base32, encode_base32
from udibo.oauth2.crypto import timing_safe_equal_string
from udibo.oauth2.secret import Secret
from udibo.oauth2.text import TEXT_WHITESPACE

TotpAlgorithm = Literal["SHA-1", "SHA-256", "SHA-512"]

DEFAULT_DIGITS: Final = 6
DEFAULT_PERIOD_SECONDS: Final = 30
DEFAULT_ALGORITHM: Final[TotpAlgorithm] = "SHA-1"
DEFAULT_WINDOWS: Final = 1
_DIGESTS: Final = {"SHA-1": hashlib.sha1, "SHA-256": hashlib.sha256, "SHA-512": hashlib.sha512}
_CODE: Final = re.compile("[0-9]+")


def _positive_integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def validate_totp_params(
    *, digits: int | None = None, period_seconds: int | None = None, windows: int | None = None
) -> None:
    """Raise :class:`ValueError` for a non-positive digit count or period, or negative windows."""
    if digits is not None and not _positive_integer(digits):
        raise ValueError("totp digits must be a positive integer")
    if period_seconds is not None and not _positive_integer(period_seconds):
        raise ValueError("totp period must be a positive integer")
    if windows is not None and not (
        _positive_integer(windows) or (type(windows) is int and windows == 0)
    ):
        raise ValueError("totp windows must be a non-negative integer")


def _strip(value: str, extra: str = "") -> str:
    return "".join(char for char in value if char not in TEXT_WHITESPACE and char not in extra)


def decode_totp_secret(base32: str) -> bytes:
    """Decode a base32 secret: case, whitespace and padding are ignored.

    Raises:
        ValueError: When it is not base32.

    """
    stripped = _strip(base32, "=")
    # Refuse non-ASCII before upper-casing: dotless i and long s upper-case to ASCII.
    if not stripped.isascii():
        raise ValueError("invalid character")
    normalized = stripped.upper()
    return decode_base32(normalized + "=" * ((8 - len(normalized) % 8) % 8))


@dataclass(frozen=True, slots=True)
class GeneratedTotpSecret:
    """A new TOTP secret held as unpadded base32 for the authenticator."""

    base32: Secret
    """The secret encoded as unpadded RFC 4648 base32 — the form authenticator apps accept for
    manual entry and the ``otpauth://`` URI carries. Call ``base32.expose()`` for its text.
    """

    def expose_bytes(self) -> bytes:
        """Decode the wrapped base32 secret when raw key bytes are required."""
        return decode_totp_secret(self.base32.expose())


def generate_totp_secret() -> GeneratedTotpSecret:
    """Generate a 20-byte TOTP secret."""
    secret = secrets.token_bytes(20)
    return GeneratedTotpSecret(Secret(encode_base32(secret).replace("=", "")))


def _hotp(key: bytes, counter: int, digits: int, algorithm: TotpAlgorithm) -> str:
    digest = _DIGESTS.get(algorithm)
    if digest is None:
        raise ValueError(f"unsupported totp algorithm: {algorithm!r}")
    mac = hmac.digest(key, counter.to_bytes(8, "big"), digest)
    offset = mac[-1] & 0x0F
    binary = (
        ((mac[offset] & 0x7F) << 24)
        | (mac[offset + 1] << 16)
        | (mac[offset + 2] << 8)
        | mac[offset + 3]
    )
    return str(binary % 10**digits).rjust(digits, "0")


def _key_bytes(secret: str | Secret | bytes) -> bytes:
    if isinstance(secret, bytes):
        return secret
    return decode_totp_secret(Secret.of(secret).expose())


def _time_step(timestamp_ms: int, period_seconds: int) -> int:
    return math.floor(timestamp_ms / 1000 / period_seconds)


def generate_totp_code(
    secret: str | Secret | bytes,
    *,
    timestamp_ms: int,
    digits: int = DEFAULT_DIGITS,
    period_seconds: int = DEFAULT_PERIOD_SECONDS,
    algorithm: TotpAlgorithm = DEFAULT_ALGORITHM,
) -> str:
    """Return the code for the time step holding ``timestamp_ms`` (milliseconds since the epoch)."""
    validate_totp_params(digits=digits, period_seconds=period_seconds)
    return _hotp(_key_bytes(secret), _time_step(timestamp_ms, period_seconds), digits, algorithm)


def verify_totp_code(
    secret: str | Secret | bytes,
    code: str,
    *,
    timestamp_ms: int,
    windows: int = DEFAULT_WINDOWS,
    digits: int = DEFAULT_DIGITS,
    period_seconds: int = DEFAULT_PERIOD_SECONDS,
    algorithm: TotpAlgorithm = DEFAULT_ALGORITHM,
) -> int | None:
    """Return the matched time step, or ``None`` (test with ``is not None``).

    Whitespace in ``code`` is ignored; it must then be exactly ``digits``
    ASCII digits. Every candidate step within ``windows`` is compared in
    constant time.
    """
    validate_totp_params(digits=digits, period_seconds=period_seconds, windows=windows)
    submitted = _strip(code)
    if not _CODE.fullmatch(submitted) or len(submitted) != digits:
        return None
    key = _key_bytes(secret)
    step = _time_step(timestamp_ms, period_seconds)
    candidates = [step + offset for offset in range(-windows, windows + 1) if step + offset >= 0]
    matched: int | None = None
    for candidate in candidates:
        if timing_safe_equal_string(_hotp(key, candidate, digits, algorithm), submitted):
            matched = candidate
    return matched
