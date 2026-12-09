"""TOTP (RFC 6238): secrets, ``otpauth://`` URIs, and code generation and checking."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final
from urllib.parse import quote

from udibo.oauth2._crypto import totp as _totp
from udibo.oauth2._crypto.totp import GeneratedTotpSecret, TotpAlgorithm
from udibo.oauth2.clock import epoch_milliseconds
from udibo.oauth2.secret import Secret
from udibo.oauth2.text import TEXT_WHITESPACE

__all__ = [
    "DEFAULT_TOTP_ALGORITHM",
    "DEFAULT_TOTP_DIGITS",
    "DEFAULT_TOTP_PERIOD",
    "DEFAULT_TOTP_WINDOWS",
    "GeneratedTotpSecret",
    "TotpAlgorithm",
    "TotpMatch",
    "build_otpauth_uri",
    "decode_totp_secret",
    "generate_totp_code",
    "generate_totp_secret",
    "totp_period_seconds",
    "verify_totp_code",
]

DEFAULT_TOTP_DIGITS: Final = 6
"""How many digits a TOTP code has unless told otherwise."""

DEFAULT_TOTP_PERIOD: Final = timedelta(seconds=30)
"""How long one TOTP time step lasts unless told otherwise."""

DEFAULT_TOTP_ALGORITHM: Final[TotpAlgorithm] = "SHA-1"
"""The HMAC hash TOTP uses unless told otherwise; what authenticator apps support."""

DEFAULT_TOTP_WINDOWS: Final = 1
"""How many time steps of clock skew a check accepts on each side unless told otherwise."""

_BASE32: Final = re.compile("[A-Z2-7]+")
_SECOND: Final = timedelta(seconds=1)


@dataclass(frozen=True, slots=True)
class TotpMatch:
    """A code that matched, and the time step it matched, for the replay guard."""

    step: int


def totp_period_seconds(period: timedelta) -> int:
    """Return ``period`` in whole seconds.

    Raises:
        ValueError: When it is not a positive whole number of seconds.

    """
    if not isinstance(period, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ValueError("totp period must be a timedelta")
    seconds, remainder = divmod(period, _SECOND)
    if remainder or seconds <= 0:
        raise ValueError("totp period must be a positive whole number of seconds")
    return seconds


def decode_totp_secret(base32: str) -> bytes:
    """Decode a base32 secret; case, whitespace and padding are ignored.

    Raises:
        ValueError: When it is not base32.

    """
    return _totp.decode_totp_secret(base32)


def generate_totp_secret() -> GeneratedTotpSecret:
    """Generate a 20-byte secret, with its unpadded base32 for the authenticator."""
    return _totp.generate_totp_secret()


def _encode_uri_component(value: str) -> str:
    return quote(value, safe="!'()*-._~")


def build_otpauth_uri(
    *,
    secret: Secret | str,
    issuer: str,
    account_name: str,
    digits: int = DEFAULT_TOTP_DIGITS,
    period: timedelta = DEFAULT_TOTP_PERIOD,
    algorithm: TotpAlgorithm = DEFAULT_TOTP_ALGORITHM,
) -> str:
    """Build the ``otpauth://totp/`` URI an authenticator app scans as a QR code.

    The URI holds the secret: treat it as one.

    Raises:
        ValueError: When the secret is not base32 or a parameter is out of range.
        UnicodeEncodeError: When ``issuer`` or ``account_name`` holds a lone
            surrogate (TypeScript's ``encodeURIComponent`` throws too).

    """
    period_seconds = totp_period_seconds(period)
    _totp.validate_totp_params(digits=digits, period_seconds=period_seconds)
    if algorithm not in ("SHA-1", "SHA-256", "SHA-512"):
        raise ValueError(f"unsupported totp algorithm: {algorithm!r}")
    raw = Secret.of(secret).expose()
    stripped = "".join(c for c in raw if c not in TEXT_WHITESPACE and c != "=")
    # Refuse non-ASCII before upper-casing: dotless i and long s upper-case to ASCII.
    normalized = stripped.upper() if stripped.isascii() else ""
    if not _BASE32.fullmatch(normalized):
        raise ValueError("otpauth secret must be base32")
    label = f"{_encode_uri_component(issuer)}:{_encode_uri_component(account_name)}"
    query = "&".join(
        [
            f"secret={normalized}",
            f"issuer={_encode_uri_component(issuer)}",
            f"algorithm={algorithm.replace('-', '')}",
            f"digits={digits}",
            f"period={period_seconds}",
        ]
    )
    return f"otpauth://totp/{label}?{query}"


def generate_totp_code(
    secret: Secret | str | bytes,
    *,
    at: datetime,
    digits: int = DEFAULT_TOTP_DIGITS,
    period: timedelta = DEFAULT_TOTP_PERIOD,
    algorithm: TotpAlgorithm = DEFAULT_TOTP_ALGORITHM,
) -> str:
    """Return the code for the time step holding ``at``.

    ``secret`` is the key bytes or their base32.

    Raises:
        ValueError: When the secret is not base32, ``at`` is naive, or a
            parameter is out of range.

    """
    return _totp.generate_totp_code(
        secret,
        timestamp_ms=epoch_milliseconds(at),
        digits=digits,
        period_seconds=totp_period_seconds(period),
        algorithm=algorithm,
    )


def verify_totp_code(
    secret: Secret | str | bytes,
    code: str,
    *,
    at: datetime,
    windows: int = DEFAULT_TOTP_WINDOWS,
    digits: int = DEFAULT_TOTP_DIGITS,
    period: timedelta = DEFAULT_TOTP_PERIOD,
    algorithm: TotpAlgorithm = DEFAULT_TOTP_ALGORITHM,
) -> TotpMatch | None:
    """Check ``code`` against the steps within ``windows`` of ``at``.

    Whitespace in ``code`` is ignored; it must then be exactly ``digits``
    ASCII digits. Every candidate step is compared in constant time. This
    does not guard against replay: record the matched step and refuse it
    and earlier steps, as :class:`MfaService` does.

    Raises:
        ValueError: When the secret is not base32, ``at`` is naive, or a
            parameter is out of range.

    """
    step = _totp.verify_totp_code(
        secret,
        code,
        timestamp_ms=epoch_milliseconds(at),
        windows=windows,
        digits=digits,
        period_seconds=totp_period_seconds(period),
        algorithm=algorithm,
    )
    return None if step is None else TotpMatch(step)
