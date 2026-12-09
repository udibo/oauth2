"""Checks on the TOTP parameters the MFA modules share."""

from __future__ import annotations

from datetime import timedelta
from typing import Final

__all__ = ["check_algorithm", "whole_seconds"]

_SECOND: Final = timedelta(seconds=1)


def whole_seconds(period: timedelta) -> int:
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


def check_algorithm(algorithm: object) -> None:
    if algorithm not in ("SHA-1", "SHA-256", "SHA-512"):
        raise ValueError(f"unsupported totp algorithm: {algorithm!r}")
