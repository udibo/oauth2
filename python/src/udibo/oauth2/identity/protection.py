"""Whether an identity protection refuses what it catches or only reports it."""

from __future__ import annotations

import enum

__all__ = ["ProtectionMode"]


class ProtectionMode(enum.StrEnum):
    """How rate limits and lockouts act on what they catch.

    ``ENFORCE`` refuses it. ``LOG_ONLY`` reports it and lets it through, so
    an application can watch its thresholds before turning enforcement on.
    """

    ENFORCE = "enforce"
    LOG_ONLY = "log-only"
