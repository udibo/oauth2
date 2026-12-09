"""Token size budgets shared by the JWT access token generator and ID tokens."""

from __future__ import annotations

import math

from udibo.oauth2.errors import ServerError


def format_bytes(budget: float) -> str:
    """``budget`` as the TS library prints it: ``7900``, not ``7900.0``."""
    return str(int(budget)) if math.isfinite(budget) and float(budget).is_integer() else str(budget)


def check_token_budget(value: object, name: str) -> float:
    """Return ``value`` when it is a positive number of bytes (``math.inf`` included).

    Raises:
        ValueError: Otherwise, naming ``name``.

    """
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or math.isnan(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a positive number of bytes, got {value!r}")
    return value


def assert_token_within_budget(
    token: str, budget: float, *, kind: str, alg: str, client_id: str, option: str, advice: str
) -> None:
    """Refuse a signed ``token`` longer than ``budget`` rather than issue it.

    Raises:
        ServerError: When the token is over budget; the message names ``option``.

    """
    if len(token) <= budget:
        return
    raise ServerError(
        f"the {alg} {kind} for client {client_id} is {len(token)} bytes, over the "
        f"{format_bytes(budget)}-byte {option} budget: release fewer claims, sign with a "
        f"smaller algorithm, or {advice}"
    )
