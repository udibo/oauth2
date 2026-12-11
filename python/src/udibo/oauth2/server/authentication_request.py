"""The OIDC ``prompt``, ``max_age`` and ``acr_values`` of an authorization request.

Ported from ``typescript/src/server/authentication-request.ts``.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from udibo.oauth2.errors import InvalidRequestError
from udibo.oauth2.models import AuthenticationContext, AuthenticationRequest
from udibo.oauth2.server._form import Form

__all__ = [
    "DEFAULT_PROMPT_VALUES_SUPPORTED",
    "AuthenticationOutcome",
    "authentication_shortfall",
    "check_supported_values",
    "parse_authentication_request",
    "satisfies_authentication_request",
]

DEFAULT_PROMPT_VALUES_SUPPORTED: Final = ("none", "login", "consent")
"""The ``prompt`` values the authorize endpoint accepts by default."""

_MAX_AUTH_TIME_SKEW_SECONDS: Final = 60
_VISIBLE_ASCII: Final = re.compile(r"[\x21-\x7e]+")
_DIGITS: Final = re.compile(r"[0-9]+")
_MAX_SAFE_INTEGER: Final = 2**53 - 1


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthenticationOutcome:
    """How the user authenticated for this request."""

    authentication_context: AuthenticationContext | None = None
    """The verified authentication event, when known."""
    reauthenticated: bool = False
    """``True`` only when the user actively authenticated in response to this authorization request,
    which is what ``prompt=login`` and ``max_age=0`` ask for. A session that merely exists, or
    was refreshed, is not that.
    """


def _space_delimited(value: str | None) -> tuple[str, ...]:
    return tuple(dict.fromkeys(token for token in (value or "").split(" ") if token))


def check_supported_values(name: str, values: Iterable[str]) -> tuple[str, ...]:
    """Return ``values`` without repeats, or raise for one that is not a visible-ASCII token.

    Raises:
        TypeError: For a value that is not a non-empty string of visible ASCII.

    """
    listed = list(values)
    if any(not isinstance(value, str) or not _VISIBLE_ASCII.fullmatch(value) for value in listed):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError(f"{name} entries must be non-empty strings of visible ASCII without spaces")
    return tuple(dict.fromkeys(listed))


def parse_authentication_request(
    params: Form, prompt_values_supported: Sequence[str]
) -> AuthenticationRequest:
    """Read ``prompt``, ``max_age`` and ``acr_values`` from an authorization request.

    Raises:
        InvalidRequestError: For a repeated parameter, an unsupported prompt,
            ``prompt=none`` with another value, or a ``max_age`` that is not a
            non-negative integer.

    """
    for name in ("prompt", "max_age", "acr_values"):
        if len(params.get_all(name)) > 1:
            raise InvalidRequestError(f"{name} parameter must not be repeated")
    prompt = _space_delimited(params.get("prompt"))
    if any(value not in prompt_values_supported for value in prompt):
        raise InvalidRequestError("prompt value not supported")
    if "none" in prompt and len(prompt) > 1:
        raise InvalidRequestError("prompt=none cannot be combined with other prompt values")
    raw_max_age = params.get("max_age") or None
    if raw_max_age is not None and (
        not _DIGITS.fullmatch(raw_max_age) or int(raw_max_age) > _MAX_SAFE_INTEGER
    ):
        raise InvalidRequestError("max_age must be a non-negative integer")
    return AuthenticationRequest(
        prompt=prompt,
        max_age=None if raw_max_age is None else int(raw_max_age),
        acr_values=_space_delimited(params.get("acr_values")),
    )


def authentication_shortfall(  # noqa: PLR0911
    request: AuthenticationRequest, outcome: AuthenticationOutcome, now: datetime
) -> str | None:
    """Why ``outcome`` does not satisfy ``request``, or ``None`` when it does."""
    reauthenticated = outcome.reauthenticated is True
    if "login" in request.prompt and not reauthenticated:
        return "prompt=login requires the user to authenticate again"
    if request.max_age == 0 and not reauthenticated:
        return "max_age=0 requires the user to authenticate again"
    if request.max_age is None:
        return None
    context = outcome.authentication_context
    auth_time = None if context is None else context.auth_time
    if (
        not isinstance(auth_time, (int, float))
        or isinstance(auth_time, bool)
        or not math.isfinite(auth_time)
    ):
        return "max_age requires the time the user authenticated"
    age = math.floor(now.timestamp()) - auth_time
    if age < -_MAX_AUTH_TIME_SKEW_SECONDS:
        return "the user's authentication time is in the future"
    if request.max_age > 0 and age > request.max_age:
        return "the user's last authentication is older than max_age"
    return None


def satisfies_authentication_request(
    request: AuthenticationRequest, outcome: AuthenticationOutcome, now: datetime
) -> bool:
    """Whether ``outcome`` satisfies ``request``."""
    return authentication_shortfall(request, outcome, now) is None
