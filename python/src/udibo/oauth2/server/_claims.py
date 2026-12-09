"""Reading the ``act`` and ``cnf`` claims and the clock skew option, shared by the readers."""

from __future__ import annotations

import inspect
import math
from collections.abc import Awaitable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Final, cast

from udibo.oauth2.models import ActorClaim, TokenConfirmation
from udibo.oauth2.presence import ABSENT

_MAX_ACTOR_DEPTH: Final = 8


class Malformed:
    """The claim is present but malformed, so the token must be refused."""

    __slots__ = ()


MALFORMED: Final = Malformed()


def _actor_of(value: object, depth: int) -> ActorClaim | None:
    if depth > _MAX_ACTOR_DEPTH or not isinstance(value, Mapping):
        return None
    claim = cast("Mapping[str, object]", value)
    sub, client_id = claim.get("sub"), claim.get("client_id")
    if not isinstance(sub, str) or not sub or not isinstance(client_id, str) or not client_id:
        return None
    if "act" not in claim:
        return ActorClaim(sub=sub, client_id=client_id)
    inner = _actor_of(claim["act"], depth + 1)
    if inner is None:
        return None
    return ActorClaim(sub=sub, client_id=client_id, act=inner)


def actor_from_claims(claims: Mapping[str, object]) -> ActorClaim | Malformed | None:
    """The ``act`` chain, ``None`` when absent, :data:`MALFORMED` when it is not a valid chain."""
    if "act" not in claims:
        return None
    actor = _actor_of(claims["act"], 1)
    return MALFORMED if actor is None else actor


def confirmation_from_claims(claims: Mapping[str, object]) -> TokenConfirmation | Malformed | None:
    """The ``cnf`` key binding, ``None`` when absent, :data:`MALFORMED` when it names no ``jkt``."""
    if "cnf" not in claims:
        return None
    cnf = claims["cnf"]
    if not isinstance(cnf, Mapping):
        return MALFORMED
    jkt = cast("Mapping[str, object]", cnf).get("jkt", ABSENT)
    return TokenConfirmation(jkt=jkt) if isinstance(jkt, str) and jkt else MALFORMED


def check_clock_skew(value: timedelta) -> float:
    """Return ``value`` in seconds, refusing a skew that is negative or not finite."""
    if not isinstance(value, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("clock_skew must be a timedelta")
    seconds = value.total_seconds()
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError("clock_skew must be a non-negative duration")
    return seconds


def is_number(value: object) -> bool:
    """Whether ``value`` is a finite JSON number (``bool`` is not)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


async def resolve(value: object) -> object:
    """Await ``value`` when a hook returned an awaitable, else return it."""
    return await cast("Awaitable[object]", value) if inspect.isawaitable(value) else value


def expiry_of(exp: float) -> datetime | None:
    """``exp`` seconds as a time in whole milliseconds, as JavaScript's ``Date``.

    ``None`` when it is past ``datetime``'s range.
    """
    try:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=math.trunc(exp * 1000))
    except (OverflowError, ValueError):
        return None


def copy_actor(actor: object) -> ActorClaim | None:
    """A validated copy of an ``ActorClaim`` chain, or ``None`` when it is malformed."""
    return _copy_actor(actor, 1)


def _copy_actor(actor: object, depth: int) -> ActorClaim | None:
    if depth > _MAX_ACTOR_DEPTH or not isinstance(actor, ActorClaim):
        return None
    sub, client_id = actor.sub, actor.client_id
    if not isinstance(sub, str) or not sub or not isinstance(client_id, str) or not client_id:  # pyright: ignore[reportUnnecessaryIsInstance]
        return None
    if actor.act is None:
        return ActorClaim(sub=sub, client_id=client_id)
    inner = _copy_actor(actor.act, depth + 1)
    return None if inner is None else ActorClaim(sub=sub, client_id=client_id, act=inner)


def actor_json(actor: ActorClaim) -> dict[str, object]:
    """The ``act`` claim for ``actor``, outermost actor first."""
    claim: dict[str, object] = {"sub": actor.sub, "client_id": actor.client_id}
    if actor.act is not None:
        claim["act"] = actor_json(actor.act)
    return claim
