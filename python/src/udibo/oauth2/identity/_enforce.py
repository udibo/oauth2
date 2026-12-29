"""Apply a rate limit inside an identity flow."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Final

from udibo.oauth2.identity.errors import IdentityError, IdentityErrorCode
from udibo.oauth2.identity.events import IdentityEvent, RateLimitedEvent
from udibo.oauth2.identity.rate_limit import RateLimiter, RateLimitResult

__all__ = ["RateLimitedEventFactory", "enforce_rate_limit", "reset_rate_limit"]

_LOGGER: Final = logging.getLogger("udibo.oauth2.identity")

RateLimitedEventFactory = Callable[[timedelta, bool], RateLimitedEvent]
"""Build a flow's rate-limited event from ``retry_after`` and ``enforced``."""


async def enforce_rate_limit(
    rate_limiter: RateLimiter | None,
    key: str,
    *,
    message: str,
    enforce: bool,
    event: RateLimitedEventFactory | None = None,
    emit: Callable[[IdentityEvent], Awaitable[None]] | None = None,
) -> None:
    """Count a hit on ``key`` and refuse it once it is over the limit.

    Without a limiter nothing is counted. A blocked hit is reported through
    ``emit`` when the flow has an event, then refused with ``rate_limited``
    while ``enforce`` is set. A limiter that fails, or answers with
    something other than a :class:`RateLimitResult`, refuses the hit under
    enforcement and lets it through, logged, otherwise; an
    :class:`IdentityError` it raises propagates as it is.

    Raises:
        TypeError: When only one of ``event`` and ``emit`` is given.
        IdentityError: ``rate_limited`` when the hit is refused.

    """
    if (event is None) != (emit is None):
        raise TypeError("enforce_rate_limit takes event and emit together")
    if rate_limiter is None:
        return
    try:
        result: RateLimitResult = await rate_limiter.check(key)
        allowed = result.allowed is True
        retry_after = result.retry_after
        if not isinstance(retry_after, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("RateLimitResult.retry_after must be a timedelta")  # noqa: TRY301
    except IdentityError:
        raise
    except Exception as error:
        if not enforce:
            _LOGGER.error(  # noqa: TRY400 - the backend's traceback adds nothing
                "rate limiter check failed (log-only, allowing): %s", error
            )
            return
        raise IdentityError(IdentityErrorCode.RATE_LIMITED, message) from error
    if allowed:
        return
    if event is not None and emit is not None:
        await emit(event(retry_after, enforce))
    if enforce:
        raise IdentityError(IdentityErrorCode.RATE_LIMITED, message, retry_after=retry_after)


async def reset_rate_limit(rate_limiter: RateLimiter | None, key: str, *, flow: str) -> None:
    """Empty ``key``'s window after ``flow`` succeeded; a limiter that fails is only logged."""
    if rate_limiter is None:
        return
    try:
        await rate_limiter.reset(key)
    except Exception as error:  # noqa: BLE001 - the flow already succeeded
        _LOGGER.error(  # noqa: TRY400 - the backend's traceback adds nothing
            "%s rate-limit reset failed; the window stays filled until it lapses: %s", flow, error
        )
