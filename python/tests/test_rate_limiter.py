"""DefaultRateLimiter counts hits in a shared store; enforce_rate_limit applies it."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

import pytest

from udibo.oauth2.clock import SystemClock
from udibo.oauth2.identity import (
    DefaultRateLimiter,
    IdentityError,
    IdentityErrorCode,
    IdentityEvent,
    MemoryRateLimitStore,
    RateLimiter,
    RateLimitResult,
)
from udibo.oauth2.identity._enforce import enforce_rate_limit
from udibo.oauth2.identity.events import SignInRateLimitedEvent
from udibo.oauth2.testing import ManualClock

T = TypeVar("T")

_NOW = datetime(2026, 1, 1, tzinfo=UTC)
_SECOND = timedelta(seconds=1)
_MS = timedelta(milliseconds=1)


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock(_NOW)


async def _at(clock: ManualClock, now: datetime, call: Callable[[], Awaitable[T]]) -> T:
    clock.set(now)
    return await call()


def _limiter(
    clock: ManualClock, limit: int, store: MemoryRateLimitStore | None = None
) -> DefaultRateLimiter:
    return DefaultRateLimiter(
        store=MemoryRateLimitStore() if store is None else store,
        limit=limit,
        window=_SECOND,
        clock=clock,
    )


async def test_allows_up_to_the_limit_then_blocks_within_the_window(clock: ManualClock) -> None:
    limiter: RateLimiter = _limiter(clock, 3)
    for i in range(1, 4):
        result = await limiter.check("k")
        assert result.allowed is True
        assert result.remaining == 3 - i
        assert result.retry_after == timedelta(0)
    blocked = await limiter.check("k")
    assert blocked == RateLimitResult(
        allowed=False, remaining=0, reset_at=_NOW + _SECOND, retry_after=_SECOND
    )


async def test_starts_a_fresh_window_after_it_elapses(clock: ManualClock) -> None:
    limiter = _limiter(clock, 1)
    assert (await limiter.check("k")).allowed
    assert not (await limiter.check("k")).allowed
    assert (await _at(clock, _NOW + 1001 * _MS, lambda: limiter.check("k"))).allowed


async def test_tracks_keys_independently_and_reset_clears_one(clock: ManualClock) -> None:
    limiter = _limiter(clock, 1)
    assert (await limiter.check("a")).allowed
    assert (await limiter.check("b")).allowed
    assert not (await limiter.check("a")).allowed
    await limiter.reset("a")
    assert (await limiter.check("a")).allowed
    assert not (await limiter.check("b")).allowed


async def test_two_instances_sharing_a_store_agree_on_the_limit(clock: ManualClock) -> None:
    store = MemoryRateLimitStore()
    first = _limiter(clock, 3, store)
    second = _limiter(clock, 3, store)
    assert (await first.check("signin:a")).remaining == 2
    assert (await second.check("signin:a")).remaining == 1
    assert (await first.check("signin:a")).allowed
    assert await _at(clock, _NOW + 400 * _MS, lambda: second.check("signin:a")) == RateLimitResult(
        allowed=False, remaining=0, reset_at=_NOW + _SECOND, retry_after=600 * _MS
    )
    await first.reset("signin:a")
    assert (await second.check("signin:a")).allowed


def test_requires_a_store_naming_the_choices() -> None:
    none: Any = None
    with pytest.raises(TypeError) as caught:
        DefaultRateLimiter(store=none, limit=5)
    assert str(caught.value) == (
        "DefaultRateLimiter requires store. Pass a RateLimitStore over Redis or a "
        "database every instance shares, or MemoryRateLimitStore for a single "
        "process, tests and local development."
    )


def test_requires_store_as_a_keyword() -> None:
    build: Any = DefaultRateLimiter
    with pytest.raises(TypeError, match="store"):
        build()
    with pytest.raises(TypeError):
        build(MemoryRateLimitStore())


@pytest.mark.parametrize("limit", [0, -1, True, 2.5, "10"])
def test_refuses_a_limit_that_is_not_a_positive_int(limit: Any) -> None:
    with pytest.raises(ValueError, match="limit"):
        DefaultRateLimiter(store=MemoryRateLimitStore(), limit=limit)


@pytest.mark.parametrize("window", [timedelta(0), -_MS, 60, None])
def test_refuses_a_window_that_is_not_positive(window: Any) -> None:
    with pytest.raises(ValueError, match="window"):
        DefaultRateLimiter(store=MemoryRateLimitStore(), window=window)


async def test_defaults_to_ten_hits_in_fifteen_minutes(clock: ManualClock) -> None:
    limiter = DefaultRateLimiter(store=MemoryRateLimitStore(), clock=clock)
    results = [await limiter.check("k") for _ in range(11)]
    assert all(r.allowed for r in results[:10])
    assert results[10].retry_after == timedelta(minutes=15)


class _Counting:
    def __init__(self, allow_after: int) -> None:
        self.allow_after = allow_after
        self.hits = 0
        self.checks: list[str] = []

    async def check(self, key: str, /) -> RateLimitResult:
        self.checks.append(key)
        self.hits += 1
        allowed = self.hits <= self.allow_after
        return RateLimitResult(
            allowed=allowed,
            remaining=self.allow_after - self.hits if allowed else 0,
            reset_at=_NOW,
            retry_after=timedelta(0) if allowed else 4242 * _MS,
        )

    async def reset(self, key: str, /) -> None:
        pass


class _Throwing:
    def __init__(self, error: Exception) -> None:
        self.error = error

    async def check(self, key: str, /) -> RateLimitResult:
        raise self.error

    async def reset(self, key: str, /) -> None:
        pass


class _Events:
    def __init__(self) -> None:
        self.events: list[IdentityEvent] = []

    async def emit(self, event: IdentityEvent) -> None:
        self.events.append(event)

    @staticmethod
    def event(retry_after: timedelta, enforced: bool) -> SignInRateLimitedEvent:
        return SignInRateLimitedEvent(
            identifier="a@b.co", retry_after=retry_after, enforced=enforced
        )


async def _enforce(limiter: RateLimiter | None, events: _Events, *, enforce: bool) -> None:
    await enforce_rate_limit(
        limiter,
        "signin:a@b.co",
        message="Too many attempts.",
        enforce=enforce,
        event=events.event,
        emit=events.emit,
    )


class TestEnforceRateLimit:
    async def test_consults_the_limiter(self) -> None:
        limiter = _Counting(1)
        events = _Events()
        await _enforce(limiter, events, enforce=True)
        assert limiter.checks == ["signin:a@b.co"]
        assert events.events == []

    async def test_raises_rate_limited_with_the_retry_after_once_it_blocks(self) -> None:
        events = _Events()
        with pytest.raises(IdentityError) as caught:
            await _enforce(_Counting(0), events, enforce=True)
        assert caught.value.code == IdentityErrorCode.RATE_LIMITED
        assert caught.value.message == "Too many attempts."
        assert caught.value.retry_after == 4242 * _MS
        assert events.events == [
            SignInRateLimitedEvent(identifier="a@b.co", retry_after=4242 * _MS, enforced=True)
        ]

    async def test_still_throttles_a_flow_with_no_event(self) -> None:
        limiter = _Counting(0)
        with pytest.raises(IdentityError) as caught:
            await enforce_rate_limit(
                limiter, "otp:signin:a@b.co", message="Too many attempts.", enforce=True
            )
        assert caught.value.code == IdentityErrorCode.RATE_LIMITED
        assert caught.value.retry_after == 4242 * _MS
        assert limiter.checks == ["otp:signin:a@b.co"]

    async def test_reports_without_raising_in_log_only_mode(self) -> None:
        events = _Events()
        await _enforce(_Counting(0), events, enforce=False)
        assert events.events == [
            SignInRateLimitedEvent(identifier="a@b.co", retry_after=4242 * _MS, enforced=False)
        ]

    async def test_does_nothing_without_a_limiter(self) -> None:
        events = _Events()
        await _enforce(None, events, enforce=True)
        assert events.events == []

    async def test_refuses_when_the_check_fails_under_enforcement(self) -> None:
        events = _Events()
        failure = RuntimeError("limiter backend down")
        with pytest.raises(IdentityError) as caught:
            await _enforce(_Throwing(failure), events, enforce=True)
        assert caught.value.code == IdentityErrorCode.RATE_LIMITED
        assert caught.value.__cause__ is failure
        assert events.events == []

    async def test_admits_and_logs_when_the_check_fails_in_log_only_mode(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        events = _Events()
        with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
            await _enforce(_Throwing(RuntimeError("limiter backend down")), events, enforce=False)
        assert events.events == []
        assert "limiter backend down" in caplog.text

    async def test_preserves_an_identity_error_the_limiter_raises(self) -> None:
        events = _Events()
        with pytest.raises(IdentityError) as caught:
            await _enforce(
                _Throwing(IdentityError(IdentityErrorCode.INVALID_TOKEN, "bad key")),
                events,
                enforce=False,
            )
        assert caught.value.code == IdentityErrorCode.INVALID_TOKEN

    async def test_refuses_a_result_whose_allowed_is_not_true(self) -> None:
        truthy: Any = 1
        answering = _Answering(
            RateLimitResult(allowed=truthy, remaining=0, reset_at=_NOW, retry_after=_SECOND)
        )
        with pytest.raises(IdentityError) as caught:
            await enforce_rate_limit(answering, "k", message="m", enforce=True)
        assert caught.value.code == IdentityErrorCode.RATE_LIMITED

    async def test_takes_event_and_emit_together(self) -> None:
        events = _Events()
        with pytest.raises(TypeError, match="event and emit"):
            await enforce_rate_limit(
                _Counting(1), "k", message="m", enforce=True, event=events.event
            )
        with pytest.raises(TypeError, match="event and emit"):
            await enforce_rate_limit(_Counting(1), "k", message="m", enforce=True, emit=events.emit)


class _Answering(_Counting):
    def __init__(self, answer: Any) -> None:
        super().__init__(0)
        self.answer = answer

    async def check(self, key: str, /) -> RateLimitResult:
        answer: RateLimitResult = self.answer
        return answer


_MALFORMED = [
    None,
    "allowed",
    RateLimitResult(allowed=False, remaining=0, reset_at=_NOW, retry_after=4242),  # type: ignore[arg-type]
]


class TestMalformedLimiterAnswers:
    @pytest.mark.parametrize("answer", _MALFORMED)
    async def test_refuses_under_enforcement(self, answer: Any) -> None:
        events = _Events()
        with pytest.raises(IdentityError) as caught:
            await _enforce(_Answering(answer), events, enforce=True)
        assert caught.value.code == IdentityErrorCode.RATE_LIMITED
        assert caught.value.retry_after is None
        assert events.events == []

    @pytest.mark.parametrize("answer", _MALFORMED)
    async def test_admits_and_logs_in_log_only_mode(
        self, answer: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        events = _Events()
        with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
            await _enforce(_Answering(answer), events, enforce=False)
        assert events.events == []
        assert "rate limiter check failed" in caplog.text

    async def test_reports_a_truthy_allowed_as_blocked_in_log_only_mode(self) -> None:
        truthy: Any = 1
        events = _Events()
        answer = RateLimitResult(allowed=truthy, remaining=0, reset_at=_NOW, retry_after=_SECOND)
        await _enforce(_Answering(answer), events, enforce=False)
        assert events.events == [
            SignInRateLimitedEvent(identifier="a@b.co", retry_after=_SECOND, enforced=False)
        ]

    async def test_an_emit_that_raises_still_refuses_the_hit(self) -> None:
        async def broken(event: IdentityEvent) -> None:
            raise RuntimeError("hook down")

        with pytest.raises(RuntimeError, match="hook down"):
            await enforce_rate_limit(
                _Counting(0), "k", message="m", enforce=True, event=_Events.event, emit=broken
            )


async def test_local_windows_survive_wall_clock_jumps(monkeypatch: pytest.MonkeyPatch) -> None:

    wall = _NOW
    tick = 0

    def wall_now(_: SystemClock) -> datetime:
        return wall

    monkeypatch.setattr(SystemClock, "now", wall_now)
    monkeypatch.setattr("udibo.oauth2.identity.rate_limit.monotonic_ns", lambda: tick)
    store = MemoryRateLimitStore()
    a = DefaultRateLimiter(store=store, limit=1, window=_SECOND)
    b = DefaultRateLimiter(store=store, limit=1, window=_SECOND)
    assert (await a.check("ip")).allowed
    wall += timedelta(days=2)
    tick += 500_000_000
    refused = await b.check("ip")
    assert not refused.allowed
    assert refused.retry_after == timedelta(milliseconds=500)
    assert refused.reset_at == wall + refused.retry_after
    wall -= timedelta(days=3)
    tick += 500_000_000
    assert (await a.check("ip")).allowed
