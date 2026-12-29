"""Ported from ``typescript/src/adapters/hono/bff/_rotated-cookies.test.ts``."""

from __future__ import annotations

from datetime import timedelta

from udibo.oauth2.bff._rotated import RotatedCookies
from udibo.oauth2.clock import SYSTEM_CLOCK
from udibo.oauth2.testing import ManualClock

TTL = timedelta(seconds=10)


def test_leads_a_replaced_cookie_to_the_one_that_replaced_it() -> None:
    memo = RotatedCookies(TTL, 10, SYSTEM_CLOCK)
    memo.finish(memo.start("c0"), "c1")
    assert memo.successor("c0") == "c1"
    assert memo.successor("c1") is None


def test_forgets_a_replacement_once_its_window_has_passed() -> None:
    clock = ManualClock()
    memo = RotatedCookies(TTL, 10, clock)
    memo.finish(memo.start("c0"), "c1")
    clock.advance(TTL - timedelta(milliseconds=1))
    assert memo.successor("c0") == "c1"
    clock.advance(timedelta(milliseconds=1))
    assert memo.successor("c0") is None


def test_drops_the_oldest_replacement_beyond_max_entries() -> None:
    memo = RotatedCookies(TTL, 2, SYSTEM_CLOCK)
    memo.finish(memo.start("a0"), "a1")
    memo.finish(memo.start("b0"), "b1")
    memo.finish(memo.start("c0"), "c1")
    assert memo.successor("a0") is None
    assert memo.successor("b0") == "b1"
    assert memo.successor("c0") == "c1"


def test_forgets_the_whole_chain_a_cookie_belongs_to_from_either_end() -> None:
    for ended in ("c0", "c1", "c2"):
        memo = RotatedCookies(TTL, 10, SYSTEM_CLOCK)
        memo.finish(memo.start("c0"), "c1")
        memo.finish(memo.start("c1"), "c2")
        memo.finish(memo.start("other0"), "other1")
        memo.forget(ended)
        assert memo.successor("c0") is None, ended
        assert memo.successor("c1") is None, ended
        assert memo.successor("other0") == "other1", ended


def test_does_not_remember_a_replacement_whose_chain_was_forgotten_while_pending() -> None:
    memo = RotatedCookies(TTL, 10, SYSTEM_CLOCK)
    memo.finish(memo.start("c0"), "c1")
    pending = memo.start("c1")
    memo.forget("c0")
    memo.finish(pending, "c2")
    assert memo.successor("c1") is None


def test_finishing_without_a_successor_remembers_nothing() -> None:
    memo = RotatedCookies(TTL, 10, SYSTEM_CLOCK)
    memo.finish(memo.start("c0"), None)
    assert memo.successor("c0") is None
