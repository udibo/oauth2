"""Per-instance memory of session cookies a refresh replaced, for the BFF's rotated-cookie grace."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from udibo.oauth2.clock import Clock
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.secret import Secret


@dataclass(slots=True, eq=False)
class PendingReplacement:
    """A refresh :meth:`RotatedCookies.start` began, to hand to ``finish``."""

    key: str
    ended: bool = False


@dataclass(frozen=True, slots=True)
class _Successor:
    cookie_value: Secret = field(repr=False)
    digest: str
    expires_at: datetime


class RotatedCookies:
    """Maps a replaced session cookie, by its SHA-256 digest, to the cookie that replaced it.

    Entries last ``ttl``, at most ``max_entries`` are kept, and the oldest is
    evicted first.
    """

    __slots__ = ("_clock", "_max_entries", "_pending", "_successors", "_ttl")

    def __init__(self, ttl: timedelta, max_entries: int, clock: Clock) -> None:
        self._ttl = ttl
        self._max_entries = max_entries
        self._clock = clock
        self._successors: dict[str, _Successor] = {}
        self._pending: list[PendingReplacement] = []

    def remember(self, previous: str, successor: str) -> None:
        """Record that ``successor`` replaced ``previous``."""
        self.finish(self.start(previous), successor)

    def start(self, previous: str) -> PendingReplacement:
        """Start a refresh of ``previous``.

        If its chain is forgotten before :meth:`finish`, the replacement is not remembered.
        """
        pending = PendingReplacement(sha256_hash(previous))
        self._pending.append(pending)
        return pending

    def finish(self, pending: PendingReplacement, successor: str | None) -> None:
        """End a refresh, remembering ``successor`` unless its chain was forgotten."""
        if pending in self._pending:
            self._pending.remove(pending)
        if pending.ended or successor is None:
            return
        self._successors.pop(pending.key, None)
        self._successors[pending.key] = _Successor(
            Secret(successor), sha256_hash(successor), self._clock.now() + self._ttl
        )
        self._evict()

    def successor(self, cookie_value: str) -> str | None:
        """Return the cookie that replaced ``cookie_value`` within the window, if any."""
        key = sha256_hash(cookie_value)
        entry = self._successors.get(key)
        if entry is None:
            return None
        if entry.expires_at <= self._clock.now():
            del self._successors[key]
            return None
        return entry.cookie_value.expose()

    def forget(self, cookie_value: str) -> None:
        """Drop every entry on the chain of replacements ``cookie_value`` belongs to."""
        ended = {sha256_hash(cookie_value)}
        dropped = True
        while dropped:
            dropped = False
            for key, entry in list(self._successors.items()):
                if key in ended or entry.digest in ended:
                    del self._successors[key]
                    ended.add(key)
                    ended.add(entry.digest)
                    dropped = True
        for pending in self._pending:
            if pending.key in ended:
                pending.ended = True

    def _evict(self) -> None:
        now = self._clock.now()
        for key, entry in list(self._successors.items()):
            if len(self._successors) <= self._max_entries and entry.expires_at > now:
                return
            del self._successors[key]
