"""The harness's deterministic random source (conformance/HARNESS.md, Deterministic randomness).

HMAC-SHA-256 keyed with the UTF-8 seed over a big-endian 64-bit counter
starting at 0, each output block consumed in order. Only the conformance
harness uses it; production randomness is never predictable.
"""

from __future__ import annotations

import hashlib
import hmac

from udibo.oauth2.text import utf8_encode


class SeededRandom:
    """A deterministic byte source for the conformance harness only."""

    __slots__ = ("_buffer", "_counter", "_key")

    def __init__(self, seed: str) -> None:
        self._key = utf8_encode(seed)
        self._counter = 0
        self._buffer = b""

    def token_bytes(self, size: int) -> bytes:
        """Return the next ``size`` bytes of the stream."""
        while len(self._buffer) < size:
            self._buffer += hmac.digest(self._key, self._counter.to_bytes(8, "big"), hashlib.sha256)
            self._counter += 1
        out, self._buffer = self._buffer[:size], self._buffer[size:]
        return out
