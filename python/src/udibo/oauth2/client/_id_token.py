"""Switches between DirectClient and the code that builds or holds one. Not public API.

The external sign-in connectors verify the ID token themselves, with the
same rules plus their own ``azp`` policy and nonce, against one key set, so
the ``DirectClient`` they exchange codes with skips its own check. A client
reads the switch once, when it is built, so it cannot be turned on for a
client that already exists.
"""

from __future__ import annotations

import contextlib
from collections.abc import Generator
from contextvars import ContextVar

_CALLER_VERIFIES: ContextVar[bool] = ContextVar("udibo_oauth2_caller_verifies", default=False)


@contextlib.contextmanager
def id_tokens_verified_by_caller() -> Generator[None]:
    """Build the clients made inside the block to skip their own ID token check."""
    token = _CALLER_VERIFIES.set(True)
    try:
        yield
    finally:
        _CALLER_VERIFIES.reset(token)


def caller_verifies_id_tokens() -> bool:
    """Whether a client built now leaves ID tokens to its caller."""
    return _CALLER_VERIFIES.get()
