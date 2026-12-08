"""What every contract suite shares: the marker, the race helper and default models."""

from __future__ import annotations

import asyncio
import inspect
import re
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import ClassVar, Final, Generic, TypeVar, cast

import pytest

from udibo.oauth2.clock import Clock
from udibo.oauth2.models import Client, ClientT, User, UserT
from udibo.oauth2.secret import SECRET_PLACEHOLDER, Secret

CONCURRENT_CALLERS: Final = 8
"""How many callers a race case starts at once."""

_TAG: Final = re.compile(r"\[contract:([a-z0-9][a-z0-9/-]*)\]")
_T = TypeVar("_T")
_Suite = TypeVar("_Suite", bound=type)


def contract_suite(cls: _Suite) -> _Suite:
    """Mark each ``test_`` method of a suite with the id its docstring's ``[contract:...]`` tag names.

    Coroutine tests are also marked ``asyncio``, so the suite runs under
    pytest-asyncio's strict mode as well as auto mode.

    Raises:
        TypeError: When a test method has no tag.

    """
    for name, value in list(vars(cls).items()):
        if not name.startswith("test_") or not callable(value):
            continue
        tag = _TAG.search(getattr(value, "__doc__", None) or "")
        if tag is None:
            raise TypeError(f"{cls.__name__}.{name} has no [contract:<id>] tag")
        marked = pytest.mark.contract(tag.group(1))(value)
        if inspect.iscoroutinefunction(value):
            # pytest-asyncio's strict mode runs only marked coroutines.
            marked = pytest.mark.asyncio(marked)
        setattr(cls, name, marked)
    return cls


def store_time(clock: Clock) -> datetime:
    """The clock's time to whole milliseconds, the precision a store must keep.

    Raises:
        AssertionError: When the clock returns a naive time.

    """
    now = clock.now()
    assert now.tzinfo is not None, "the clock must return timezone-aware times"
    return now.replace(microsecond=now.microsecond // 1000 * 1000)


async def race(call: Callable[[int], Awaitable[_T]]) -> list[_T]:
    """Start :data:`CONCURRENT_CALLERS` calls at once and gather their results."""
    return list(await asyncio.gather(*(call(caller) for caller in range(CONCURRENT_CALLERS))))


def secret_text(value: object, field: str) -> str:
    """Return a secret field's text, failing when it is not a Secret or is the placeholder."""
    assert isinstance(value, Secret), (
        f"{field} must come back as a Secret: wrap the stored text in Secret() when reading it"
    )
    text = value.expose()
    assert text != SECRET_PLACEHOLDER, (
        f"{field} came back as the placeholder: the store saved str(secret) instead of"
        " secret.expose()"
    )
    return text


def text_of(value: object) -> str:
    """Return the text of a value a generator returned, failing unless it is ``str`` or ``Secret``."""
    text = value.expose() if isinstance(value, Secret) else value
    assert isinstance(text, str), (
        f"a generated value must be str or Secret, not {type(value).__name__}"
    )
    assert text, "a generated value must not be empty"
    return text


class ModelFactory(Generic[ClientT, UserT]):
    """Default users and clients for a suite. Override the methods for your own model types."""

    pytestmark: ClassVar = [pytest.mark.asyncio]

    def make_user(self, seq: int) -> UserT:
        """Return a new user with a username, distinct for each ``seq``."""
        return cast("UserT", User(id=f"u{seq}", username=f"user{seq}"))

    def make_client(self, seq: int) -> ClientT:
        """Return a new client, distinct for each ``seq``."""
        return cast("ClientT", Client(id=f"client-{seq}", grants=("client_credentials",)))
