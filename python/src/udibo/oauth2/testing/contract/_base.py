"""What every contract suite shares: the marker, the race helper and default models."""

from __future__ import annotations

import asyncio
import inspect
import re
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import ClassVar, Final, Generic, TypeVar, cast

import pytest

from udibo.oauth2.clock import Clock
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.models import Client, ClientT, User, UserT
from udibo.oauth2.secret import SECRET_PLACEHOLDER, Secret
from udibo.oauth2.server.services import ClientService, UserService

CONCURRENT_CALLERS: Final = 8
"""How many callers a race case starts at once."""

_TAG: Final = re.compile(r"\[contract:([a-z0-9][a-z0-9/-]*)\]")
_T = TypeVar("_T")
_Handle = TypeVar("_Handle")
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


def count_of(value: object) -> object:
    """Return a count, failing unless it is an ``int`` and not a ``bool``."""
    assert type(value) is int, "a count must be an int, not a bool or another number"
    return value


def text_of(value: object) -> str:
    """Return the text of a value a generator returned, failing unless it is ``str`` or ``Secret``."""
    text = value.expose() if isinstance(value, Secret) else value
    assert isinstance(text, str), (
        f"a generated value must be str or Secret, not {type(value).__name__}"
    )
    assert text, "a generated value must not be empty"
    return text


class UnpersistableSecret:
    """A secret whose value cannot be read, so persisting it fails."""

    def expose(self) -> str:
        raise RuntimeError("forced persistence failure")


class IndependentHandles(Generic[_Handle]):
    """The independent-handle cases of a suite: implement :meth:`open_handle` to run them."""

    async def open_handle(self, source: _Handle, /) -> _Handle:
        """Open another handle on the store ``source`` uses."""
        raise NotImplementedError

    async def close_handle(self, handle: _Handle, /) -> None:
        """Close a handle :meth:`open_handle` returned."""

    def _runs_handles(self) -> bool:
        raise NotImplementedError

    def _require_handles(self) -> None:
        if not self._runs_handles():
            pytest.skip("open_handle is not implemented")

    async def _with_handles(
        self, source: _Handle, count: int, use: Callable[[list[_Handle]], Awaitable[_T]]
    ) -> _T:
        handles: list[_Handle] = []
        try:
            while len(handles) < count:
                handles.append(await self.open_handle(source))
            return await use(handles)
        finally:
            await asyncio.gather(*(self.close_handle(handle) for handle in handles))


class ModelFactory(Generic[ClientT, UserT]):
    """Default users and clients for a suite. Override the methods for your own model types."""

    pytestmark: ClassVar = [pytest.mark.asyncio]

    def make_user(self, seq: int) -> UserT:
        """Return a new user with a username, distinct for each ``seq``."""
        return cast("UserT", User(id=f"u{seq}", username=f"user{seq}"))

    def make_client(self, seq: int) -> ClientT:
        """Return a new client, distinct for each ``seq``."""
        return cast("ClientT", Client(id=f"client-{seq}", grants=("client_credentials",)))


class RegistrationModelFactory(ModelFactory[ClientT, UserT]):
    """A :class:`ModelFactory` for suites that register users and clients through services."""

    async def add_user(self, service: UserService[UserT], user: UserT, password: str) -> None:
        """Register ``user`` with ``password``."""
        raise NotImplementedError

    async def add_client(
        self,
        service: ClientService[ClientT, UserT],
        client: ClientT,
        secret: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        """Register ``client``: confidential with ``secret``, owned by ``owner_user_id``."""
        raise NotImplementedError


class RefreshModelFactory(RegistrationModelFactory[ClientT, UserT]):
    """A :class:`RegistrationModelFactory` whose clients may use the code and refresh grants."""

    def make_family_id(self) -> str:
        """Return a new rotation family id."""
        return str(uuid.uuid4())

    def make_client(self, seq: int) -> ClientT:
        """Return a new client allowed the authorization code and refresh token grants."""
        return cast(
            "ClientT",
            Client(
                id=f"client-{seq}", grants=(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN)
            ),
        )
