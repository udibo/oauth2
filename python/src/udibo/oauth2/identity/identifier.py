"""Resolve a sign-in identifier (email, phone or username) to a user."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import TypeVar

from udibo.oauth2.text import IdentifierKind, classify_identifier

__all__ = ["create_identifier_resolver"]

_U = TypeVar("_U")


def create_identifier_resolver(
    *,
    email: Callable[[str], _U | None | Awaitable[_U | None]] | None = None,
    username: Callable[[str], _U | None | Awaitable[_U | None]] | None = None,
    phone: Callable[[str], _U | None | Awaitable[_U | None]] | None = None,
) -> Callable[[str], Awaitable[_U | None]]:
    """Return a coroutine function that trims and classifies an identifier, then looks it up.

    The lookup for the identifier's kind receives the trimmed value (rule
    ``identifier-kind`` of ``spec/text.yaml``); a kind with no lookup resolves
    to ``None``.
    """
    lookups = {
        IdentifierKind.EMAIL: email,
        IdentifierKind.USERNAME: username,
        IdentifierKind.PHONE: phone,
    }

    async def resolve(identifier: str) -> _U | None:
        kind, value = classify_identifier(identifier)
        lookup = lookups[kind]
        if lookup is None:
            return None
        found = lookup(value)
        if inspect.isawaitable(found):
            return await found
        return found

    return resolve
