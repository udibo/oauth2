"""OAuth 2.0 scopes: an ordered, immutable set of scope tokens (RFC 6749 section 3.3).

>>> from udibo.oauth2 import Scope
>>> scope = Scope("read write read")
>>> str(scope), len(scope), "read" in scope
('read write', 2, True)
>>> Scope("write") <= scope
True
>>> str(scope | Scope("admin"))
'read write admin'
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Set
from typing import Any, Final

__all__ = ["Scope", "ScopePredicate", "ScopeSyntaxError", "scope_satisfies"]

_NQCHAR: Final = r"[\x21\x23-\x5b\x5d-\x7e]"
_SCOPE: Final = re.compile(rf"(?:{_NQCHAR}+(?: {_NQCHAR}+)*)?")
_TOKEN: Final = re.compile(rf"{_NQCHAR}+")


class ScopeSyntaxError(ValueError):
    """A scope string or token is not RFC 6749 scope syntax.

    It is a plain error, not an OAuth error: a scope parameter that does not
    parse is answered ``invalid_scope``, and a stored one ``server_error``.
    """

    def __init__(self) -> None:
        super().__init__("invalid scope")


class Scope(Set[str]):
    """An ordered, immutable set of scope tokens.

    ``Scope(text)`` parses a scope string: tokens of NQCHAR characters
    separated by single spaces, the empty string being the empty scope. A
    repeated token is kept once, in its first position. Anything else raises
    :class:`ScopeSyntaxError`.

    A scope behaves as a set of strings: ``in``, ``len``, iteration in
    first-seen order, ``<=`` and ``>=`` for containment, and ``|``, ``&``, ``-``
    and ``^``, which return new scopes. Two scopes are equal when they hold the
    same tokens in any order, and a scope equals any set of the same strings.
    ``str()`` joins the tokens with single spaces.
    """

    __slots__ = ("_cached_hash", "_text", "_tokens")

    _tokens: dict[str, None]
    _text: str
    _cached_hash: int | None

    def __init__(self, text: str = "") -> None:
        if not isinstance(text, str) or not _SCOPE.fullmatch(text):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ScopeSyntaxError
        tokens = dict.fromkeys(text.split(" ")) if text else {}
        object.__setattr__(self, "_tokens", tokens)
        object.__setattr__(self, "_text", " ".join(tokens))
        object.__setattr__(self, "_cached_hash", None)

    @classmethod
    def from_tokens(cls, tokens: Iterable[str]) -> Scope:
        """Build a scope from individual tokens, refusing any that is not one NQCHAR token.

        A bare string is refused rather than read as its characters; parse a
        scope string with ``Scope(text)``.
        """
        if isinstance(tokens, str):
            raise TypeError("from_tokens takes an iterable of tokens; use Scope(text) for a string")
        listed = list(tokens)
        for token in listed:
            if not isinstance(token, str) or not _TOKEN.fullmatch(token):  # pyright: ignore[reportUnnecessaryIsInstance]
                raise ScopeSyntaxError
        return cls(" ".join(listed))

    @classmethod
    def _from_iterable(cls, it: Iterable[Any]) -> Scope:  # type: ignore[override]  # pyright: ignore[reportIncompatibleMethodOverride]
        return cls.from_tokens(it)

    def __contains__(self, token: object) -> bool:
        return token in self._tokens

    def __iter__(self) -> Iterator[str]:
        return iter(self._tokens)

    def __len__(self) -> int:
        return len(self._tokens)

    def __hash__(self) -> int:
        cached = self._cached_hash
        if cached is None:
            cached = hash(frozenset(self._tokens))
            object.__setattr__(self, "_cached_hash", cached)
        return cached

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Scope):
            return self._tokens.keys() == other._tokens.keys()
        if isinstance(other, Set):
            return self._tokens.keys() == other
        return NotImplemented

    def __or__(self, other: Iterable[str]) -> Scope:  # type: ignore[override]
        return self.union(other)

    def __and__(self, other: Iterable[str]) -> Scope:
        return self.intersection(other)

    def __sub__(self, other: Iterable[str]) -> Scope:
        return self.difference(other)

    def __xor__(self, other: Iterable[str]) -> Scope:  # type: ignore[override]
        theirs = Scope.from_tokens(other) if not isinstance(other, Scope) else other
        return self.difference(theirs).union(theirs.difference(self))

    def __str__(self) -> str:
        return self._text

    def __repr__(self) -> str:
        return f"Scope({self._text!r})"

    def __reduce__(self) -> tuple[type[Scope], tuple[str]]:
        return (Scope, (self._text,))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Scope is immutable")

    def issuperset(self, other: Iterable[str]) -> bool:
        """Whether every token of ``other`` is in this scope."""
        return all(token in self._tokens for token in other)

    def issubset(self, other: Iterable[str]) -> bool:
        """Whether every token of this scope is in ``other``."""
        return set(self._tokens) <= set(other)

    def union(self, other: Iterable[str]) -> Scope:
        """Return a scope with this scope's tokens, then ``other``'s new ones."""
        return Scope.from_tokens([*self._tokens, *other])

    def intersection(self, other: Iterable[str]) -> Scope:
        """Return this scope's tokens that are also in ``other``, in this scope's order."""
        keep = set(other)
        return Scope.from_tokens(token for token in self._tokens if token in keep)

    def difference(self, other: Iterable[str]) -> Scope:
        """Return this scope's tokens that are not in ``other``."""
        drop = set(other)
        return Scope.from_tokens(token for token in self._tokens if token not in drop)


ScopePredicate = Callable[[Scope, Scope], bool]
"""Decides whether a granted scope satisfies a required one: ``(granted, required)``."""


def scope_satisfies(
    granted: Scope | None, required: Scope, predicate: ScopePredicate | None = None
) -> bool:
    """Decide whether ``granted`` satisfies ``required`` (``spec/scope.yaml``).

    An empty requirement is always satisfied. Otherwise an absent (``None``)
    or empty grant never is. Otherwise ``predicate`` decides when given (for
    a hierarchy such as ``repo`` implying ``repo:read``), or containment
    when not; the predicate never sees an empty requirement or grant.
    """
    if not required:
        return True
    if granted is None or not granted:
        return False
    return predicate(granted, required) if predicate is not None else granted >= required
