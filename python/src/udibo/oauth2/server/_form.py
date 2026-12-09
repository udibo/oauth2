"""A decoded ``application/x-www-form-urlencoded`` body or query, with repeats kept."""

from __future__ import annotations

from collections.abc import Iterator, Sequence

from udibo.oauth2.text import decode_form

__all__ = ["Form"]


class Form:
    """Name and value pairs in order, as the WHATWG URL standard decodes them.

    It reads like ``URLSearchParams``: :meth:`get` gives the first value,
    :meth:`get_all` every value, and a missing name is ``None``.
    """

    __slots__ = ("_pairs",)

    def __init__(self, pairs: Sequence[tuple[str, str]] = ()) -> None:
        """Hold ``pairs``, copied."""
        self._pairs = tuple(pairs)

    @classmethod
    def decode(cls, text: str) -> Form:
        """Decode a form body or a query string (without its ``?``)."""
        return cls(decode_form(text))

    def get(self, name: str) -> str | None:
        """Return the first value for ``name``, or ``None``."""
        return next((value for key, value in self._pairs if key == name), None)

    def get_all(self, name: str) -> list[str]:
        """Return every value for ``name``, in order."""
        return [value for key, value in self._pairs if key == name]

    def has(self, name: str) -> bool:
        """Whether ``name`` appears at all."""
        return any(key == name for key, _ in self._pairs)

    @property
    def pairs(self) -> tuple[tuple[str, str], ...]:
        """Every pair, in order."""
        return self._pairs

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return iter(self._pairs)

    def __len__(self) -> int:
        return len(self._pairs)

    def __repr__(self) -> str:
        return f"Form({[name for name, _ in self._pairs]!r})"
