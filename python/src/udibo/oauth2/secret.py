"""Secret values: tokens, codes, client secrets and keys that never print.

Root ``PORTING.md`` rule 14: a secret is held in a type whose ``repr``,
``str``, formatting and logging output is a placeholder, read only through
:meth:`Secret.expose`. Pickling and JSON encoding fail instead of writing the
value, and a database driver refuses it, so a store must call ``expose()`` (or
better, store a digest) on purpose.

>>> from udibo.oauth2 import Secret
>>> token = Secret("s3cr3t")
>>> token, str(token), f"{token}"
(Secret([REDACTED]), '[REDACTED]', '[REDACTED]')
>>> token.expose()
's3cr3t'
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from typing import Final, NoReturn, final

__all__ = ["SECRET_PLACEHOLDER", "Secret", "is_secret_placeholder", "same_secret"]

SECRET_PLACEHOLDER: Final = "[REDACTED]"
"""What a secret prints as. It is never a valid secret."""


def is_secret_placeholder(value: object) -> bool:
    """Whether ``value`` is the placeholder a secret prints as."""
    return value == SECRET_PLACEHOLDER


@final
class Secret:
    """A secret string that prints as ``[REDACTED]``.

    The value is kept in a closure rather than an attribute, so serializers
    and debuggers that walk attributes or ``__slots__`` do not find it.
    A secret has no equality of its own beyond identity: compare with
    :meth:`equals`, which runs in constant time.

    Raises:
        TypeError: ``value`` is not a ``str``, or is the placeholder (which
            means a store saved a printed secret instead of its value).

    """

    __slots__ = ("expose",)

    expose: Callable[[], str]
    """Return the secret value. Call it only where the value must leave the library."""

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError(f"a secret must be a str, got {type(value).__name__}")
        if is_secret_placeholder(value):
            raise TypeError(
                f'a secret cannot be "{SECRET_PLACEHOLDER}": that text is what a secret '
                "prints, so a store saved it without calling expose()"
            )
        object.__setattr__(self, "expose", lambda: value)

    @staticmethod
    def of(value: str | Secret) -> Secret:
        """Return ``value`` if it is a secret, else wrap it."""
        return value if isinstance(value, Secret) else Secret(value)

    @property
    def is_empty(self) -> bool:
        """Whether the value is the empty string."""
        return self.expose() == ""

    def equals(self, other: str | Secret) -> bool:
        """Compare with ``other`` in constant time.

        This is plain equality, as in TypeScript. A credential check refuses an
        empty stored or presented secret before it compares. A presented
        string is compared as given, so ``"[REDACTED]"`` simply does not match.
        """
        # surrogatepass keeps every distinct string distinct and never raises.
        mine = self.expose().encode("utf-8", "surrogatepass")
        presented = other.expose() if isinstance(other, Secret) else other
        theirs = presented.encode("utf-8", "surrogatepass")
        return hmac.compare_digest(mine, theirs)

    def __repr__(self) -> str:
        return f"Secret({SECRET_PLACEHOLDER})"

    def __str__(self) -> str:
        return SECRET_PLACEHOLDER

    def __format__(self, spec: str) -> str:
        return format(SECRET_PLACEHOLDER, spec)

    def __bool__(self) -> bool:
        return not self.is_empty

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("Secret is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("Secret is immutable")

    def __eq__(self, other: object) -> bool:
        """Refuse ``==``: compare with :meth:`equals`, which runs in constant time."""
        raise TypeError("compare secrets with Secret.equals() or same_secret()")

    __hash__ = object.__hash__

    def __copy__(self) -> Secret:
        return self

    def __deepcopy__(self, memo: object) -> Secret:
        return self

    def __reduce__(self) -> NoReturn:
        raise TypeError("a Secret cannot be pickled; store what expose() returns on purpose")

    def __init_subclass__(cls) -> NoReturn:
        raise TypeError("Secret cannot be subclassed")


def same_secret(a: Secret | None, b: Secret | None) -> bool:
    """Whether two optional secrets match: both ``None``, or equal in constant time."""
    if a is None or b is None:
        return a is None and b is None
    return a.equals(b)
