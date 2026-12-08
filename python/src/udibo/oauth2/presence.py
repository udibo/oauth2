"""Absent versus ``null`` (root ``PORTING.md`` rule 12, ``spec/presence.yaml``).

Where a missing value and an explicit ``null`` mean different things, the
library uses :data:`ABSENT` for "not there" and ``None`` for ``null``, never a
nested optional:

>>> from udibo.oauth2 import ABSENT, Absent
>>> claims = {"exp": None}
>>> claims.get("exp", ABSENT) is None, claims.get("nbf", ABSENT) is ABSENT
(True, True)

Every other optional field treats ``null`` as absent.
"""

from __future__ import annotations

import enum
from typing import Final, Literal, TypeAlias

__all__ = ["ABSENT", "Absent", "RecordedMaxAge"]


class Absent(enum.Enum):
    """The type of :data:`ABSENT`, a value that is not there at all."""

    ABSENT = "absent"

    def __repr__(self) -> str:
        return "ABSENT"

    def __bool__(self) -> bool:
        return False


ABSENT: Final = Absent.ABSENT
"""A value that is absent, as opposed to present with ``null`` (``None``)."""

RecordedMaxAge: TypeAlias = int | None | Literal[Absent.ABSENT]
"""An authorization request's recorded ``max_age`` (``auth-request-max-age``).

:data:`ABSENT`: the record predates recording it, so the callback checks only
the ``max_age`` it pins itself. ``None``: the request carried no ``max_age``,
so no ``auth_time`` age is checked. An ``int``: the seconds the request
carried; an older ``auth_time`` is refused with ``login_required``.
"""
