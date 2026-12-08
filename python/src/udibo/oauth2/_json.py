r"""JSON as the shared rules read and write it.

``loads`` refuses ``NaN``, ``Infinity`` and ``-Infinity`` (which
``JSON.parse`` refuses and Python's ``json`` accepts) and nesting deep
enough to exhaust the stack, and keeps integers exact. ``dumps`` writes what
``JSON.stringify`` writes for the same value: compact, keys in insertion
order, non-ASCII kept, and a lone surrogate escaped as ``\uXXXX``.
"""

from __future__ import annotations

import json
from typing import Final, NoReturn

_DUMPER: Final = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _refuse_constant(name: str) -> NoReturn:
    raise ValueError(f"JSON does not allow {name}")


def loads(text: str) -> object:
    """Parse JSON text, raising :class:`ValueError` for anything ``JSON.parse`` refuses."""
    try:
        return json.loads(text, parse_constant=_refuse_constant)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def dumps(value: object) -> str:
    """Serialize as ``JSON.stringify`` does, raising :class:`ValueError` for non-finite floats."""
    text = _DUMPER.encode(value)
    # ensure_ascii=False writes a lone surrogate raw; JSON.stringify escapes it.
    return "".join(f"\\u{ord(char):04x}" if "\ud800" <= char <= "\udfff" else char for char in text)
