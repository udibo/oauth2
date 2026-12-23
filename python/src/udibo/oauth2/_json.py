r"""JSON as the shared rules read and write it.

``loads`` refuses what ``JSON.parse`` refuses that Python's ``json``
accepts (``NaN``, ``Infinity``, ``-Infinity``), a number too large to be a
finite double, and nesting deep enough to exhaust the stack. It keeps
integers exact; callers that compare numeric claims enforce the I-JSON range
where they read them.

``dumps`` writes what ``JSON.stringify`` writes for the same value: compact,
keys in insertion order, non-ASCII kept, a lone surrogate escaped as
``\uXXXX`` and floats in ECMAScript's ``Number::toString`` form. It refuses
what JavaScript could not represent: non-finite floats, integers outside the
I-JSON range of +/-(2**53 - 1), and keys that are not strings.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from decimal import Decimal
from typing import Final, NoReturn, cast

MAX_SAFE_INTEGER: Final = 2**53 - 1
"""The largest integer every implementation reads exactly (I-JSON, RFC 7493)."""

_MAX_DEPTH: Final = 500

_ESCAPES: Final = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r"}
_ESCAPES["\t"] = "\\t"


def _refuse_constant(name: str) -> NoReturn:
    raise ValueError(f"JSON does not allow {name}")


def _parse_float(text: str) -> float:
    value = float(text)
    if math.isinf(value):
        raise ValueError("JSON number is too large")
    return value


def _check_depth(text: str) -> None:
    """Refuse nesting deeper than ``_MAX_DEPTH`` before the parser recurses.

    CPython's recursion limit for its C scanner differs between versions, so
    the limit is enforced here rather than left to ``RecursionError``.
    """
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > _MAX_DEPTH:
                raise ValueError("JSON nested too deeply")
        elif char in "]}":
            depth -= 1


def loads(text: str) -> object:
    """Parse JSON text, raising :class:`ValueError` for anything ``JSON.parse`` refuses."""
    _check_depth(text)
    try:
        return json.loads(text, parse_constant=_refuse_constant, parse_float=_parse_float)
    except RecursionError:  # pragma: no cover - _check_depth refuses deep nesting first
        raise ValueError("JSON nested too deeply") from None


def _string(value: str) -> str:
    out = ['"']
    for char in value:
        escaped = _ESCAPES.get(char)
        if escaped is not None:
            out.append(escaped)
        elif char < " " or "\ud800" <= char <= "\udfff":
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _float(value: float) -> str:
    """Format a finite float as ECMAScript's ``Number::toString`` does."""
    if not math.isfinite(value):
        raise ValueError(f"JSON does not allow {value!r}")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    # repr gives the shortest digits that round-trip, as ECMAScript requires.
    parsed = Decimal(repr(abs(value))).normalize().as_tuple()
    digits = "".join(str(digit) for digit in parsed.digits)
    k = len(digits)
    n = cast("int", parsed.exponent) + k
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        body = f"0.{'0' * -n}{digits}"
    else:
        exponent = n - 1
        mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
        body = f"{mantissa}e{'+' if exponent >= 0 else '-'}{abs(exponent)}"
    return sign + body


def _encode(  # noqa: PLR0912 - one per JSON type
    value: object, out: list[str], depth: int, indent: str | None = None
) -> None:
    if depth > _MAX_DEPTH:
        raise ValueError("JSON nested too deeply")
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("JSON integer is outside the I-JSON range")
        out.append(str(int(value)))
    elif isinstance(value, float):
        out.append(_float(value))
    elif isinstance(value, Mapping):
        items = list(cast("Mapping[object, object]", value).items())
        out.append("{")
        for index, (key, item) in enumerate(items):
            if not isinstance(key, str):
                raise ValueError("JSON object keys must be strings")
            out.append(_separator(index, depth, indent))
            out.append(_string(key))
            out.append(":" if indent is None else ": ")
            _encode(item, out, depth + 1, indent)
        if items and indent is not None:
            out.append("\n" + indent * depth)
        out.append("}")
    elif isinstance(value, (list, tuple)):
        elements = cast("list[object] | tuple[object, ...]", value)
        out.append("[")
        for index, item in enumerate(elements):
            out.append(_separator(index, depth, indent))
            _encode(item, out, depth + 1, indent)
        if elements and indent is not None:
            out.append("\n" + indent * depth)
        out.append("]")
    else:
        raise ValueError(f"JSON cannot represent {type(value).__name__}")


def _separator(index: int, depth: int, indent: str | None) -> str:
    comma = "," if index else ""
    return comma if indent is None else f"{comma}\n{indent * (depth + 1)}"


def dumps(value: object, *, indent: int | None = None) -> str:
    """Serialize as ``JSON.stringify(value, null, indent)`` does.

    Raises:
        ValueError: For a value JavaScript could not represent or round-trip.

    """
    out: list[str] = []
    try:
        _encode(value, out, 0, None if indent is None else " " * indent)
    except RecursionError:  # pragma: no cover - only under a lowered recursion limit
        raise ValueError("JSON nested too deeply") from None
    return "".join(out)
