"""Read the ``error`` auth-param of one scheme's ``WWW-Authenticate`` challenge.

RFC 9110 section 11.2; the rule every language's client shares.
"""

from __future__ import annotations

from collections.abc import Iterable

__all__ = ["reports_challenge_error"]


def reports_challenge_error(values: Iterable[str], scheme: str, code: str) -> bool:
    """Whether the challenge for ``scheme`` carries ``error=code`` in any value.

    Challenges split only outside quoted strings, so a description that
    mentions a code, or another scheme's ``error``, never matches.
    """
    return any(_line_reports(line, scheme, code) for line in values)


def _line_reports(line: str, scheme: str, code: str) -> bool:
    active = False
    wanted = scheme.lower()
    while line:
        n, quoted, escaped = 0, False, False
        while n < len(line):
            c = line[n]
            if escaped:
                escaped = False
            elif quoted and c == "\\":
                escaped = True
            else:
                if c == '"':
                    quoted = not quoted
                if c == "," and not quoted:
                    break
            n += 1
        if quoted:
            return False
        field = line[:n].strip()
        line = "" if n == len(line) else line[n + 1 :]
        cut = min(
            (i for i in (field.find(" "), field.find("\t"), field.find("=")) if i >= 0), default=-1
        )
        if cut < 0:
            active = False
            continue
        name, rest = field[:cut], field[cut:].strip()
        if not rest.startswith("="):
            active = name.lower() == wanted
            field = rest
        key, sep, value = field.partition("=")
        if sep and active and key.strip().lower() == "error":
            value = value.strip()
            if value in (code, f'"{code}"'):
                return True
    return False
