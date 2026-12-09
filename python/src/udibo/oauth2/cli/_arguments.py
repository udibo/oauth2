"""How the commands repeat and read their arguments."""

from __future__ import annotations

import contextlib
import errno
import re
import sys
from typing import Final

__all__ = [
    "CommandError",
    "error_code",
    "looks_like_json",
    "say",
    "shown_argument",
    "write_output",
]

_SHOWN: Final = re.compile(r"[\w.+-]{1,32}", re.ASCII)
_JSON_START: Final = re.compile(r"\s*[\[{]")


class CommandError(Exception):
    """A command failed; the message is printed as ``error: <message>``."""


def shown_argument(value: str) -> str:
    """``value`` as an error message may repeat it.

    Only a short value of plain characters, such as a flag, an algorithm
    name or a number, is repeated; anything else may be a pasted key and is
    replaced by a placeholder.
    """
    return value if _SHOWN.fullmatch(value) else "(not shown)"


def looks_like_json(value: str) -> bool:
    """Whether a command-line value starts like a JSON object or array."""
    return _JSON_START.match(value) is not None


def error_code(error: OSError) -> str:
    """The errno name of ``error``, such as ``ENOENT``."""
    return errno.errorcode.get(error.errno or 0, "EIO")


def write_output(text: str) -> None:
    """Write ``text`` and a newline to stdout, the command's result.

    Raises:
        CommandError: When stdout is closed or cannot be written, so the run
            fails instead of reporting success without its output.

    """
    stream = sys.stdout
    if stream is None:  # pyright: ignore[reportUnnecessaryComparison]
        raise CommandError("could not write the output (EBADF)")
    try:
        stream.write(f"{text}\n")
        stream.flush()
    except OSError as error:
        raise CommandError(f"could not write the output ({error_code(error)})") from None


def say(text: str) -> None:
    """Write ``text`` and a newline to stderr, the guidance; a failure is ignored.

    Nothing goes to stdout when stderr is closed, since stdout may be a
    secret being stored.
    """
    stream = sys.stderr
    if stream is None:  # pyright: ignore[reportUnnecessaryComparison]
        return
    with contextlib.suppress(OSError, ValueError):
        stream.write(f"{text}\n")
        stream.flush()
