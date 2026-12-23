"""The ``udibo-oauth2`` command: one-off operator commands for a deployment.

Generating key material should never mean pasting a scratch script into a
terminal::

    udibo-oauth2 oidc keygen
    udibo-oauth2 oidc rotate --keys keys.json --out keys.json --token-lifetime 3600

``udibo-oauth2 idp dev`` runs a local identity provider for development and
CI. Only ``oidc rotate --out`` writes to disk. The command is installed with the
package; ``python -m udibo.oauth2.cli`` runs it too.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from typing import Final

from udibo.oauth2.cli import _idp, _keygen, _rotate
from udibo.oauth2.cli._arguments import say, shown_argument, write_output

__all__ = ["main", "run_cli"]


@dataclass(frozen=True, slots=True)
class _Command:
    summary: str
    help: Callable[[], str]
    run: Callable[[Sequence[str], asyncio.Event | None], Awaitable[None]]


def _sync(
    run: Callable[[Sequence[str]], None],
) -> Callable[[Sequence[str], asyncio.Event | None], Awaitable[None]]:
    async def command(args: Sequence[str], _stop: asyncio.Event | None) -> None:
        run(args)

    return command


_COMMANDS: Final[dict[str, _Command]] = {
    "oidc keygen": _Command(
        summary="Generate an OIDC signing key for OIDC_SIGNING_KEY (--alg, ES256 by default).",
        help=_keygen.help_text,
        run=_sync(_keygen.run),
    ),
    "oidc rotate": _Command(
        summary=(
            "Replace one algorithm's signing key in a key set file, keeping the old one as "
            "previous."
        ),
        help=_rotate.help_text,
        run=_sync(_rotate.run),
    ),
    "idp dev": _Command(
        summary="Run a local identity provider for development and CI.",
        help=_idp.help_text,
        run=_idp.run,
    ),
}


def _usage() -> str:
    width = max(len("-V, --version"), *(len(name) for name in _COMMANDS))
    return "\n".join(
        [
            "udibo-oauth2 — operator commands for OAuth2/OIDC deployments.",
            "",
            "Usage:",
            "  udibo-oauth2 <command>",
            "",
            "Commands:",
            *(f"  {name.ljust(width)}  {command.summary}" for name, command in _COMMANDS.items()),
            "",
            "Options:",
            f"  {'-h, --help'.ljust(width)}  "
            "Show this help, or a command's options after its name.",
            f"  {'-V, --version'.ljust(width)}  Show the version.",
        ]
    )


def _package_version() -> str:
    try:
        return version("udibo-oauth2")
    except PackageNotFoundError:  # pragma: no cover - the package is installed to run
        return "unknown"


def _match(args: Sequence[str]) -> tuple[_Command, Sequence[str]] | None:
    for depth in (2, 1):
        command = _COMMANDS.get(" ".join(args[:depth]))
        if command is not None:
            return command, args[depth:]
    return None


async def run_cli(args: Sequence[str], /, *, stop: asyncio.Event | None = None) -> int:
    """Run one invocation and return the exit code the process should use.

    The code is ``0`` when the command succeeded or help was asked for, and
    ``1`` for no command, an unknown command, a bad argument or a command
    failure. Help, the version and banners go to stdout; ``<command>
    --help`` prints that command's options. A missing or unknown command and
    a command failure are reported on stderr as ``error: <message>``. A
    successful ``oidc keygen`` writes one JWK line on stdout and guidance on
    stderr: check the exit code before storing stdout as a secret.

    Args:
        args: The arguments after the program name.
        stop: Set it to end a long-running command, so the call returns.

    """
    if not args:
        say(_usage())
        return 1
    try:
        if "--help" in args or "-h" in args:
            match = _match(args)
            write_output(match[0].help() if match else _usage())
            return 0
        if len(args) == 1 and args[0] in ("--version", "-V"):
            write_output(f"udibo-oauth2 {_package_version()}")
            return 0
        match = _match(args)
        if match is None:
            shown = " ".join(shown_argument(arg) for arg in args)
            say(f'error: unknown command "{shown}"\n\n{_usage()}')
            return 1
        command, rest = match
        await command.run(rest, stop)
    except Exception as error:  # noqa: BLE001 - every failure is reported, not raised
        say(f"error: {error}")
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """The ``udibo-oauth2`` console script: run :func:`run_cli` and return its exit code.

    Args:
        argv: The arguments after the program name; ``sys.argv[1:]`` when ``None``.

    """
    try:
        return asyncio.run(run_cli(sys.argv[1:] if argv is None else list(argv)))
    except KeyboardInterrupt:
        # Ctrl-C before idp dev installs its handlers, or on Windows: no traceback.
        return 130
