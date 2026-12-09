"""The ``oidc keygen`` command.

It prints the signing key an OIDC provider stores as ``OIDC_SIGNING_KEY``.
The key is ES256 unless ``--alg`` asks for another algorithm.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from udibo.oauth2 import _json
from udibo.oauth2._crypto.jose import (
    SIGNING_ALGORITHMS,
    SigningAlgorithm,
    export_signing_key_jwk,
    generate_signing_key,
)
from udibo.oauth2.cli._arguments import CommandError, say, shown_argument, write_output

__all__ = ["help_text", "run"]

_CHOICES: Final = "|".join(SIGNING_ALGORITHMS)

_GUIDANCE: Final = "\n".join(
    [
        "Store the JWK printed on stdout as the OIDC_SIGNING_KEY secret in your",
        "production secret store. It contains private key material: never commit it,",
        "never paste it into a log, and give every instance the same value so they",
        "all sign consistently.",
        "",
        "Leave OIDC_SIGNING_KEY unset in dev and test — the server falls back to an",
        "ephemeral per-process key there.",
    ]
)


def help_text() -> str:
    """``oidc keygen --help``."""
    return "\n".join(
        [
            f"Usage: udibo-oauth2 oidc keygen [--alg <{_CHOICES}>]",
            "",
            "Prints a new private signing JWK as one line on stdout, for the",
            "OIDC_SIGNING_KEY secret, and guidance on stderr. Writes nothing to disk.",
            "",
            "Options:",
            "  --alg <alg>  The key's algorithm. Default: ES256.",
        ]
    )


def _parse(args: Sequence[str]) -> SigningAlgorithm:
    if not args:
        return "ES256"
    parts = (
        ["--alg", args[0].removeprefix("--alg=")]
        if len(args) == 1 and args[0].startswith("--alg=")
        else list(args)
    )
    if parts[0] != "--alg" or len(parts) != 2:
        raise CommandError(
            f"oidc keygen takes only --alg <{_CHOICES}>, "
            f"got: {' '.join(shown_argument(arg) for arg in args)}"
        )
    value = parts[1]
    if value not in SIGNING_ALGORITHMS:
        raise CommandError(
            f"oidc keygen --alg must be one of {', '.join(SIGNING_ALGORITHMS)}, "
            f"got: {shown_argument(value)}"
        )
    return value


def run(args: Sequence[str]) -> None:
    """Print a new private signing JWK on stdout and guidance on stderr.

    Nothing is written to disk.

    Raises:
        CommandError: For any argument other than ``--alg <alg>``.

    """
    alg = _parse(args)
    key = generate_signing_key(alg)
    write_output(_json.dumps(export_signing_key_jwk(key)))
    say(f"Generated an {alg} OIDC signing key (kid {key.kid}).\n\n{_GUIDANCE}")
