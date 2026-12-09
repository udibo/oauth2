"""The ``oidc rotate`` command.

It replaces one algorithm's current signing key with a new one and moves the
old key to ``previous``, so the old key stays published while the tokens it
signed expire.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, cast

from udibo.oauth2 import _json
from udibo.oauth2._crypto.jose import (
    SIGNING_ALGORITHMS,
    Jwk,
    SigningAlgorithm,
    export_signing_key_jwk,
    generate_signing_key,
    import_signing_key_jwk,
)
from udibo.oauth2.cli._arguments import (
    CommandError,
    error_code,
    looks_like_json,
    say,
    shown_argument,
    write_output,
)

__all__ = ["help_text", "run"]

_REMOVAL_MARGIN_SECONDS: Final = 300
_MAX_TOKEN_LIFETIME_SECONDS: Final = 315_360_000
_LIFETIME: Final = re.compile(r"[1-9][0-9]*", re.ASCII)
_FLAGS: Final = frozenset({"--keys", "--out", "--alg", "--token-lifetime"})
# A key set is a few keys; anything larger is not one.
_MAX_KEY_SET_BYTES: Final = 1024 * 1024


@dataclass(frozen=True, slots=True)
class _Options:
    keys: str
    out: str | None
    stdout: bool
    alg: SigningAlgorithm | None
    token_lifetime_seconds: int


@dataclass(frozen=True, slots=True)
class _KeySet:
    current: list[dict[str, object]]
    previous: list[dict[str, object]]


def help_text() -> str:
    """``oidc rotate --help``."""
    return "\n".join(
        [
            "Usage: udibo-oauth2 oidc rotate --keys <file> (--out <file> | --stdout)",
            "                           --token-lifetime <seconds> [--alg <alg>]",
            "",
            "Replaces one algorithm's current signing key with a new one and moves the",
            "old key to previous, so it stays published while the tokens it signed",
            "expire. Prints when the old key can be removed.",
            "",
            "Options:",
            "  --keys <file>               Key set file: one private JWK, a list of current",
            "                              keys (default first), or { current, previous }.",
            "  --out <file>                Write the new set here, atomically, private to",
            "                              this user (mode 600 on Unix). May be --keys.",
            "  --stdout                    Print the new set, private keys included.",
            "  --token-lifetime <seconds>  Longest lifetime of a token the old key signed.",
            f"  --alg <{'|'.join(SIGNING_ALGORITHMS)}>",
            "                              The key to rotate. Default: the default key's.",
        ]
    )


def _parse(args: Sequence[str]) -> _Options:  # noqa: PLR0912 - one check per refusal
    values: dict[str, str] = {}
    stdout = False
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == "--stdout":
            stdout = True
            continue
        flag, equals, inline = arg.partition("=")
        if flag not in _FLAGS:
            raise CommandError(f"oidc rotate does not take {shown_argument(arg)}")
        if equals:
            value: str | None = inline
        elif index < len(args) and not args[index].startswith("--"):
            value = args[index]
            index += 1
        else:
            value = None
        if value is None:
            raise CommandError(f"{flag} needs a value")
        values[flag] = value
    keys = values.get("--keys")
    if keys is None:
        raise CommandError("oidc rotate needs --keys <file>")
    if looks_like_json(keys):
        raise CommandError("--keys takes the path of a key set file, not the key itself")
    lifetime = values.get("--token-lifetime")
    if lifetime is None:
        raise CommandError("oidc rotate needs --token-lifetime <seconds>")
    if _LIFETIME.fullmatch(lifetime) is None or int(lifetime) > _MAX_TOKEN_LIFETIME_SECONDS:
        raise CommandError(
            "--token-lifetime must be a positive whole number of seconds up to "
            f"{_MAX_TOKEN_LIFETIME_SECONDS} (10 years), got: {shown_argument(lifetime)}"
        )
    out = values.get("--out")
    if out is None and not stdout:
        raise CommandError(
            "oidc rotate writes private keys: pass --out <file>, or --stdout to print them"
        )
    alg = values.get("--alg")
    if alg is not None and alg not in SIGNING_ALGORITHMS:
        raise CommandError(
            f"oidc rotate --alg must be one of {', '.join(SIGNING_ALGORITHMS)}, "
            f"got: {shown_argument(alg)}"
        )
    return _Options(
        keys=keys,
        out=out,
        stdout=stdout,
        alg=alg,
        token_lifetime_seconds=int(lifetime),
    )


def _read_key_set(path: str) -> _KeySet:
    try:
        with open(path, "rb") as file:
            raw = file.read(_MAX_KEY_SET_BYTES + 1)
    except OSError as error:
        code = error_code(error)
        if code == "EACCES" and os.path.isdir(path):
            # Windows reports a directory as EACCES; name it as Node does.
            code = "EISDIR"
        raise CommandError(f"could not read the --keys file ({code})") from None
    if len(raw) > _MAX_KEY_SET_BYTES:
        raise CommandError("could not read the --keys file (EFBIG)")
    try:
        value = _json.loads(raw.decode("utf-8"))
    except ValueError:
        raise CommandError(f"{path} is not JSON") from None
    key_set = _to_key_set(value, path)
    if not key_set.current:
        raise CommandError(f"{path} must list at least one current key")
    for index, jwk in enumerate(key_set.current):
        if not isinstance(jwk.get("d"), str) and not isinstance(jwk.get("priv"), str):
            raise CommandError(
                f"{path} must hold private signing keys: current[{index}] has no private key"
            )
    return key_set


def _to_key_set(value: object, path: str) -> _KeySet:
    if isinstance(value, list):
        items = cast("list[object]", value)
        return _KeySet(current=[_jwk_of(item, path) for item in items], previous=[])
    if not isinstance(value, dict):
        raise CommandError(f"{path} must hold a JWK, a list of JWKs, or {{ current, previous }}")
    record = cast("dict[str, object]", value)
    if "current" not in record:
        return _KeySet(current=[_jwk_of(record, path)], previous=[])
    current = record["current"]
    current_list = cast("list[object]", current) if isinstance(current, list) else [current]
    previous = record.get("previous", [])
    if not isinstance(previous, list):
        raise CommandError(f"{path} previous must be a list of JWKs")
    return _KeySet(
        current=[_jwk_of(item, path) for item in current_list],
        previous=[_jwk_of(item, path) for item in cast("list[object]", previous)],
    )


def _jwk_of(value: object, path: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise CommandError(f"{path} must hold JWK objects")
    return cast("dict[str, object]", value)


def _algorithm_of(jwk: Mapping[str, object]) -> str | None:
    alg = jwk.get("alg")
    if isinstance(alg, str):
        return alg
    if jwk.get("kty") == "RSA":
        return "RS256"
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        return "ES256"
    return None


def _algorithms_of(path: str, current: Sequence[Mapping[str, object]]) -> list[str]:
    algorithms: list[str] = []
    for index, jwk in enumerate(current):
        alg = _algorithm_of(jwk)
        if alg is None:
            raise CommandError(f'{path} current[{index}] has no alg; add the key\'s "alg"')
        algorithms.append(alg)
    return algorithms


def _reset_permissions(before: os.stat_result, after: os.stat_result) -> str | None:
    if os.name == "nt":  # pragma: no cover - the CI runs this on POSIX
        return None
    changed: list[str] = []
    if before.st_uid != after.st_uid:
        changed.append(f"owner {before.st_uid}")
    if before.st_gid != after.st_gid:
        changed.append(f"group {before.st_gid}")
    if stat.S_IMODE(before.st_mode) != stat.S_IMODE(after.st_mode):
        changed.append(f"mode {stat.S_IMODE(before.st_mode):o}")
    return ", ".join(changed) or None


def _write_privately(path: str, contents: str) -> str | None:
    try:
        before: os.stat_result | None = os.lstat(path)
    except OSError:
        before = None
    if before is not None and stat.S_ISLNK(before.st_mode):
        raise CommandError("--out is a symlink; pass the path of the file itself")
    if before is not None and not stat.S_ISREG(before.st_mode):
        raise CommandError("--out must be a regular file or a new path")
    temporary = f"{path}.{uuid.uuid4()}.tmp"
    data = contents.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(temporary, flags, 0o600)
    except OSError as error:
        raise CommandError(f"could not write the --out file ({error_code(error)})") from None
    replaced = False
    try:
        with os.fdopen(descriptor, "wb") as file:
            if hasattr(os, "fchmod"):  # pragma: no branch - a umask may have taken the owner's bits
                os.fchmod(file.fileno(), 0o600)
            file.write(data)
            file.flush()
            # On disk before the rename, so a crash never leaves an empty file
            # in place of the only copy of the keys.
            os.fsync(file.fileno())
        os.replace(temporary, path)
        replaced = True
    except OSError as error:
        raise CommandError(f"could not write the --out file ({error_code(error)})") from None
    finally:
        if not replaced:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
    if before is None:
        return None
    try:
        after = os.stat(path)
    except OSError:  # pragma: no cover - the file was just written
        return None
    return _reset_permissions(before, after)


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{moment.microsecond // 1000:03d}Z"


def _imported_kid(jwk: dict[str, object], alg: str) -> str:
    """The kid the provider publishes the key under; the import error is not repeated."""
    try:
        return import_signing_key_jwk(cast("Jwk", jwk)).kid
    except Exception:  # noqa: BLE001 - the cause could quote key members
        raise CommandError(f"the key to rotate is not a valid {alg} private JWK") from None


def run(args: Sequence[str]) -> None:
    """Rotate one algorithm's signing key in a key set file.

    It generates a new key, puts it in the old key's place in ``current``,
    and moves the old key to the front of ``previous``; earlier ``previous``
    keys are kept. The set goes to ``--out`` (mode 0600 on POSIX, written
    atomically and synced; on Windows the file gets its folder's access
    list; a symlink or another non-regular file is refused) and, with
    ``--stdout``, is printed first; private keys are never printed
    otherwise. When the replaced file had another owner, group or mode,
    stderr says so. Prints the earliest time the old key can be removed.

    Raises:
        CommandError: For a bad argument, an unreadable or malformed key set,
            or an ``--out`` that cannot be written.

    """
    options = _parse(args)
    key_set = _read_key_set(options.keys)
    algorithms = _algorithms_of(options.keys, key_set.current)
    alg: str = options.alg or algorithms[0]
    if alg not in SIGNING_ALGORITHMS:
        raise CommandError(
            f"the default key's alg is not one oidc rotate can generate: {shown_argument(alg)}"
        )
    if alg not in algorithms:
        raise CommandError(f"the key set has no current {alg} key to rotate")
    index = algorithms.index(alg)
    old = key_set.current[index]
    old_kid = _imported_kid(old, alg)
    replacement: dict[str, object] = dict(export_signing_key_jwk(generate_signing_key(alg)))
    rotated = {
        "current": [
            replacement if position == index else jwk
            for position, jwk in enumerate(key_set.current)
        ],
        "previous": [old, *key_set.previous],
    }
    contents = _json.dumps(rotated, indent=2) + "\n"
    if options.stdout:
        write_output(contents.rstrip("\n"))
    reset = None if options.out is None else _write_privately(options.out, contents)

    lifetime = options.token_lifetime_seconds
    remove_after = _now() + timedelta(seconds=lifetime + _REMOVAL_MARGIN_SECONDS)
    lines = [
        f"Rotated the {alg} signing key: kid {replacement['kid']} now signs, "
        f"kid {old_kid} is previous.",
        "",
        "Deploy the new key set to every instance. Keep the previous key published",
        f"until every token it signed has expired: the token lifetime ({lifetime} s)",
        f"plus {_REMOVAL_MARGIN_SECONDS // 60} minutes for clock skew, counted from when the "
        "last instance",
        "stops signing with it.",
        f"Remove kid {old_kid} from previous no earlier than {_iso(remove_after)}",
        "if you deploy now.",
    ]
    say("\n".join(lines))
    if reset is not None:
        say(
            "\nThe rewritten key file is private to this user (mode 600); it had "
            f"{reset}. Restore what the service that reads it needs."
        )
