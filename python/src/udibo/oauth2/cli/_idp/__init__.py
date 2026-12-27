"""The ``idp dev`` command: run the development identity provider.

It serves from a config file, or the built-in demo config, and prints what it
seeded.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import os
import signal
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, cast

from udibo.oauth2 import _json
from udibo.oauth2._crypto.jose import (
    SigningKey,
    generate_signing_key,
    import_signing_key_jwk,
)
from udibo.oauth2.cli._arguments import CommandError, say, shown_argument, write_output
from udibo.oauth2.cli._idp._config import (
    DevIdpConfig,
    default_dev_idp_config,
    jwt_audience_of,
    load_dev_idp_config,
)
from udibo.oauth2.cli._idp._server import (
    ADMIN_TOKEN_HEADER,
    MIN_ADMIN_TOKEN_LENGTH,
    DevIdentityProvider,
    is_loopback_hostname,
    start_dev_identity_provider,
)

__all__ = ["help_text", "run"]

SIGNING_KEY_VARIABLE: Final = "IDP_SIGNING_KEY"
ADMIN_TOKEN_VARIABLE: Final = "IDP_ADMIN_TOKEN"

_VALUE_FLAGS: Final = ("--config", "--port", "--hostname", "--issuer", "--admin-token")
_BOOLEAN_FLAGS: Final = ("--unsafe-remote-access",)
_NOT_PRINTED: Final = "(in the config file, not printed)"


@dataclass(slots=True, kw_only=True)
class _Options:
    config_path: str | None = None
    port: int | None = None
    hostname: str | None = None
    issuer: str | None = None
    admin_token: str | None = None
    allow_remote_access: bool = False


def help_text() -> str:
    """``idp dev --help``."""
    return "\n".join(
        [
            "Usage: udibo-oauth2 idp dev [--config <file>] [--port <number>]",
            "                            [--hostname <host>] [--issuer <url>]",
            "                            [--admin-token <token>] [--unsafe-remote-access]",
            "",
            "Runs a local OpenID provider for development and CI, with seeded users and",
            "clients and /__admin/ endpoints that mint tokens. State is in memory.",
            "",
            "Options:",
            "  --config <file>         Config file. Default: a built-in demo config.",
            "  --port <number>         Port to listen on. 0 picks a free port.",
            "  --hostname <host>       Address to bind. Default: loopback.",
            "  --issuer <url>          Issuer URL. Default: derived from the bind address.",
            "  --admin-token <token>   Token for /__admin/ requests, at least "
            f"{MIN_ADMIN_TOKEN_LENGTH}",
            f"                          characters. Default: {ADMIN_TOKEN_VARIABLE}, else a",
            "                          random one. Prefer the variable: other local users",
            "                          can read a command line.",
            "  --unsafe-remote-access  Allow binding an address that is not loopback.",
            "",
            f'{SIGNING_KEY_VARIABLE} holds the signing key; without it or a "signingKey"',
            "in the config, a key is generated for this process.",
        ]
    )


def _parse_port(value: str) -> int:
    # Only plain ASCII decimal digits: stricter than TS Number(), which takes 0x10 or 1e3.
    if not value.isascii() or not value.isdigit():
        raise CommandError("--port must be an integer between 0 and 65535")
    port = int(value)
    if port > 65535:
        raise CommandError("--port must be an integer between 0 and 65535")
    return port


def _parse_args(args: Sequence[str]) -> _Options:
    options = _Options()
    index = 0
    while index < len(args):
        argument = args[index]
        flag, separator, inline = argument.partition("=")
        if flag in _BOOLEAN_FLAGS and not separator:
            options.allow_remote_access = True
            index += 1
            continue
        if flag not in _VALUE_FLAGS:
            expected = ", ".join((*_VALUE_FLAGS, *_BOOLEAN_FLAGS))
            raise CommandError(
                f"unknown option {shown_argument(argument)} (expected one of: {expected})"
            )
        if separator:
            value: str | None = inline
        else:
            index += 1
            value = args[index] if index < len(args) else None
        if not value:
            raise CommandError(f"{flag} requires a value")
        if not separator and value.startswith("--"):
            raise CommandError(f"{flag} requires a value, got the option {shown_argument(value)}")
        if flag == "--config":
            options.config_path = value
        elif flag == "--hostname":
            options.hostname = value
        elif flag == "--issuer":
            options.issuer = value
        elif flag == "--admin-token":
            options.admin_token = value
        else:
            options.port = _parse_port(value)
        index += 1
    return options


def _read_variable(name: str) -> str | None:
    return os.environ.get(name) or None


def _import_signing_keys(value: object, source: str) -> list[SigningKey]:
    items: list[object] = (
        list(cast("list[object]", value)) if isinstance(value, list | tuple) else [value]
    )
    if not items:
        raise CommandError(f"{source} must hold a private JWK or a non-empty list of them")
    keys: list[SigningKey] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise CommandError(f"{source} must hold a private JWK or a non-empty list of them")
        keys.append(import_signing_key_jwk(cast("Mapping[str, object]", item)))
    return keys


def _resolve_signing_keys(config: DevIdpConfig) -> tuple[list[SigningKey], str]:
    from_environment = _read_variable(SIGNING_KEY_VARIABLE)
    if from_environment is not None:
        try:
            jwk = _json.loads(from_environment)
        except ValueError:
            raise CommandError(f"{SIGNING_KEY_VARIABLE} is not valid JSON") from None
        return _import_signing_keys(jwk, SIGNING_KEY_VARIABLE), SIGNING_KEY_VARIABLE
    if config.signing_key is not None:
        return _import_signing_keys(config.signing_key, "signingKey"), "the config file"
    algorithms = config.signing_algorithms or ("ES256", "RS256")
    return [generate_signing_key(alg) for alg in algorithms], ""


def _describe_seed(config: DevIdpConfig, *, print_secrets: bool) -> list[str]:
    lines = ["Users:"]
    if not config.users:
        lines.append("  (none)")
    for user in config.users:
        password = user.password if print_secrets else _NOT_PRINTED
        lines.append(f"  {user.username}  password: {password}  sub: {user.id}")
    lines.extend(["", "Clients:"])
    if not config.clients:
        lines.append("  (none)")
    for client in config.clients:
        secret = (
            f"secret: {client.secret if print_secrets else _NOT_PRINTED}"
            if client.secret
            else "public client"
        )
        audience = jwt_audience_of(client)
        lines.extend(
            [
                f"  {client.id}  {secret}",
                f"    grants: {', '.join(client.grants)}",
                f"    redirect URIs: {', '.join(client.redirect_uris) or '(none)'}",
                "    access tokens: opaque"
                if audience is None
                else f"    access tokens: jwt, audience {audience}",
            ]
        )
    return lines


def _banner(
    *,
    idp: DevIdentityProvider,
    config: DevIdpConfig,
    keys: Sequence[SigningKey],
    source: str,
    admin_token_source: str | None,
    print_secrets: bool,
) -> str:
    reachable = (
        "this machine only (loopback)"
        if is_loopback_hostname(idp.hostname)
        else f"ANY HOST THAT CAN REACH {idp.hostname}:{idp.port} — "
        "remote access was enabled explicitly"
    )
    pinned = "" if config.issuer else " (derived from the bind address; pin it with --issuer)"
    key_list = (
        f"kid {keys[0].kid}"
        if len(keys) == 1
        else ", ".join(f"{key.alg} kid {key.kid}" for key in keys)
    )
    loaded = f"loaded from {source}" if source else "generated"
    pkce = (
        "required"
        if config.require_pkce
        else "optional only for confidential OpenID Connect clients using a nonce"
    )
    lines = [
        "udibo-oauth2 development identity provider",
        "",
        "  DEVELOPMENT AND CI ONLY. State is in memory and the /__admin/",
        "  endpoints mint tokens for any seeded user without their password.",
        "  Never expose this server to a network you do not control.",
        "",
        f"Listening on {idp.url}",
        f"Reachable from: {reachable}",
        f"Issuer: {idp.issuer}{pinned}",
        f"Discovery: {idp.url}/.well-known/openid-configuration",
        f"JWKS: {idp.url}/jwks",
        f"ID token algorithms: {', '.join(key.alg for key in keys)} "
        f"(default {keys[0].alg}, client option idTokenSignedResponseAlg)",
        f"Signing {'key' if len(keys) == 1 else 'keys'}: {loaded} ({key_list})",
        f"Consent: {'prompted' if config.consent == 'prompt' else 'granted automatically'}",
        f"PKCE: {pkce}",
        "",
        f"Admin token: from {admin_token_source} (not printed)"
        if admin_token_source
        else f"Admin token: {idp.admin_token}",
        f"  Send it as the {ADMIN_TOKEN_HEADER} header on every /__admin/ request.",
    ]
    if not admin_token_source:
        lines.append(f"  Set {ADMIN_TOKEN_VARIABLE} to choose it yourself.")
    lines.append("")
    lines.extend(_describe_seed(config, print_secrets=print_secrets))
    return "\n".join(lines)


async def _wait_for_stop(idp: DevIdentityProvider, stop: asyncio.Event | None) -> None:
    """Return when ``stop`` is set, the server closes, or (without ``stop``) on a signal."""
    stopping = stop if stop is not None else asyncio.Event()
    loop = asyncio.get_running_loop()
    installed: list[signal.Signals] = []
    if stop is None:
        for signum in (signal.SIGINT, signal.SIGTERM):
            # Windows has no loop signal handlers; Ctrl-C cancels the run there.
            with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                loop.add_signal_handler(signum, stopping.set)
                installed.append(signum)
    waiters = [
        asyncio.ensure_future(stopping.wait()),
        asyncio.ensure_future(idp.wait_closed()),
    ]
    try:
        await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for waiter in waiters:
            waiter.cancel()
        for signum in installed:
            loop.remove_signal_handler(signum)


async def run(args: Sequence[str], stop: asyncio.Event | None = None) -> None:
    """Run the development identity provider until ``stop`` is set or a signal arrives.

    Flags win over the config file, which wins over the built-in demo config.
    ``IDP_ADMIN_TOKEN`` supplies the admin token when the flag is absent.

    Raises:
        CommandError: When an option is invalid.
        ValueError: When the config file is invalid, or the bind address is
            not loopback and ``--unsafe-remote-access`` was not passed.

    """
    options = _parse_args(args)
    config = (
        load_dev_idp_config(options.config_path)
        if options.config_path is not None
        else default_dev_idp_config()
    )
    overrides: dict[str, object] = {}
    if options.port is not None:
        overrides["port"] = options.port
    if options.hostname is not None:
        overrides["hostname"] = options.hostname
    if options.issuer is not None:
        overrides["issuer"] = options.issuer
    config = dataclasses.replace(config, **overrides)  # type: ignore[arg-type]

    keys, source = _resolve_signing_keys(config)
    from_variable = _read_variable(ADMIN_TOKEN_VARIABLE)
    admin_token_source = (
        "--admin-token"
        if options.admin_token is not None
        else ADMIN_TOKEN_VARIABLE
        if from_variable is not None
        else None
    )
    idp = await start_dev_identity_provider(
        config=config,
        signing_keys=keys,
        admin_token=options.admin_token if options.admin_token is not None else from_variable,
        allow_remote_access=options.allow_remote_access,
    )
    try:
        banner = _banner(
            idp=idp,
            config=config,
            keys=keys,
            source=source,
            admin_token_source=admin_token_source,
            print_secrets=options.config_path is None,
        )
        try:
            write_output(banner)
        except CommandError as error:
            # The banner is for a person; a closed stdout should not stop CI's server.
            say(f"warning: {error}")
        if not is_loopback_hostname(idp.hostname):
            say(
                f"\nWARNING: bound to {idp.hostname}, which is not loopback. Anyone who "
                "can reach this port can sign in with a seeded user's password and use "
                "a client's secret (the demo config's are public), and anyone who also "
                "holds the admin token can mint tokens for any seeded user. One-click "
                "sign-in is off. Only do this on a network you control, such as a CI "
                "job's private network."
            )
        if not source:
            say(
                f'\nNo {SIGNING_KEY_VARIABLE} and no "signingKey" in the config: this '
                "key exists only for this process, so tokens and JWKS change on "
                'every restart. Pin one with "udibo-oauth2 oidc keygen".'
            )
        await _wait_for_stop(idp, stop)
    finally:
        await idp.shutdown()
