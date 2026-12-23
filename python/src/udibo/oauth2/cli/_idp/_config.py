"""The development identity provider's configuration.

The module covers three things: the shape of the JSON file ``idp dev``
reads, the built-in demo defaults, and the checks that turn untrusted JSON
into a :class:`DevIdpConfig`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Literal, NoReturn, cast

from udibo.oauth2 import _json
from udibo.oauth2._crypto.jose import SIGNING_ALGORITHMS, SigningAlgorithm
from udibo.oauth2._url import parse_url

__all__ = [
    "AccessTokenFormat",
    "DevIdpClientConfig",
    "DevIdpConfig",
    "DevIdpGrantsConfig",
    "DevIdpUserConfig",
    "cors_origins_of",
    "default_dev_idp_config",
    "jwt_audience_of",
    "load_dev_idp_config",
    "parse_dev_idp_config",
    "post_logout_redirect_uris_of",
]

AccessTokenFormat = Literal["opaque", "jwt"]
Consent = Literal["auto", "prompt"]


_MISSING: Final = object()
"""A field the JSON leaves out; ``null`` is a value, refused like any wrong type."""


class ConfigError(ValueError):
    """A config field is missing, mistyped or unknown; the message names its path."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DevIdpGrantsConfig:
    """The grant types the provider serves."""

    authorization_code: bool = True
    client_credentials: bool = True
    refresh_token: bool = True
    password: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class DevIdpUserConfig:
    """A user seeded at startup."""

    id: str
    username: str
    password: str
    claims: Mapping[str, object] = field(default_factory=lambda: {})


@dataclass(frozen=True, slots=True, kw_only=True)
class DevIdpClientConfig:
    """A client registered at startup."""

    id: str
    secret: str | None = None
    redirect_uris: tuple[str, ...] = ()
    post_logout_redirect_uris: tuple[str, ...] | None = None
    grants: tuple[str, ...] = ("authorization_code", "refresh_token")
    owner_user_id: str | None = None
    access_token_format: AccessTokenFormat = "opaque"
    id_token_signed_response_alg: SigningAlgorithm | None = None
    access_token_signed_response_alg: SigningAlgorithm | None = None
    audience: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class DevIdpConfig:
    """A fully resolved configuration: every field the server needs is present."""

    issuer: str | None = None
    hostname: str = "127.0.0.1"
    port: int = 9000
    consent: Consent = "auto"
    require_pkce: bool = True
    scopes_supported: tuple[str, ...] = ("openid", "profile", "email", "offline_access")
    access_token_lifetime: int = 3600
    grants: DevIdpGrantsConfig = field(default_factory=DevIdpGrantsConfig)
    signing_key: Mapping[str, object] | tuple[Mapping[str, object], ...] | None = None
    signing_algorithms: tuple[SigningAlgorithm, ...] | None = None
    users: tuple[DevIdpUserConfig, ...] = ()
    clients: tuple[DevIdpClientConfig, ...] = ()
    cors_origins: tuple[str, ...] = ()


_DEFAULT_REDIRECT_URIS: Final = (
    "http://localhost:3000/callback",
    "http://localhost:5173/callback",
    "http://localhost:8000/callback",
)
_DEFAULT_CLIENT_GRANTS: Final = ("authorization_code", "refresh_token")
_GRANT_FIELDS: Final = ("authorization_code", "client_credentials", "refresh_token", "password")
_CONFIG_FIELDS: Final = (
    "issuer",
    "hostname",
    "port",
    "consent",
    "requirePKCE",
    "scopesSupported",
    "accessTokenLifetime",
    "grants",
    "signingKey",
    "signingAlgorithms",
    "users",
    "clients",
    "corsOrigins",
)
_USER_FIELDS: Final = ("id", "username", "password", "claims")
_CLIENT_FIELDS: Final = (
    "id",
    "secret",
    "redirectUris",
    "postLogoutRedirectUris",
    "grants",
    "ownerUserId",
    "accessTokenFormat",
    "audience",
    "idTokenSignedResponseAlg",
    "accessTokenSignedResponseAlg",
)


def jwt_audience_of(client: DevIdpClientConfig) -> str | None:
    """The ``aud`` of a client's JWT access tokens, or ``None`` for opaque tokens."""
    if client.access_token_format != "jwt":
        return None
    return client.audience if client.audience is not None else client.id


def post_logout_redirect_uris_of(client: DevIdpClientConfig) -> tuple[str, ...]:
    """Every URI end-session accepts for the client: post-logout URIs, then redirect URIs."""
    return tuple(dict.fromkeys((*(client.post_logout_redirect_uris or ()), *client.redirect_uris)))


def _web_origin_of(uri: str) -> str | None:
    url = parse_url(uri)
    if url is None or url.protocol not in ("http:", "https:"):
        return None
    return url.origin


def _is_exact_web_origin(entry: str) -> bool:
    return "*" not in entry and _web_origin_of(entry) == entry


def cors_origins_of(config: DevIdpConfig) -> set[str]:
    """The browser origins the provider answers CORS for.

    They are the ``http(s)`` origin of every client redirect and post-logout
    redirect URI, plus each ``corsOrigins`` entry that is itself a bare
    ``http(s)`` origin. Compare a request's ``Origin`` to them as exact
    strings; ``null`` and ``*`` are never members.
    """
    origins: set[str] = set()
    for client in config.clients:
        for uri in post_logout_redirect_uris_of(client):
            origin = _web_origin_of(uri)
            if origin is not None:
                origins.add(origin)
    origins.update(entry for entry in config.cors_origins if _is_exact_web_origin(entry))
    return origins


def default_dev_idp_config() -> DevIdpConfig:
    """The config ``idp dev`` runs without ``--config``: two clients and one user on localhost."""
    return DevIdpConfig(
        users=(
            DevIdpUserConfig(
                id="user-alice",
                username="alice@example.com",
                password="password",  # noqa: S106 - the demo user's documented password
                claims={
                    "name": "Alice Example",
                    "email": "alice@example.com",
                    "email_verified": True,
                },
            ),
        ),
        clients=(
            DevIdpClientConfig(
                id="dev-client",
                secret="dev-secret",  # noqa: S106 - the demo client's documented secret
                redirect_uris=_DEFAULT_REDIRECT_URIS,
                grants=("authorization_code", "refresh_token", "client_credentials"),
                owner_user_id="user-alice",
            ),
            DevIdpClientConfig(id="dev-public-client", redirect_uris=_DEFAULT_REDIRECT_URIS),
        ),
    )


def _fail(path: str, expectation: str) -> NoReturn:
    raise ConfigError(f"{path} {expectation}")


def _record(value: object, path: str) -> dict[str, object]:
    if not isinstance(value, dict):
        _fail(path, "must be an object")
    return cast("dict[str, object]", value)


def _reject_unknown(value: Mapping[str, object], path: str, allowed: Sequence[str]) -> None:
    for key in value:
        if key not in allowed:
            _fail(f"{path}.{key}", f"is not a known option (expected one of: {', '.join(allowed)})")


def _string(value: object, path: str) -> str:
    if not isinstance(value, str) or not value:
        _fail(path, "must be a non-empty string")
    return value


def _optional_string(value: object, path: str) -> str | None:
    return None if value is _MISSING else _string(value, path)


def _string_array(value: object, path: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail(path, "must be an array of strings")
    entries = cast("list[object]", value)
    return tuple(_string(entry, f"{path}[{index}]") for index, entry in enumerate(entries))


def _integer(value: object, path: str, minimum: int) -> int:
    whole = (
        value
        if isinstance(value, int) and not isinstance(value, bool)
        else int(value)
        if isinstance(value, float) and value.is_integer()
        else None
    )
    if whole is None or whole < minimum:
        _fail(path, f"must be an integer >= {minimum}")
    return whole


def _boolean(value: object, path: str) -> bool:
    if not isinstance(value, bool):
        _fail(path, "must be true or false")
    return value


def _array(value: object, path: str) -> list[object]:
    if not isinstance(value, list):
        _fail(path, "must be an array")
    return cast("list[object]", value)


def _parse_grants(value: object, path: str) -> DevIdpGrantsConfig:
    source = _record(value, path)
    _reject_unknown(source, path, _GRANT_FIELDS)
    return DevIdpGrantsConfig(
        **{key: _boolean(source[key], f"{path}.{key}") for key in _GRANT_FIELDS if key in source}
    )


def _parse_user(value: object, path: str) -> DevIdpUserConfig:
    source = _record(value, path)
    _reject_unknown(source, path, _USER_FIELDS)
    username = _string(source.get("username", _MISSING), f"{path}.username")
    user_id = _optional_string(source.get("id", _MISSING), f"{path}.id")
    claims = source.get("claims", _MISSING)
    return DevIdpUserConfig(
        id=username if user_id is None else user_id,
        username=username,
        password=_string(source.get("password", _MISSING), f"{path}.password"),
        claims={} if claims is _MISSING else _record(claims, f"{path}.claims"),
    )


def _parse_signing_algorithm(value: object, path: str) -> SigningAlgorithm:
    for alg in SIGNING_ALGORITHMS:
        if value == alg:
            return alg
    _fail(path, f"must be one of {', '.join(SIGNING_ALGORITHMS)}")


def _parse_client(value: object, path: str) -> DevIdpClientConfig:
    source = _record(value, path)
    _reject_unknown(source, path, _CLIENT_FIELDS)
    grants = (
        _DEFAULT_CLIENT_GRANTS
        if source.get("grants", _MISSING) is _MISSING
        else _string_array(source["grants"], f"{path}.grants")
    )
    redirect_uris = (
        ()
        if source.get("redirectUris", _MISSING) is _MISSING
        else _string_array(source["redirectUris"], f"{path}.redirectUris")
    )
    if "authorization_code" in grants and not redirect_uris:
        _fail(
            f"{path}.redirectUris",
            "must list at least one URI for a client using the authorization_code grant",
        )
    client_id = _string(source.get("id", _MISSING), f"{path}.id")
    access_token_format: AccessTokenFormat = "opaque"
    if source.get("accessTokenFormat", _MISSING) is not _MISSING:
        given = source["accessTokenFormat"]
        if given == "jwt":
            access_token_format = "jwt"
        elif given != "opaque":
            _fail(f"{path}.accessTokenFormat", 'must be "opaque" or "jwt"')
    audience = _optional_string(source.get("audience", _MISSING), f"{path}.audience")
    if audience is not None and access_token_format != "jwt":
        _fail(
            f"{path}.audience",
            'only applies with "accessTokenFormat": "jwt" (opaque tokens carry no audience)',
        )
    if (
        source.get("accessTokenSignedResponseAlg", _MISSING) is not _MISSING
        and access_token_format != "jwt"
    ):
        _fail(
            f"{path}.accessTokenSignedResponseAlg",
            'only applies with "accessTokenFormat": "jwt" (opaque tokens are not signed)',
        )
    post_logout = source.get("postLogoutRedirectUris", _MISSING)
    id_alg = source.get("idTokenSignedResponseAlg", _MISSING)
    access_alg = source.get("accessTokenSignedResponseAlg", _MISSING)
    return DevIdpClientConfig(
        id=client_id,
        secret=_optional_string(source.get("secret", _MISSING), f"{path}.secret"),
        redirect_uris=redirect_uris,
        post_logout_redirect_uris=(
            None
            if post_logout is _MISSING
            else _string_array(post_logout, f"{path}.postLogoutRedirectUris")
        ),
        grants=grants,
        owner_user_id=_optional_string(source.get("ownerUserId", _MISSING), f"{path}.ownerUserId"),
        access_token_format=access_token_format,
        audience=(audience or client_id) if access_token_format == "jwt" else None,
        id_token_signed_response_alg=(
            None
            if id_alg is _MISSING
            else _parse_signing_algorithm(id_alg, f"{path}.idTokenSignedResponseAlg")
        ),
        access_token_signed_response_alg=(
            None
            if access_alg is _MISSING
            else _parse_signing_algorithm(access_alg, f"{path}.accessTokenSignedResponseAlg")
        ),
    )


def _parse_signing_algorithms(value: object, path: str) -> tuple[SigningAlgorithm, ...]:
    if not isinstance(value, list) or not value:
        _fail(path, "must be a non-empty array")
    algorithms: tuple[SigningAlgorithm, ...] = tuple(
        _parse_signing_algorithm(entry, f"{path}[{index}]")
        for index, entry in enumerate(cast("list[object]", value))
    )
    if len(set(algorithms)) != len(algorithms):
        _fail(path, "must not repeat an algorithm")
    return algorithms


def _parse_cors_origins(value: object, path: str) -> tuple[str, ...]:
    entries = _string_array(value, path)
    for index, entry in enumerate(entries):
        if not _is_exact_web_origin(entry):
            _fail(
                f"{path}[{index}]",
                (
                    "must be an http(s) origin with no path or wildcard, "
                    'such as "http://localhost:3000"'
                ),
            )
    return entries


def _parse_consent(value: object, path: str) -> Consent:
    consent = _string(value, path)
    if consent == "prompt":
        return "prompt"
    if consent != "auto":
        _fail(path, 'must be "auto" or "prompt"')
    return "auto"


def _parse_signing_jwk(value: object, path: str) -> Mapping[str, object]:
    jwk = _record(value, path)
    _string(jwk.get("kty", _MISSING), f"{path}.kty")
    _string(jwk.get("d", _MISSING), f"{path}.d")
    return jwk


def _parse_signing_key(
    value: object, path: str
) -> Mapping[str, object] | tuple[Mapping[str, object], ...]:
    if not isinstance(value, list):
        return _parse_signing_jwk(value, path)
    entries = cast("list[object]", value)
    if not entries:
        _fail(path, "must list at least one key")
    return tuple(
        _parse_signing_jwk(entry, f"{path}[{index}]") for index, entry in enumerate(entries)
    )


def parse_dev_idp_config(value: object) -> DevIdpConfig:
    """Check parsed JSON and fill in the defaults.

    Unknown fields are refused rather than ignored: a typo in a dev config
    is otherwise a silent no-op that costs an hour.

    Raises:
        ConfigError: When a field is missing, mistyped or unknown; the
            message names its path, such as ``users[0].password``.

    """
    source = _record(value, "config")
    _reject_unknown(source, "config", _CONFIG_FIELDS)
    defaults = default_dev_idp_config()
    present = source

    users = (
        defaults.users
        if "users" not in present
        else tuple(
            _parse_user(entry, f"users[{index}]")
            for index, entry in enumerate(_array(present["users"], "config.users"))
        )
    )
    clients = (
        defaults.clients
        if "clients" not in present
        else tuple(
            _parse_client(entry, f"clients[{index}]")
            for index, entry in enumerate(_array(present["clients"], "config.clients"))
        )
    )
    seen_users: set[str] = set()
    for user in users:
        if user.id in seen_users:
            _fail("users", f'contains more than one user with id "{user.id}"')
        seen_users.add(user.id)
    if "signingKey" in present and "signingAlgorithms" in present:
        _fail(
            "config.signingAlgorithms",
            'cannot be combined with "signingKey": pinned keys choose the algorithms',
        )
    seen_clients: set[str] = set()
    for client in clients:
        if client.id in seen_clients:
            _fail("clients", f'contains more than one client with id "{client.id}"')
        seen_clients.add(client.id)

    def get(name: str) -> object:
        return present.get(name, _MISSING)

    return DevIdpConfig(
        issuer=_optional_string(get("issuer"), "config.issuer"),
        hostname=_optional_string(get("hostname"), "config.hostname") or defaults.hostname,
        port=defaults.port if "port" not in present else _integer(get("port"), "config.port", 0),
        consent=(
            defaults.consent
            if "consent" not in present
            else _parse_consent(get("consent"), "config.consent")
        ),
        require_pkce=(
            defaults.require_pkce
            if "requirePKCE" not in present
            else _boolean(get("requirePKCE"), "config.requirePKCE")
        ),
        scopes_supported=(
            defaults.scopes_supported
            if "scopesSupported" not in present
            else _string_array(get("scopesSupported"), "config.scopesSupported")
        ),
        access_token_lifetime=(
            defaults.access_token_lifetime
            if "accessTokenLifetime" not in present
            else _integer(get("accessTokenLifetime"), "config.accessTokenLifetime", 1)
        ),
        grants=(
            defaults.grants
            if "grants" not in present
            else _parse_grants(get("grants"), "config.grants")
        ),
        signing_key=(
            None
            if "signingKey" not in present
            else _parse_signing_key(get("signingKey"), "config.signingKey")
        ),
        signing_algorithms=(
            None
            if "signingAlgorithms" not in present
            else _parse_signing_algorithms(get("signingAlgorithms"), "config.signingAlgorithms")
        ),
        users=users,
        clients=clients,
        cors_origins=(
            ()
            if "corsOrigins" not in present
            else _parse_cors_origins(get("corsOrigins"), "config.corsOrigins")
        ),
    )


def load_dev_idp_config(path: str) -> DevIdpConfig:
    """Read and check a config file.

    Raises:
        ConfigError: When the file is unreadable, is not JSON, or fails
            :func:`parse_dev_idp_config`; every message names the file.

    """
    try:
        with open(path, "rb") as file:
            raw = file.read()
    except OSError as error:
        raise ConfigError(f"cannot read config {path}: {error.strerror or error}") from None
    try:
        parsed = _json.loads(raw.decode("utf-8"))
    except ValueError as error:
        raise ConfigError(f"{path} is not valid JSON: {error}") from None
    try:
        return parse_dev_idp_config(parsed)
    except ConfigError as error:
        raise ConfigError(f"{path}: {error}") from None
