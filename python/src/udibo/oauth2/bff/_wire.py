"""The JSON the BFF seals into its cookies, as every language seals it.

Members are camelCase and times are epoch milliseconds, so a cookie sealed
by the TypeScript or Rust package opens here and the other way round.
Readers answer ``None`` for any member of the wrong type and ignore members
they do not know.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, Literal, cast

from udibo.oauth2.client.storage import AuthRequestRecord, TokenBundle
from udibo.oauth2.clock import epoch_milliseconds
from udibo.oauth2.presence import ABSENT, RecordedMaxAge
from udibo.oauth2.secret import Secret

if TYPE_CHECKING:
    from udibo.oauth2.bff.session_store import SessionData

_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_SAFE_INTEGER: Final = 2**53 - 1


class _Invalid(Exception):  # noqa: N818 - control flow inside this module
    pass


def epoch_ms(moment: datetime) -> int:
    """Return ``moment`` as whole epoch milliseconds."""
    return epoch_milliseconds(moment)


def _whole(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise _Invalid
    if isinstance(value, float):
        if not value.is_integer():
            raise _Invalid
        value = int(value)
    if abs(value) > _MAX_SAFE_INTEGER:
        raise _Invalid
    return value


def from_epoch_ms(value: object) -> datetime:
    """Read epoch milliseconds: a whole number within 2^53."""
    try:
        return _EPOCH + timedelta(milliseconds=_whole(value))
    except OverflowError:
        raise _Invalid from None


def parse_epoch_ms(value: object) -> datetime | None:
    """Read epoch milliseconds, or ``None`` when ``value`` is not a whole number within 2^53."""
    try:
        return from_epoch_ms(value)
    except _Invalid:
        return None


def _object(value: object) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise _Invalid
    return cast("Mapping[str, object]", value)


def _optional_text(data: Mapping[str, object], key: str) -> str | None:
    value = data.get(key)
    if value is None or isinstance(value, str):
        return value
    raise _Invalid


def _required_text(data: Mapping[str, object], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise _Invalid
    return value


def _secret(value: str) -> Secret:
    try:
        return Secret(value)
    except (TypeError, ValueError):
        raise _Invalid from None


def _token_type(value: object) -> Literal["Bearer", "DPoP"]:
    if value == "Bearer":
        return "Bearer"
    if value == "DPoP":
        return "DPoP"
    raise _Invalid


def _user(value: object) -> dict[str, Any] | None:
    if value is not None and not isinstance(value, dict):
        raise _Invalid
    return cast("dict[str, Any] | None", value)


def _max_age(data: Mapping[str, object]) -> RecordedMaxAge:
    if "maxAge" not in data:
        return ABSENT
    raw = data["maxAge"]
    if raw is None:
        return None
    seconds = _whole(raw)
    if seconds < 0:
        raise _Invalid
    return seconds


def _forwarded(value: object) -> bool:
    if value is not None and not isinstance(value, bool):
        raise _Invalid
    return value is not False


def session_to_json(data: SessionData) -> dict[str, object]:
    """Return ``data`` as the sealed session JSON."""
    tokens: dict[str, object] = {"accessToken": data.tokens.access_token.expose()}
    if data.tokens.access_token_expires_at is not None:
        tokens["accessTokenExpiresAt"] = epoch_ms(data.tokens.access_token_expires_at)
    if data.tokens.scope is not None:
        tokens["scope"] = data.tokens.scope
    tokens["tokenType"] = data.tokens.token_type
    if data.tokens.id_token is not None:
        tokens["idToken"] = data.tokens.id_token.expose()
    session: dict[str, object] = {"tokens": tokens}
    if data.refresh_token is not None:
        session["refreshToken"] = data.refresh_token.expose()
    if data.user is not None:
        session["user"] = data.user
    if data.sid is not None:
        session["sid"] = data.sid.expose()
    if data.sub is not None:
        session["sub"] = data.sub
    if data.iss is not None:
        session["iss"] = data.iss
    session["createdAt"] = epoch_ms(data.created_at)
    session["updatedAt"] = epoch_ms(data.updated_at)
    return session


def session_from_json(value: object) -> SessionData | None:
    """Read the sealed session JSON, or ``None`` when it is not that shape."""
    from udibo.oauth2.bff.session_store import SessionData  # noqa: PLC0415 - import cycle

    try:
        session = _object(value)
        tokens = _object(session.get("tokens"))
        expires = tokens.get("accessTokenExpiresAt")
        token_type = _token_type(tokens.get("tokenType"))
        id_token = _optional_text(tokens, "idToken")
        bundle = TokenBundle(
            access_token=_secret(_required_text(tokens, "accessToken")),
            token_type=token_type,
            access_token_expires_at=None if expires is None else from_epoch_ms(expires),
            scope=_optional_text(tokens, "scope"),
            id_token=None if id_token is None else _secret(id_token),
        )
        user = _user(session.get("user"))
        refresh_token = _optional_text(session, "refreshToken")
        sid = _optional_text(session, "sid")
        return SessionData(
            tokens=bundle,
            refresh_token=None if refresh_token is None else _secret(refresh_token),
            user=user,
            sid=None if sid is None else _secret(sid),
            sub=_optional_text(session, "sub"),
            iss=_optional_text(session, "iss"),
            created_at=from_epoch_ms(session.get("createdAt")),
            updated_at=from_epoch_ms(session.get("updatedAt")),
        )
    except _Invalid:
        return None


def record_to_json(record: AuthRequestRecord) -> dict[str, object]:
    """Return ``record`` as the sealed pending sign-in JSON."""
    data: dict[str, object] = {"codeVerifier": record.code_verifier.expose()}
    if record.return_to is not None:
        data["returnTo"] = record.return_to
    if record.scope is not None:
        data["scope"] = record.scope
    if record.max_age is not ABSENT:
        data["maxAge"] = record.max_age
    data["scopeForwarded"] = record.scope_forwarded
    if record.replaces_session is not None:
        data["replacesSession"] = record.replaces_session.expose()
    data["createdAt"] = epoch_ms(record.created_at)
    return data


def record_from_json(value: object) -> AuthRequestRecord | None:
    """Read the sealed pending sign-in JSON, or ``None`` when it is not that shape."""
    try:
        data = _object(value)
        max_age = _max_age(data)
        forwarded = _forwarded(data.get("scopeForwarded"))
        replaces = _optional_text(data, "replacesSession")
        return AuthRequestRecord(
            code_verifier=_secret(_required_text(data, "codeVerifier")),
            created_at=from_epoch_ms(data.get("createdAt")),
            return_to=_optional_text(data, "returnTo"),
            scope=_optional_text(data, "scope"),
            max_age=max_age,
            scope_forwarded=forwarded,
            replaces_session=None if replaces is None else _secret(replaces),
        )
    except _Invalid:
        return None
