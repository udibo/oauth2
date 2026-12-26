"""The Discord connector: the plain OAuth 2.0 connector pinned to Discord's endpoints."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Final

from udibo.oauth2.identity.external.oauth2 import (
    OAuth2ProfileMapping,
    OAuth2TokenResult,
    oauth2_provider,
)
from udibo.oauth2.identity.external.provider import ExternalConnector
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import HttpTransport

__all__ = ["discord_provider"]

_AUTHORIZE_URL: Final = "https://discord.com/api/oauth2/authorize"
_TOKEN_URL: Final = "https://discord.com/api/oauth2/token"
_USER_URL: Final = "https://discord.com/api/users/@me"
_USER_ID: Final = re.compile(r"[0-9]+")
_AVATAR_HASH: Final = re.compile(r"(a_)?[0-9a-f]{1,64}")


def _avatar_url(user: Mapping[str, object]) -> str | None:
    user_id, avatar = user.get("id"), user.get("avatar")
    if (
        isinstance(user_id, str)
        and _USER_ID.fullmatch(user_id)
        and isinstance(avatar, str)
        and _AVATAR_HASH.fullmatch(avatar)
    ):
        extension = "gif" if avatar.startswith("a_") else "png"
        return f"https://cdn.discordapp.com/avatars/{user_id}/{avatar}.{extension}"
    return None


def _map_profile(profile: Mapping[str, object], _tokens: OAuth2TokenResult) -> OAuth2ProfileMapping:
    user_id, email = profile.get("id"), profile.get("email")
    global_name, username = profile.get("global_name"), profile.get("username")
    name = (
        global_name
        if isinstance(global_name, str) and global_name
        else username
        if isinstance(username, str)
        else None
    )
    return OAuth2ProfileMapping(
        subject=user_id if isinstance(user_id, str) else "",
        email=email if isinstance(email, str) else None,
        email_verified=profile.get("verified") is True,
        name=name,
        picture=_avatar_url(profile),
    )


def discord_provider(
    *,
    client_id: str,
    client_secret: str | Secret,
    scopes: Sequence[str] = ("identify", "email"),
    transport: HttpTransport | None = None,
) -> ExternalConnector:
    """Create a Discord connector with id ``"discord"``.

    Discord speaks plain OAuth 2.0, so this is :func:`oauth2_provider` with
    Discord's endpoints. The profile is ``GET /users/@me``: the subject is the
    Discord user id, ``email_verified`` is Discord's ``verified`` flag, and the
    name prefers the global display name over the username. The payload stays
    on :attr:`ExternalProfile.raw`.

    Args:
        client_id: The Discord application's client id (OAuth2 tab).
        client_secret: The matching client secret.
        scopes: The scopes requested by default.
        transport: Sends the connector's requests; a default one when ``None``.

    """
    return oauth2_provider(
        id="discord",
        display_name="Discord",
        issuer="https://discord.com",
        authorization_response_iss_parameter_supported=True,
        uses_pkce=True,
        authorization_endpoint=_AUTHORIZE_URL,
        token_endpoint=_TOKEN_URL,
        user_info_endpoint=_USER_URL,
        client_id=client_id,
        client_secret=client_secret,
        default_scopes=scopes,
        map_profile=_map_profile,
        transport=transport,
    )
