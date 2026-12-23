"""Test helpers for applications behind a :class:`~udibo.oauth2.bff.Bff`.

They put a session straight into the BFF's session store, so a test can call
a protected route without driving the sign-in, and age or read it afterwards.
Each answers or takes the session cookie as a ``name=value`` ``Cookie`` header.
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Literal

from udibo.oauth2.bff.bff import Bff
from udibo.oauth2.bff.session_store import SessionData
from udibo.oauth2.client.base import UserInfoClaims
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.models import ClientT, Token, UserT
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret
from udibo.oauth2.server.services import TokenStore

__all__ = [
    "create_authenticated_test_session",
    "create_test_session",
    "force_token_expiry",
    "read_test_session",
]

_DEFAULT_LIFETIME = timedelta(hours=1)


async def create_test_session(
    bff: Bff,
    *,
    access_token: str | Secret | None = None,
    access_token_expires_at: datetime | None = None,
    token_type: Literal["Bearer", "DPoP"] = "Bearer",  # noqa: S107 - a token type
    scope: str | None = None,
    id_token: str | Secret | None = None,
    refresh_token: str | Secret | None = None,
    user: UserInfoClaims | None = None,
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
) -> str:
    """Store a session and return its ``Cookie`` header.

    Args:
        bff: The BFF whose session store and cookie name are used.
        access_token: Defaults to a random one.
        access_token_expires_at: Defaults to an hour from the BFF's clock.
        token_type: The token type the bundle records.
        scope: The scope the bundle records.
        id_token: The ID token, if any.
        refresh_token: The refresh token, if any.
        user: The user claims the session route answers.
        created_at: Defaults to now.
        updated_at: Defaults to now.

    """
    now = bff.clock.now()
    data = SessionData(
        tokens=TokenBundle(
            access_token=Secret.of(access_token or str(uuid.uuid4())),
            token_type=token_type,
            access_token_expires_at=access_token_expires_at or now + _DEFAULT_LIFETIME,
            scope=scope,
            id_token=None if id_token is None else Secret.of(id_token),
        ),
        refresh_token=None if refresh_token is None else Secret.of(refresh_token),
        user=user,
        created_at=created_at or now,
        updated_at=updated_at or now,
    )
    return f"{bff.cookie_name}={await bff.session_store.create(data)}"


async def create_authenticated_test_session(
    bff: Bff,
    *,
    token_service: TokenStore[ClientT, UserT],
    client: ClientT,
    user: UserT | None = None,
    scope: Scope | None = None,
    access_token_lifetime: timedelta = _DEFAULT_LIFETIME,
    claims: UserInfoClaims | None = None,
) -> str:
    """Mint an access token in ``token_service`` and store a session holding it.

    Pass the token service the BFF's ``resource_server`` reads, so
    :meth:`Bff.protect <udibo.oauth2.bff.Bff.protect>` accepts the session.

    Args:
        bff: The BFF whose session store and cookie name are used.
        token_service: Where the access token is saved.
        client: The client the token is issued to.
        user: The user it is issued for.
        scope: The scope it grants.
        access_token_lifetime: How long it lasts.
        claims: The user claims the session route answers.

    """
    access_token = str(uuid.uuid4())
    expires_at = bff.clock.now() + access_token_lifetime
    await token_service.save(
        Token(
            access_token=Secret(access_token),
            access_token_expires_at=expires_at,
            client=client,
            user=user,
            scope=scope,
        )
    )
    return await create_test_session(
        bff, access_token=access_token, access_token_expires_at=expires_at, user=claims
    )


async def force_token_expiry(
    bff: Bff, cookie_header: str, *, expired_at: datetime | None = None
) -> str:
    """Age the session's access token so the next request refreshes it.

    Returns the ``Cookie`` header to send next: the same one for a stateful
    store, a new one for :class:`~udibo.oauth2.bff.EncryptedCookieSessionStore`.

    Args:
        bff: The BFF the session belongs to.
        cookie_header: The session's ``Cookie`` header, or its bare value
            when that holds no ``=``.
        expired_at: The expiry to set; defaults to one second ago.

    Raises:
        LookupError: When the cookie names no session.

    """
    value = _cookie_value(cookie_header, bff.cookie_name)
    data = await bff.session_store.read(value)
    if data is None:
        raise LookupError("force_token_expiry: no session found for the cookie")
    now = bff.clock.now()
    aged = replace(
        data,
        tokens=replace(
            data.tokens, access_token_expires_at=expired_at or now - timedelta(seconds=1)
        ),
        updated_at=now,
    )
    return f"{bff.cookie_name}={await bff.session_store.update(value, aged)}"


async def read_test_session(bff: Bff, cookie_header: str) -> SessionData | None:
    """Return the session a ``Cookie`` header names, or ``None``.

    A bare cookie value with no ``=`` is read as that value.
    """
    return await bff.session_store.read(_cookie_value(cookie_header, bff.cookie_name))


def _cookie_value(header: str, name: str) -> str:
    if "=" not in header:
        return header
    for cookie in header.split(";"):
        key, sep, value = cookie.strip().partition("=")
        if sep and key.strip() == name:
            return value.strip()
    raise LookupError(f"cookie {name!r} not found in the Cookie header")
