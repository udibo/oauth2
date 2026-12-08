"""Routing each access token to the JWT reader or to introspection by its shape."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Generic, cast

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import decode_base64url
from udibo.oauth2.models import ClientT, Token, UserT
from udibo.oauth2.server.jwks_token_reader import normalize_type
from udibo.oauth2.server.services import TokenReader
from udibo.oauth2.text import utf8_decode

__all__ = ["CombinedTokenReader"]


def _header_type_of(encoded_header: str) -> str | None:
    try:
        header = _json.loads(utf8_decode(decode_base64url(encoded_header)))
    except ValueError:
        return None
    if not isinstance(header, dict):
        return None
    typ = cast("dict[str, object]", header).get("typ")
    return typ if isinstance(typ, str) else None


class CombinedTokenReader(Generic[ClientT, UserT]):
    """A :class:`~udibo.oauth2.server.TokenReader` for servers that issue JWT and opaque tokens.

    A token shaped as a compact JWS whose header ``typ`` is one of
    ``jwt_types`` goes to ``jwt``; anything else, an ID token included, goes
    to ``introspection``. Routing only picks the reader: each still verifies
    the token in full, and a JWT the JWT reader refuses is not retried by
    introspection.

    It does not own the two readers: close each one that created its own
    transport.
    """

    __slots__ = ("_introspection", "_jwt", "_jwt_types")

    def __init__(
        self,
        *,
        jwt: TokenReader[ClientT, UserT],
        introspection: TokenReader[ClientT, UserT],
        jwt_types: Sequence[str] = ("at+jwt",),
    ) -> None:
        """Create a reader.

        Raises:
            ValueError: When ``jwt_types`` is empty, which would send every
                JWT to introspection.

        """
        if isinstance(jwt_types, str):
            raise TypeError("jwt_types must be a sequence of typ values, not one string")
        if not jwt_types:
            raise ValueError("jwt_types must name at least one JWT access token type")
        self._jwt = jwt
        self._introspection = introspection
        self._jwt_types = frozenset(normalize_type(value) for value in jwt_types)

    async def get_token(self, access_token: str, /) -> Token[ClientT, UserT] | None:
        """Return the token from the reader its shape routes it to."""
        reader = self._jwt if self._is_jwt_access_token(access_token) else self._introspection
        return await reader.get_token(access_token)

    def _is_jwt_access_token(self, access_token: str) -> bool:
        parts = access_token.split(".")
        if len(parts) != 3:
            return False
        typ = _header_type_of(parts[0])
        return typ is not None and normalize_type(typ) in self._jwt_types
