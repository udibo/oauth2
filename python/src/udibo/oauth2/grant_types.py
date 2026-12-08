"""OAuth 2.0 grant types (RFC 6749 sections 4.5 and A.10; root ``PORTING.md`` rule 11).

>>> from udibo.oauth2 import GrantType
>>> GrantType.parse("refresh_token")
<GrantType.REFRESH_TOKEN: 'refresh_token'>
>>> GrantType.parse("urn:ietf:params:oauth:grant-type:jwt-bearer")
'urn:ietf:params:oauth:grant-type:jwt-bearer'
>>> GrantType.parse("client credentials") is None
True
"""

from __future__ import annotations

import enum
import re
from typing import Final

__all__ = ["BUILT_IN_GRANT_TYPES", "GrantType", "is_grant_type"]

_GRANT_TYPE: Final = re.compile(r"[\x21-\x7e]+")


def is_grant_type(value: object) -> bool:
    """Whether ``value`` is grant type syntax: a non-empty string of visible ASCII."""
    return isinstance(value, str) and _GRANT_TYPE.fullmatch(value) is not None


class GrantType(enum.StrEnum):
    """The grant types the library names. Any other valid value is an extension grant type."""

    AUTHORIZATION_CODE = "authorization_code"
    DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
    REFRESH_TOKEN = "refresh_token"
    CLIENT_CREDENTIALS = "client_credentials"
    PASSWORD = "password"
    TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"

    @classmethod
    def parse(cls, value: str) -> GrantType | str | None:
        """Parse a ``grant_type`` value.

        A known grant type always becomes its named member, compared by exact
        string; any other valid value is returned as the extension grant type
        it names, spelled exactly; invalid syntax returns ``None``.
        """
        if not is_grant_type(value):
            return None
        try:
            return cls(value)
        except ValueError:
            return value


BUILT_IN_GRANT_TYPES: Final[tuple[GrantType, ...]] = (
    GrantType.AUTHORIZATION_CODE,
    GrantType.DEVICE_CODE,
    GrantType.REFRESH_TOKEN,
    GrantType.CLIENT_CREDENTIALS,
    GrantType.PASSWORD,
    GrantType.TOKEN_EXCHANGE,
)
"""The built-in grant types in the order ``grant_types_supported`` lists them."""
