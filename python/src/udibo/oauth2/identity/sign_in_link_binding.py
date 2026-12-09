"""Tie a sign-in link to the browser that asked for it.

The browser that requests a link keeps a random nonce (in a cookie); the link
carries its SHA-256 as the ``binding`` parameter. Consuming the link checks
the two match, so a link forwarded to, or intercepted by, another browser does
not sign that browser in.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Final

from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2.crypto import random_token, timing_safe_equal_string
from udibo.oauth2.secret import Secret

__all__ = [
    "SIGN_IN_LINK_BINDING_PARAM",
    "SignInLinkBinding",
    "create_sign_in_link_binding",
    "verify_sign_in_link_binding",
]

SIGN_IN_LINK_BINDING_PARAM: Final = "binding"
"""The query parameter a sign-in link carries its binding in."""

_NONCE: Final = re.compile(r"[A-Za-z0-9_-]{43}")


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInLinkBinding:
    """A browser's nonce and the binding a link carries.

    Attributes:
        nonce: Keep in the browser (an HttpOnly cookie); never put it in the link.
        binding: Put in the link as the ``binding`` parameter.

    """

    nonce: Secret
    binding: str


def _nonce_text(value: object) -> str | None:
    text = value.expose() if isinstance(value, Secret) else value
    return text if isinstance(text, str) and _NONCE.fullmatch(text) else None


def _binding_of(nonce: str) -> str:
    return encode_base64url(hashlib.sha256(nonce.encode("ascii")).digest())


def create_sign_in_link_binding(nonce: str | Secret | None = None) -> SignInLinkBinding:
    """Return the binding for the nonce a browser holds, minting a nonce when it holds none.

    A held nonce that is not 43 base64url characters is replaced.
    """
    kept = _nonce_text(nonce) or random_token(32)
    return SignInLinkBinding(nonce=Secret(kept), binding=_binding_of(kept))


def verify_sign_in_link_binding(nonce: str | Secret | None, binding: str | None) -> bool:
    """Whether ``binding`` is the hash of the well-formed ``nonce``, compared in constant time."""
    text = _nonce_text(nonce)
    if text is None or not isinstance(binding, str):
        return False
    return timing_safe_equal_string(binding, _binding_of(text))
