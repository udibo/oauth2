"""Checks the client makes on what it sends and what it receives."""

from __future__ import annotations

import ipaddress
import re
from typing import TYPE_CHECKING, Final, Literal

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import decode_base64url
from udibo.oauth2.errors import InvalidRequestError, OAuth2Error
from udibo.oauth2.transport import is_public_address

from ._http import upstream

if TYPE_CHECKING:
    from collections.abc import Sequence

# Authorize parameters ------------------------------------------------------

CLIENT_OWNED_AUTHORIZE_PARAMS: Final = (
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "scope",
    "nonce",
    "request",
    "request_uri",
)
_CLIENT_OWNED: Final = frozenset(CLIENT_OWNED_AUTHORIZE_PARAMS)
_PARAM_NAME: Final = re.compile("[A-Za-z0-9_-]+")


def authorize_param_name_refusal(name: str) -> Literal["malformed", "owned"] | None:
    """Why ``name`` may not be an application-supplied authorize parameter, if it may not."""
    if _PARAM_NAME.fullmatch(name) is None:
        return "malformed"
    if name.lower() in _CLIENT_OWNED:
        return "owned"
    return None


def is_client_owned_authorize_param(name: str) -> bool:
    """Whether the client mints or derives the authorize parameter ``name``."""
    return name.lower() in _CLIENT_OWNED


# Authorization response issuer (RFC 9207) ---------------------------------

DUPLICATE_ISS_PROBLEM: Final = "the authorization response carries more than one `iss` (RFC 9207)"


def authorization_response_issuer_problem(
    received: Sequence[str], accepted: Sequence[str], *, required: bool
) -> str | None:
    """Describe what is wrong with an authorization response's ``iss``, if anything."""
    if len(received) > 1:
        return DUPLICATE_ISS_PROBLEM
    if not received:
        if not required:
            return None
        return (
            "the authorization response is missing `iss`, which the issuer advertises with "
            "`authorization_response_iss_parameter_supported` (RFC 9207 §2.4)"
        )
    if received[0] in accepted:
        return None
    return (
        "the authorization response `iss` does not match the issuer the request was sent to "
        "(RFC 9207 §2.4)"
    )


_ISSUER_REFUSAL: Final = "_udibo_oauth2_issuer_refusal"


def issuer_refusal(problem: str) -> OAuth2Error:
    """The upstream ``invalid_request`` for an authorization response's ``iss`` problem."""
    error = upstream(InvalidRequestError(problem))
    error.__dict__[_ISSUER_REFUSAL] = True
    return error


def is_issuer_refusal(error: BaseException) -> bool:
    """Whether ``error`` refused an authorization response's ``iss``."""
    return isinstance(error, OAuth2Error) and error.__dict__.get(_ISSUER_REFUSAL) is True


# ID token claims (OpenID Connect Core 1.0 section 3.1.3.7) -----------------


def decode_jwt_payload(token: object) -> dict[str, object] | None:
    """Return a compact JWT's payload object without verifying it, or ``None``."""
    if not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = _json.loads(
            decode_base64url(parts[1]).removeprefix(b"\xef\xbb\xbf").decode("utf-8")
        )
    except (ValueError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None  # pyright: ignore[reportUnknownVariableType]


# Private network hosts -----------------------------------------------------


def is_private_network_host(hostname: str) -> bool:
    """Whether a URL's host names a loopback, private or otherwise non-public place."""
    host = hostname.lower().removesuffix(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    if host.startswith("[") and host.endswith("]"):
        try:
            return not is_public_address(ipaddress.IPv6Address(host[1:-1]))
        except ValueError:
            return True
    try:
        return not is_public_address(ipaddress.IPv4Address(host))
    except ValueError:
        return False
