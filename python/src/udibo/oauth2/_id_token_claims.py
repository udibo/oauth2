"""The ID token claim rules every consumer applies after the signature verifies. Not public API.

:class:`DirectClient <udibo.oauth2.client.DirectClient>`, the BFF and the
external sign-in connectors share them.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, cast

from udibo.oauth2._id_token_keys import quote_value
from udibo.oauth2.clock import epoch_seconds, is_jwt_expired
from udibo.oauth2.crypto import timing_safe_equal_string
from udibo.oauth2.presence import ABSENT


@dataclass(frozen=True, slots=True)
class IdTokenClaimsProblem:
    """Why an ID token's claims were refused."""

    code: Literal["invalid", "nonce_mismatch"]
    message: str


@dataclass(frozen=True, slots=True)
class OriginalClaims:
    """The ``iss`` and ``sub`` of the ID token a refreshed one replaces; ``ABSENT`` if missing."""

    iss: object
    sub: object


def _seconds_text(seconds: float) -> str:
    return str(int(seconds)) if float(seconds).is_integer() else str(seconds)


def _same(left: object, right: object) -> bool:
    """JavaScript ``===`` on JSON values: objects and arrays are never equal."""
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        return False
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    return left == right


def id_token_claims_problem(  # noqa: PLR0911 - one refusal per rule, in order
    claims: Mapping[str, object],
    *,
    issuers: Sequence[str],
    client_id: str,
    leeway_seconds: float,
    now: datetime,
    expected_nonce: str | None = None,
    azp: Literal["conditional", "ignore"] = "conditional",
    original: OriginalClaims | None = None,
) -> IdTokenClaimsProblem | None:
    """Apply OpenID Connect Core 1.0 section 3.1.3.7 in order; return the first problem.

    ``iss``, ``aud``, ``azp`` (when ``aud`` has several values or ``azp`` is
    present), ``exp`` (required), ``iat`` (required) and ``nbf``, neither
    further ahead than the tolerance, then ``nonce`` when one was sent, then
    for a refreshed token the original ``iss`` and ``sub`` (section 12.2).
    ``acr`` and ``auth_time`` are not checked.
    """
    iss = claims.get("iss", ABSENT)
    if not any(isinstance(iss, str) and iss == issuer for issuer in issuers):
        return IdTokenClaimsProblem(
            "invalid",
            f'id_token "iss" is "{quote_value(iss)}" but the expected issuer is "{issuers[0]}" '
            "— the token was issued by a different provider, or the configured issuer points "
            "at a proxy or the wrong tenant.",
        )
    aud: object = claims.get("aud", ABSENT)
    audiences = cast("list[object]", aud) if isinstance(aud, list) else None
    shown_aud = quote_value(claims.get("aud", ABSENT))
    if not (
        (isinstance(aud, str) and aud == client_id)
        or (audiences is not None and any(_same(entry, client_id) for entry in audiences))
    ):
        return IdTokenClaimsProblem(
            "invalid",
            f'id_token "aud" ({shown_aud}) does not include client_id "{client_id}" — '
            "the token was issued to a different client registration.",
        )
    audience_count = len(audiences) if audiences is not None else 1
    authorized_party = claims.get("azp", ABSENT)
    if (
        azp == "conditional"
        and (audience_count > 1 or authorized_party is not ABSENT)
        and not (isinstance(authorized_party, str) and authorized_party == client_id)
    ):
        return IdTokenClaimsProblem(
            "invalid",
            f'id_token "azp" ({quote_value(authorized_party)}) is not this client_id '
            f'"{client_id}" — the token\'s authorized party is a different client (OpenID '
            "Connect Core §3.1.3.7).",
        )
    exp = claims.get("exp", ABSENT)
    if is_jwt_expired(exp, now, skew_seconds=leeway_seconds):
        return IdTokenClaimsProblem(
            "invalid",
            f'id_token is expired or has no "exp" claim (exp={quote_value(exp)}) — reject per '
            "OpenID Connect Core §3.1.3.7. Ask the user to start again.",
        )
    if "iat" not in claims:
        return IdTokenClaimsProblem(
            "invalid", 'id_token has no "iat" claim, which OpenID Connect Core §2 requires.'
        )
    now_seconds = epoch_seconds(now)
    for name in ("iat", "nbf"):
        value = claims.get(name, ABSENT)
        if value is not ABSENT and not (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and value <= now_seconds + leeway_seconds
        ):
            return IdTokenClaimsProblem(
                "invalid",
                f'id_token "{name}" ({quote_value(value)}) is not a time at or before now plus '
                f"{_seconds_text(leeway_seconds)}s of clock tolerance — the provider's clock is "
                "wrong, or the token is not valid yet.",
            )
    nonce = claims.get("nonce", ABSENT)
    if expected_nonce is not None and not (
        isinstance(nonce, str) and timing_safe_equal_string(nonce, expected_nonce)
    ):
        return IdTokenClaimsProblem(
            "nonce_mismatch",
            'id_token "nonce" does not match this sign-in attempt — possible token replay or a '
            "mixed-up callback. Ask the user to start again.",
        )
    if original is not None and not (
        _same(iss, original.iss) and _same(claims.get("sub", ABSENT), original.sub)
    ):
        return IdTokenClaimsProblem(
            "invalid",
            'a refreshed id_token must keep the original "iss" and "sub" (OpenID Connect Core '
            "§12.2).",
        )
    return None
