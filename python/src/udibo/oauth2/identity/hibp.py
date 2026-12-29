"""A password validator that refuses passwords seen in data breaches (Have I Been Pwned).

It sends only the first five hex characters of the password's SHA-1 to the
Pwned Passwords range API (k-anonymity) with ``Add-Padding``, and compares the
rest of the hash locally.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Final

from udibo.oauth2._crypto.encoding import encode_hex
from udibo.oauth2._crypto.password import js_number
from udibo.oauth2._duration import check_timeout
from udibo.oauth2.http import Request
from udibo.oauth2.identity.events import (
    IdentityEventHook,
    PasswordPolicyCheckUnavailableEvent,
    dispatch_identity_event,
)
from udibo.oauth2.server._fetch import check_max_bytes
from udibo.oauth2.text import trim_text, utf8_decode, utf8_encode
from udibo.oauth2.transport import (
    AiohttpTransport,
    HttpLimits,
    HttpTransport,
    ResponseTooLargeError,
    TransportTimeoutError,
)

__all__ = ["DEFAULT_PWNED_PASSWORDS_URL", "breached_password_validator"]

_LOGGER = logging.getLogger("udibo.oauth2.identity")

DEFAULT_PWNED_PASSWORDS_URL: Final = "https://api.pwnedpasswords.com/range/"
"""The Pwned Passwords range API; the five-character hash prefix is appended."""

_DEFAULT_MAX_RESPONSE_BYTES: Final = 1024 * 1024
_VALIDATOR_NAME: Final = "breached_password"
_BREACHED_MESSAGE: Final = "This password has appeared in a data breach; choose a different one."
_UNAVAILABLE_MESSAGE: Final = "The password couldn't be checked against known breaches; try again."


class _RangeUnavailableError(Exception):
    pass


def _sha1_hex(password: str) -> str:
    return encode_hex(hashlib.sha1(utf8_encode(password)).digest()).upper()  # noqa: S324 - the range API's key


def breached_password_validator(
    *,
    threshold: int = 1,
    fail_open: bool = True,
    timeout: timedelta = timedelta(seconds=3),
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    transport: HttpTransport | None = None,
    base_url: str = DEFAULT_PWNED_PASSWORDS_URL,
    on_event: IdentityEventHook | None = None,
) -> Callable[[str], Awaitable[str | None]]:
    """Return a :data:`~udibo.oauth2.identity.password_policy.PasswordValidator` checking breaches.

    Args:
        threshold: The breach count at which a password is refused.
        fail_open: Accept the password when the range API cannot be reached
            or answers badly; refuse it with a "try again" issue otherwise.
        timeout: How long one lookup may take, body included.
        max_response_bytes: The largest range response read.
        transport: Sends the request; a fresh :class:`AiohttpTransport` per
            lookup when ``None``.
        base_url: The range API, ending in ``/``.
        on_event: Receives ``password_policy.check_unavailable`` when a lookup
            fails; without it the failure is logged as a warning.

    Raises:
        TypeError: When ``timeout`` is not a ``timedelta``.
        ValueError: When ``timeout`` is not positive or ``max_response_bytes``
            is not a positive integer.

    """
    seconds = check_timeout(timeout, "timeout")
    limit = check_max_bytes(max_response_bytes, "max_response_bytes")

    async def lookup(prefix: str) -> str:
        request = Request(
            method="GET", url=f"{base_url}{prefix}", headers=(("add-padding", "true"),)
        )
        owned: AiohttpTransport | None = None
        sender: HttpTransport
        if transport is None:
            owned = sender = AiohttpTransport()
        else:
            sender = transport
        try:
            async with asyncio.timeout(seconds):
                response = await sender.send(
                    request,
                    HttpLimits(timeout=timedelta(seconds=seconds), max_response_bytes=limit),
                )
        except ResponseTooLargeError as error:
            raise _RangeUnavailableError(f"range API response exceeded {limit} bytes") from error
        except TimeoutError as error:
            raise TransportTimeoutError("range API request timed out") from error
        finally:
            if owned is not None:
                await owned.aclose()
        if not response.ok:
            raise _RangeUnavailableError(f"range API responded {response.status}")
        if len(response.body) > limit:
            raise _RangeUnavailableError(f"range API response exceeded {limit} bytes")
        return utf8_decode(response.body)

    async def validate(password: str) -> str | None:
        try:
            digest = _sha1_hex(password)
            suffix = digest[5:]
            for line in (await lookup(digest[:5])).split("\n"):
                parts = trim_text(line).split(":")
                count = js_number(parts[1]) if len(parts) > 1 else float("nan")
                if parts[0] == suffix and count >= threshold:
                    return _BREACHED_MESSAGE
        except Exception as error:  # noqa: BLE001 - an outage is decided by fail_open
            if on_event is not None:
                await dispatch_identity_event(
                    on_event,
                    "breached_password_validator",
                    PasswordPolicyCheckUnavailableEvent(
                        validator=_VALIDATOR_NAME, failed_open=fail_open, error=str(error)
                    ),
                )
            else:
                _LOGGER.warning("breached-password check failed: %s", error)
            return None if fail_open else _UNAVAILABLE_MESSAGE
        return None

    return validate
