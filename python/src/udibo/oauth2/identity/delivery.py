"""How the identity service hands email links and codes to the application to send.

The service never sends mail or SMS itself: it calls the matching hook in
:class:`DeliveryHooks` with the recipient, the credential (as a
:class:`~udibo.oauth2.Secret`), a subject and when the credential expires. The
``build_*_url`` helpers make the link an email carries.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import TypeAlias

from ada_url import URLSearchParams

from udibo.oauth2._url import parse_url
from udibo.oauth2.secret import Secret

__all__ = [
    "CodeDeliveryHook",
    "CodeDeliveryMessage",
    "DeliveryHook",
    "DeliveryHooks",
    "DeliveryMessage",
    "build_reset_url",
    "build_sign_in_url",
    "build_token_url",
    "build_unlock_url",
    "build_verification_url",
]


@dataclass(frozen=True, slots=True, kw_only=True)
class DeliveryMessage:
    """A link to send.

    Attributes:
        to: The recipient's email address.
        token: The single-use token the link carries.
        subject: The subject the credential acts on, usually a user id.
        expires_at: When the token stops working.
        url: The link, when the service was configured with a base URL.
        binding: For a sign-in link, the value tying it to the browser that
            asked; the link must carry it as the ``binding`` parameter.

    ``url`` carries the token and ``binding`` ties it to a browser, so the
    ``repr`` leaves both out, as it shows ``token`` only as ``[REDACTED]``.

    """

    to: str
    token: Secret
    subject: str
    expires_at: datetime
    url: str | None = field(default=None, repr=False)
    binding: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class CodeDeliveryMessage:
    """A one-time code to send.

    Attributes:
        to: The recipient's email address.
        code: The code.
        subject: The subject the credential acts on, usually a user id.
        expires_at: When the code stops working.

    """

    to: str
    code: Secret
    subject: str
    expires_at: datetime


DeliveryHook: TypeAlias = Callable[[DeliveryMessage], Awaitable[None] | None]
"""Sends a link: plain or coroutine function."""

CodeDeliveryHook: TypeAlias = Callable[[CodeDeliveryMessage], Awaitable[None] | None]
"""Sends a code: plain or coroutine function."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DeliveryHooks:
    """The application's senders; a flow whose hook is ``None`` is not offered.

    Attributes:
        send_email_verification: Sends an email verification link.
        send_password_reset: Sends a password reset link.
        send_account_unlock: Sends an account unlock link.
        send_sign_in_link: Sends a passwordless sign-in link.
        send_sign_in_code: Sends a passwordless sign-in code.

    """

    send_email_verification: DeliveryHook | None = None
    send_password_reset: DeliveryHook | None = None
    send_account_unlock: DeliveryHook | None = None
    send_sign_in_link: DeliveryHook | None = None
    send_sign_in_code: CodeDeliveryHook | None = None

    def __post_init__(self) -> None:
        """Check each hook is callable.

        Raises:
            TypeError: When a hook is set to something that is not a function.

        """
        for name in (
            "send_email_verification",
            "send_password_reset",
            "send_account_unlock",
            "send_sign_in_link",
            "send_sign_in_code",
        ):
            hook = getattr(self, name)
            if hook is not None and not callable(hook):
                raise TypeError(f"{name} must be a function")


def build_token_url(base: str, path: str, token: str | Secret, *, param: str = "token") -> str:
    """Resolve ``path`` against ``base`` and set ``param`` to ``token`` in its query.

    Raises:
        ValueError: When ``base`` and ``path`` do not make a URL.

    """
    url = parse_url(path, base)
    if url is None:
        raise ValueError(f"{path!r} against {base!r} is not a URL")
    params = URLSearchParams(url.search)
    params.set(param, Secret.of(token).expose())
    url.search = str(params)
    return url.href


def build_verification_url(base: str, token: str | Secret, path: str = "/verify-email") -> str:
    """Build an email verification link (``/verify-email?token=...`` by default)."""
    return build_token_url(base, path, token)


def build_reset_url(base: str, token: str | Secret, path: str = "/reset-password") -> str:
    """Build a password reset link (``/reset-password?token=...`` by default)."""
    return build_token_url(base, path, token)


def build_sign_in_url(base: str, token: str | Secret, path: str = "/signin-link") -> str:
    """Build a sign-in link (``/signin-link?token=...`` by default)."""
    return build_token_url(base, path, token)


def build_unlock_url(base: str, token: str | Secret, path: str = "/unlock-account") -> str:
    """Build an account unlock link (``/unlock-account?token=...`` by default)."""
    return build_token_url(base, path, token)
