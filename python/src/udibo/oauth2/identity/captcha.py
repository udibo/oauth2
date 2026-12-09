"""The CAPTCHA hook: an application's provider decides whether a challenge was solved."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Literal, Protocol

__all__ = [
    "CaptchaOutcome",
    "CaptchaProvider",
    "CaptchaVerifyContext",
    "CaptchaVerifyResult",
    "verify_captcha",
]

_LOGGER = logging.getLogger("udibo.oauth2.identity")


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptchaVerifyContext:
    """What the provider may weigh besides the token.

    Attributes:
        ip: The client's address, when known.
        action: The operation being protected, such as ``"signin"``.

    """

    ip: str | None = None
    action: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptchaVerifyResult:
    """A provider's answer.

    Attributes:
        success: Whether the challenge was solved.
        score: The provider's risk score, for providers that give one.

    """

    success: bool
    score: float | None = None


class CaptchaProvider(Protocol):
    """Verifies a CAPTCHA token with the provider's service."""

    async def verify(
        self, token: str, context: CaptchaVerifyContext | None = None, /
    ) -> CaptchaVerifyResult:
        """Check ``token``; raise when the provider cannot be reached."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptchaOutcome:
    """The decision :func:`verify_captcha` reached.

    Attributes:
        decision: ``"pass"`` to continue, ``"fail"`` to refuse.
        challenged: Whether a provider was asked or a token was required.
        score: The provider's score, when it gave one.
        degraded: Whether the provider failed and ``fail_open`` decided.

    """

    decision: Literal["pass", "fail"]
    challenged: bool
    score: float | None = None
    degraded: bool = False


async def verify_captcha(
    provider: CaptchaProvider | None,
    token: str | None,
    *,
    context: CaptchaVerifyContext | None = None,
    fail_open: bool = True,
) -> CaptchaOutcome:
    """Decide whether a request passes its CAPTCHA.

    No provider passes unchallenged; a missing or empty token fails without
    calling the provider. When the provider raises, ``fail_open`` decides and
    the outcome is marked ``degraded``.
    """
    if provider is None:
        return CaptchaOutcome(decision="pass", challenged=False)
    if not token:
        return CaptchaOutcome(decision="fail", challenged=True)
    try:
        result = await provider.verify(token, context)
    except Exception as error:  # noqa: BLE001 - an outage is decided by fail_open
        _LOGGER.error(  # noqa: TRY400 - the provider's traceback adds nothing
            "captcha provider verify failed (%s): %s",
            "fail-open, allowing" if fail_open else "fail-closed, refusing",
            error,
        )
        return CaptchaOutcome(
            decision="pass" if fail_open else "fail", challenged=True, degraded=True
        )
    return CaptchaOutcome(
        decision="pass" if result.success is True else "fail",
        challenged=True,
        score=result.score,
    )
