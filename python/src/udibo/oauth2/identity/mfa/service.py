"""The MFA service: TOTP enrollment, second-factor checks and recovery codes over an MfaStore.

It owns the lifecycle rules (pending and active secrets, TOTP replay
refusal, burning recovery codes); the application owns the rows, the routes
and the policy for when a second factor is required.
"""

from __future__ import annotations

import enum
import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import Final, TypeAlias

from udibo.oauth2._crypto.totp import validate_totp_params
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.identity._enforce import enforce_rate_limit
from udibo.oauth2.identity.errors import IdentityError, IdentityErrorCode
from udibo.oauth2.identity.events import (
    IdentityEvent,
    IdentityEventHook,
    MfaDisabledEvent,
    MfaEnrollmentConfirmedEvent,
    MfaRecoveryCodesRegeneratedEvent,
    MfaVerifyFailedEvent,
    MfaVerifyRateLimitedEvent,
    MfaVerifySucceededEvent,
    dispatch_identity_event,
)
from udibo.oauth2.identity.mfa._params import check_algorithm, whole_seconds
from udibo.oauth2.identity.mfa.recovery_codes import (
    DEFAULT_RECOVERY_CODE_COUNT,
    RECOVERY_CODE_LENGTH,
    generate_recovery_codes,
    hash_recovery_code,
    normalize_recovery_code,
)
from udibo.oauth2.identity.mfa.store import MfaStore, MfaTotpRecord
from udibo.oauth2.identity.mfa.totp import (  # pyright: ignore[reportPrivateUsage]
    DEFAULT_TOTP_ALGORITHM,
    DEFAULT_TOTP_DIGITS,
    DEFAULT_TOTP_PERIOD,
    DEFAULT_TOTP_WINDOWS,
    TotpAlgorithm,
    build_otpauth_uri,
    generate_totp_secret,
    verify_totp_code,
)
from udibo.oauth2.identity.protection import ProtectionMode
from udibo.oauth2.identity.rate_limit import DefaultRateLimiter, MemoryRateLimitStore, RateLimiter
from udibo.oauth2.secret import Secret

__all__ = [
    "MfaEnrollmentConfirmed",
    "MfaEnrollmentStart",
    "MfaEnrollmentStatus",
    "MfaMethod",
    "MfaRejected",
    "MfaService",
    "MfaTotpOptions",
    "MfaVerification",
    "MfaVerified",
    "MfaVerifyFailureReason",
]

_LOGGER: Final = logging.getLogger("udibo.oauth2.identity")
_MISSING_STORE: Final = (
    "MfaService requires store. Pass an MfaStore every instance shares, or "
    "MemoryMfaStore for a single process, tests and local development."
)


@dataclass(frozen=True, slots=True, kw_only=True)
class MfaTotpOptions:
    """The TOTP parameters an :class:`MfaService` applies to every credential.

    Set them once: changing them later breaks codes from authenticators
    already enrolled.

    Attributes:
        digits: Code length.
        period: Time-step length, a whole number of seconds.
        algorithm: HMAC hash; SHA-1 is what authenticator apps support.
        windows: Time steps of clock skew accepted on each side.

    Raises:
        ValueError: When a parameter is out of range.

    """

    digits: int = DEFAULT_TOTP_DIGITS
    period: timedelta = DEFAULT_TOTP_PERIOD
    algorithm: TotpAlgorithm = DEFAULT_TOTP_ALGORITHM
    windows: int = DEFAULT_TOTP_WINDOWS

    def __post_init__(self) -> None:
        """Check the parameters."""
        validate_totp_params(
            digits=self.digits,
            period_seconds=whole_seconds(self.period),
            windows=self.windows,
        )
        check_algorithm(self.algorithm)


@dataclass(frozen=True, slots=True)
class MfaEnrollmentStart:
    """What an enrollment screen needs.

    Attributes:
        base32: The pending secret in base32, for manual entry.
        otpauth_uri: The ``otpauth://`` URI to show as a QR code; it holds the secret.

    """

    base32: Secret
    otpauth_uri: Secret


@dataclass(frozen=True, slots=True)
class MfaEnrollmentConfirmed:
    """A confirmed enrollment.

    Attributes:
        recovery_codes: The recovery codes, to show the user exactly once;
            only their hashes are stored.

    """

    recovery_codes: tuple[Secret, ...]


class MfaMethod(enum.StrEnum):
    """A second factor."""

    TOTP = "totp"
    RECOVERY = "recovery"


class MfaVerifyFailureReason(enum.StrEnum):
    """Why :meth:`MfaService.verify` refused a code.

    ``REPLAYED`` is a valid TOTP code whose time step was already spent: a
    page can say to wait for the next code, and it is the signal of an
    intercepted or reused code. ``INVALID`` covers a wrong code and a user
    with no active credential, which cannot be told apart.
    """

    INVALID = "invalid"
    REPLAYED = "replayed"


@dataclass(frozen=True, slots=True)
class MfaVerified:
    """An accepted second factor.

    Attributes:
        method: The factor used.
        remaining_recovery_codes: After a recovery code, how many unused
            codes remain, counted from the set read just before the burn;
            ``None`` after a TOTP code.

    """

    method: MfaMethod
    remaining_recovery_codes: int | None = None


@dataclass(frozen=True, slots=True)
class MfaRejected:
    """A refused second factor, and why."""

    reason: MfaVerifyFailureReason
    """Why the second factor was refused."""


MfaVerification: TypeAlias = MfaVerified | MfaRejected
"""What :meth:`MfaService.verify` answers."""


class MfaEnrollmentStatus(enum.StrEnum):
    """A user's TOTP enrollment stage.

    ``PENDING`` means an enrollment was started and not confirmed: a secret
    is stored but does not authenticate, so an enrollment screen can resume
    it rather than mint a new one.
    """

    NONE = "none"
    PENDING = "pending"
    ACTIVE = "active"


def _has_secret(value: Secret | None) -> bool:
    return value is not None and not value.is_empty


@dataclass(frozen=True, slots=True)
class _Settings:
    totp: MfaTotpOptions
    recovery_code_count: int
    enforce: bool
    on_event: IdentityEventHook | None = None


class MfaService:
    """TOTP enrollment, second-factor checks and recovery codes over an :class:`MfaStore`.

    :meth:`start_enrollment` stores a pending secret, which :meth:`verify`
    ignores, so an unconfirmed enrollment cannot lock a user out.
    :meth:`confirm_enrollment` proves the authenticator works, activates the
    secret and issues recovery codes. :meth:`verify` accepts a TOTP code,
    refusing a replayed time step, or a recovery code, burning it. Replacing
    an active credential needs :meth:`disable` first: put that route behind
    a fresh re-authentication, or a hijacked session could swap the
    authenticator. When to demand a code is the application's call.

    Example:
        >>> import asyncio
        >>> from datetime import UTC, datetime
        >>> from udibo.oauth2.identity.mfa import MemoryMfaStore, MfaService, generate_totp_code
        >>> async def main() -> int:
        ...     mfa = MfaService(store=MemoryMfaStore())
        ...     start = await mfa.start_enrollment(
        ...         "user-1", issuer="Example", account_name="ada@example.com"
        ...     )
        ...     code = generate_totp_code(start.base32, at=datetime.now(UTC))
        ...     confirmed = await mfa.confirm_enrollment("user-1", code)
        ...     assert confirmed is not None
        ...     return len(confirmed.recovery_codes)
        >>> asyncio.run(main())
        10

    """

    __slots__ = ("_clock", "_rate_limiter", "_settings", "_store")

    def __init__(
        self,
        *,
        store: MfaStore,
        totp: MfaTotpOptions | None = None,
        recovery_code_count: int = DEFAULT_RECOVERY_CODE_COUNT,
        rate_limiter: RateLimiter | None = None,
        protection_mode: ProtectionMode = ProtectionMode.ENFORCE,
        on_event: IdentityEventHook | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create a service.

        Args:
            store: Where credentials and recovery-code hashes are kept.
            totp: The TOTP parameters for every credential.
            recovery_code_count: How many recovery codes to issue.
            rate_limiter: Throttles :meth:`verify` and
                :meth:`confirm_enrollment` per user; a success resets the
                user's window. A limiter that fails refuses the check under
                enforcement and lets it through, logged, otherwise. Defaults
                to 10 checks per user per 15 minutes in memory: behind a load
                balancer, pass one over a shared store.
            protection_mode: Whether a throttled check is refused or only reported.
            on_event: Receives the ``mfa.*`` events.
            clock: The clock time steps are read from.

        Raises:
            TypeError: When ``store`` is ``None``.
            ValueError: When ``recovery_code_count`` is not a positive int or
                ``protection_mode`` is unknown.

        """
        if store is None:  # pyright: ignore[reportUnnecessaryComparison]
            raise TypeError(_MISSING_STORE)
        if (
            isinstance(recovery_code_count, bool)
            or not isinstance(recovery_code_count, int)  # pyright: ignore[reportUnnecessaryIsInstance]
            or recovery_code_count < 1
        ):
            raise ValueError("recovery_code_count must be a positive integer")
        self._store = store
        self._settings = _Settings(
            totp=MfaTotpOptions() if totp is None else totp,
            recovery_code_count=recovery_code_count,
            enforce=ProtectionMode(protection_mode) is ProtectionMode.ENFORCE,
            on_event=on_event,
        )
        self._rate_limiter: RateLimiter = (
            DefaultRateLimiter(store=MemoryRateLimitStore(), clock=clock)
            if rate_limiter is None
            else rate_limiter
        )
        self._clock = clock

    async def start_enrollment(
        self, user_id: str, *, issuer: str, account_name: str
    ) -> MfaEnrollmentStart:
        """Store a fresh pending secret and return what the enrollment screen needs.

        Calling it again replaces the pending secret.

        Args:
            user_id: The user enrolling.
            issuer: The service name the authenticator shows.
            account_name: The account label under it, usually the email.

        Raises:
            IdentityError: ``mfa_already_enrolled`` when a credential is active.

        """
        self._refuse_enrolled(await self._store.get_totp(user_id))
        totp = self._settings.totp
        base32 = generate_totp_secret().base32
        uri = build_otpauth_uri(
            secret=base32,
            issuer=issuer,
            account_name=account_name,
            digits=totp.digits,
            period=totp.period,
            algorithm=totp.algorithm,
        )
        await self._store.set_pending_totp(user_id, base32)
        return MfaEnrollmentStart(base32=base32, otpauth_uri=Secret(uri))

    async def confirm_enrollment(self, user_id: str, code: str) -> MfaEnrollmentConfirmed | None:
        """Check ``code`` against the pending secret and, when it matches, activate it.

        Return the recovery codes, or ``None`` when the code is wrong,
        nothing is pending, or a concurrent enrollment replaced the pending
        secret. Guesses count toward the window :meth:`verify` uses, and a
        confirmation resets it. If storing the recovery codes fails, the
        credential is cleared and the error raised, so the user is not
        enrolled and can retry. If clearing fails too, its error is raised
        instead and the credential stays active without recovery codes.

        Raises:
            IdentityError: ``mfa_already_enrolled`` when a credential is
                active; ``rate_limited`` when the check is throttled.

        """
        await self._throttle(user_id)
        record = await self._store.get_totp(user_id)
        self._refuse_enrolled(record)
        pending = None if record is None else record.pending_secret_base32
        if pending is None or pending.is_empty:
            return None
        match = self._verify_totp(pending, code)
        if match is None:
            return None
        if await self._store.activate_totp(user_id, pending, match) is not True:
            return None
        try:
            codes = await self._issue_recovery_codes(user_id)
        except BaseException:
            # Cancellation too: an active credential must not be left without recovery codes.
            await self._store.clear_totp(user_id)
            raise
        await self._reset_throttle(user_id)
        await self._emit(MfaEnrollmentConfirmedEvent(user_id=user_id))
        return MfaEnrollmentConfirmed(codes)

    async def verify(
        self, user_id: str, code: str, *, method: MfaMethod | None = None
    ) -> MfaVerification:
        """Check a second-factor code: as TOTP against the active secret, then as a recovery code.

        Pass ``method`` to try one factor only, such as TOTP for an
        authenticator field that must never burn a recovery code. An
        accepted TOTP code spends its time step, so it is refused on replay;
        an accepted recovery code is burned. Without an active credential
        every code is refused, so stale recovery hashes never sign in a user
        whose MFA was disabled. A success resets the user's window.

        Raises:
            IdentityError: ``rate_limited`` when the check is throttled.

        """
        method = None if method is None else MfaMethod(method)
        await self._throttle(user_id)
        record = await self._store.get_totp(user_id)
        secret = None if record is None else record.secret_base32
        if secret is None or secret.is_empty:
            return await self._failed(user_id, MfaVerifyFailureReason.INVALID)
        if method is not MfaMethod.RECOVERY:
            outcome = await self._verify_totp_factor(user_id, secret, code)
            if outcome is not None:
                return outcome
        if method is not MfaMethod.TOTP:
            outcome = await self._verify_recovery_factor(user_id, code)
            if outcome is not None:
                return outcome
        return await self._failed(user_id, MfaVerifyFailureReason.INVALID)

    async def is_enrolled(self, user_id: str) -> bool:
        """Whether the user has an active, confirmed credential.

        A stored secret counts even when it is empty, so a gate on this
        demands the second factor; :meth:`verify` then refuses every code.
        """
        record = await self._store.get_totp(user_id)
        return record is not None and record.secret_base32 is not None

    async def enrollment_status(self, user_id: str) -> MfaEnrollmentStatus:
        """Return the user's enrollment stage."""
        record = await self._store.get_totp(user_id)
        if record is not None and record.secret_base32 is not None:
            return MfaEnrollmentStatus.ACTIVE
        if record is not None and record.pending_secret_base32 is not None:
            return MfaEnrollmentStatus.PENDING
        return MfaEnrollmentStatus.NONE

    async def disable(self, user_id: str) -> None:
        """Remove the user's MFA: recovery codes first, then the secrets.

        A partial failure can only leave MFA on, never a disabled account
        whose old recovery codes still work. Put the route behind a fresh
        re-authentication: disabling MFA is what an account takeover wants.
        """
        await self._store.set_recovery_hashes(user_id, [])
        await self._store.clear_totp(user_id)
        await self._emit(MfaDisabledEvent(user_id=user_id))

    async def regenerate_recovery_codes(self, user_id: str) -> tuple[Secret, ...]:
        """Replace the user's recovery codes and return the new ones, to show once.

        Raises:
            IdentityError: ``mfa_not_enrolled`` when no credential is active.

        """
        if not await self.is_enrolled(user_id):
            raise IdentityError(
                IdentityErrorCode.MFA_NOT_ENROLLED,
                "cannot regenerate recovery codes: MFA is not enrolled",
            )
        codes = await self._issue_recovery_codes(user_id)
        await self._emit(MfaRecoveryCodesRegeneratedEvent(user_id=user_id))
        return codes

    def _verify_totp(self, secret: Secret, code: str) -> int | None:
        totp = self._settings.totp
        match = verify_totp_code(
            secret,
            code,
            at=self._clock.now(),
            windows=totp.windows,
            digits=totp.digits,
            period=totp.period,
            algorithm=totp.algorithm,
        )
        return None if match is None else match.step

    async def _verify_totp_factor(
        self, user_id: str, secret: Secret, code: str
    ) -> MfaVerification | None:
        step = self._verify_totp(secret, code)
        if step is None:
            return None
        if await self._store.advance_last_step(user_id, step) is not True:
            return await self._failed(user_id, MfaVerifyFailureReason.REPLAYED)
        await self._reset_throttle(user_id)
        await self._emit(MfaVerifySucceededEvent(user_id=user_id, method="totp"))
        return MfaVerified(MfaMethod.TOTP)

    async def _verify_recovery_factor(self, user_id: str, code: str) -> MfaVerification | None:
        if len(normalize_recovery_code(code)) != RECOVERY_CODE_LENGTH:
            return None
        hashed = hash_recovery_code(code)
        stored = await self._store.get_recovery_hashes(user_id)
        if await self._store.consume_recovery_hash(user_id, hashed) is not True:
            return None
        remaining = sum(1 for candidate in stored if candidate != hashed)
        await self._reset_throttle(user_id)
        await self._emit(
            MfaVerifySucceededEvent(
                user_id=user_id, method="recovery", remaining_recovery_codes=remaining
            )
        )
        return MfaVerified(MfaMethod.RECOVERY, remaining)

    @staticmethod
    def _refuse_enrolled(record: MfaTotpRecord | None) -> None:
        if record is not None and _has_secret(record.secret_base32):
            raise IdentityError(
                IdentityErrorCode.MFA_ALREADY_ENROLLED,
                "disable MFA before enrolling a new authenticator",
            )

    async def _issue_recovery_codes(self, user_id: str) -> tuple[Secret, ...]:
        generated = generate_recovery_codes(count=self._settings.recovery_code_count)
        await self._store.set_recovery_hashes(user_id, generated.hashes)
        return generated.codes

    async def _throttle(self, user_id: str) -> None:
        def event(retry_after: timedelta, enforced: bool) -> MfaVerifyRateLimitedEvent:
            return MfaVerifyRateLimitedEvent(
                user_id=user_id, retry_after=retry_after, enforced=enforced
            )

        await enforce_rate_limit(
            self._rate_limiter,
            f"mfa:verify:{user_id}",
            message="too many MFA attempts",
            enforce=self._settings.enforce,
            event=event,
            emit=self._emit,
        )

    async def _reset_throttle(self, user_id: str) -> None:
        try:
            await self._rate_limiter.reset(f"mfa:verify:{user_id}")
        except Exception as error:  # noqa: BLE001 - the code is already spent
            _LOGGER.error(  # noqa: TRY400 - the backend's traceback adds nothing
                "MFA rate-limit reset failed; the window stays filled until it lapses: %s",
                error,
            )

    async def _failed(self, user_id: str, reason: MfaVerifyFailureReason) -> MfaRejected:
        replayed = reason is MfaVerifyFailureReason.REPLAYED
        await self._emit(
            MfaVerifyFailedEvent(user_id=user_id, reason="replayed" if replayed else "invalid")
        )
        return MfaRejected(reason)

    async def _emit(self, event: IdentityEvent) -> None:
        await dispatch_identity_event(self._settings.on_event, "mfa", event)
