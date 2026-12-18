"""The identity service: sign-up, password sign-in and the emailed flows around it.

It orchestrates an application-owned :class:`IdentityUserStore` with the
token flow, one-time code, lockout and rate limiting services. The
application keeps its tables, routes and mailer; the service owns the rules:
fail closed, never say whether an account exists, and keep a credential
single-use and bound to the address it was mailed to.
"""

from __future__ import annotations

import asyncio
import enum
import inspect
import logging
import time
from collections.abc import Awaitable, Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Final, Generic, Literal, Protocol, TypeAlias, TypeVar

from ada_url import URLSearchParams

from udibo.oauth2._url import parse_url
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.identity._enforce import RateLimitedEventFactory, enforce_rate_limit
from udibo.oauth2.identity.delivery import (
    CodeDeliveryMessage,
    DeliveryHook,
    DeliveryHooks,
    DeliveryMessage,
    build_reset_url,
    build_sign_in_url,
    build_unlock_url,
    build_verification_url,
)
from udibo.oauth2.identity.errors import IdentityError
from udibo.oauth2.identity.events import (
    AccountUnlockCompletedEvent,
    AccountUnlockFailedEvent,
    AccountUnlockRateLimitedEvent,
    AccountUnlockRequestedEvent,
    CredentialMintFailedEvent,
    DeliveryFailedEvent,
    DeliveryHookName,
    EmailVerificationCompletedEvent,
    EmailVerificationFailedEvent,
    EmailVerificationRateLimitedEvent,
    EmailVerificationRequestedEvent,
    IdentityEvent,
    IdentityEventHook,
    LockoutEvent,
    PasswordResetCompletedEvent,
    PasswordResetFailedEvent,
    PasswordResetFailureReason,
    PasswordResetRateLimitedEvent,
    PasswordResetRequestedEvent,
    PasswordUpgradedEvent,
    SignInCodeFailedEvent,
    SignInCodeRateLimitedEvent,
    SignInCodeRequestedEvent,
    SignInCodeVerifiedEvent,
    SignInFailedEvent,
    SignInLinkConsumedEvent,
    SignInLinkFailedEvent,
    SignInLinkRateLimitedEvent,
    SignInLinkRequestedEvent,
    SignInLockedEvent,
    SignInRateLimitedEvent,
    SignInSucceededEvent,
    SignUpEvent,
    dispatch_identity_event,
)
from udibo.oauth2.identity.lockout import AccountLockout, LockoutFailureResult
from udibo.oauth2.identity.migration import (
    LegacyPasswordVerifier,
    PasswordNotCheckedError,
    find_legacy_verifier,
)
from udibo.oauth2.identity.otp import (
    DEFAULT_OTP_DIGITS,
    DEFAULT_OTP_MAX_ATTEMPTS,
    DEFAULT_OTP_TTL,
    EmailOtpService,
    OtpStore,
    VerifyOtpResult,
    otp_rate_key,
)
from udibo.oauth2.identity.password import PasswordCredential, PasswordHasher, Pbkdf2PasswordHasher
from udibo.oauth2.identity.password_policy import PasswordPolicy, assert_password_policy
from udibo.oauth2.identity.protection import ProtectionMode
from udibo.oauth2.identity.rate_limit import DefaultRateLimiter, MemoryRateLimitStore, RateLimiter
from udibo.oauth2.identity.session import RevocableSessionService
from udibo.oauth2.identity.sign_in_link_binding import (
    SIGN_IN_LINK_BINDING_PARAM,
    verify_sign_in_link_binding,
)
from udibo.oauth2.identity.token_flow import (
    ResolvedToken,
    TokenFlowService,
    TokenPurpose,
    TokenRefusal,
)
from udibo.oauth2.secret import Secret
from udibo.oauth2.text import fold_email, trim_text

__all__ = [
    "DEFAULT_FAILED_SIGN_IN_FLOOR",
    "AccountUnlocked",
    "ConsumeSignInLinkResult",
    "EmailVerified",
    "IdentityOtpOptions",
    "IdentityRateLimiters",
    "IdentityService",
    "IdentityTtl",
    "IdentityUser",
    "IdentityUserStore",
    "ReplaceCredentialBinding",
    "ResolveUnknownIdentifier",
    "SignInCodeVerified",
    "SignInLinkConsumed",
    "SignInLinkRefusal",
    "UnlockAccountRefusal",
    "UnlockAccountResult",
    "VerifyEmailRefusal",
    "VerifyEmailResult",
]

_LOGGER: Final = logging.getLogger("udibo.oauth2.identity")

DEFAULT_FAILED_SIGN_IN_FLOOR: Final = timedelta(milliseconds=250)
"""The least time a refused sign-in or a mailed-link request takes."""


class IdentityUser(Protocol):
    """A user the identity flows address by id; the rest of the record is the application's."""

    @property
    def id(self) -> str:
        """The user's opaque, stable id."""
        ...


U = TypeVar("U", bound=IdentityUser)
R = TypeVar("R", bound=enum.StrEnum)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReplaceCredentialBinding:
    """What else :meth:`IdentityUserStore.replace_credential` must still find before it writes.

    Attributes:
        legacy_credential: The imported hash an upgrade verified; write only
            while the stored imported hash still equals it.

    """

    legacy_credential: str | None = field(default=None, repr=False)


class IdentityUserStore(Protocol[U]):
    """Application-owned users the identity flows read and write, by opaque id."""

    async def create(self, profile: Mapping[str, object], credential: PasswordCredential, /) -> U:
        """Create a user from a sign-up ``profile`` (validate it) and the hashed password."""
        ...

    async def find_by_identifier(self, identifier: str, /) -> U | None:
        """Find the user a sign-in identifier names (email, username, phone).

        An identifier must reach at most one account: refuse a sign-up that
        would make two match with ``identifier_taken`` in :meth:`create`. The
        service never calls this with an empty identifier.
        """
        ...

    async def find_by_email(self, email: str, /) -> U | None:
        """Find a user by email.

        A mailed reset, sign-in or unlock link works only while this still
        finds the address it was sent to for the same user. Normalize as at
        write time.
        """
        ...

    def email_of(self, user: U, /) -> str | None | Awaitable[str | None]:
        """Return the address stored for ``user``, the one :meth:`find_by_email` matched.

        A plain or coroutine method. Mail goes to this address, never the
        string the requester typed. ``None`` means the user has no address:
        nothing is mailed. A raise is answered like a credential that could
        not be minted.
        """
        ...

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        """Return the stored password credential, read from the primary, never a cache."""
        ...

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        """Replace the stored credential."""
        ...

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        """Complete a reset in one transaction and return how many sessions it revoked.

        Replace the credential, drop any imported hash and revoke every
        session of the user. On an error none of the three may have happened.
        """
        ...

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        """Replace the credential only if every stored field still equals ``expected``, in one step.

        ``None`` expects no native credential, for an imported-password
        upgrade, which also passes the verified imported hash in ``binding``.
        Answer ``False`` without writing if anything changed. Compare and
        write in one database operation, never a read followed by a write.
        """
        ...

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        """Mark the email verified, only while the user's email still equals ``email``.

        It runs before the single-use token is spent, so it must be idempotent.
        """
        ...

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        """Return the imported foreign password hash (a PHC string), or ``None``.

        It is consulted only while the user has no native credential.
        """
        ...

    async def clear_legacy_credential(self, user_id: str, /) -> None:
        """Drop the imported hash once it is superseded."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class IdentityRateLimiters:
    """Per-flow limiters, each falling back to the service's ``rate_limiter``.

    Attributes:
        sign_in: ``signin:<identifier>``; without a limiter here or a
            ``rate_limiter``, sign-in is not throttled.
        password_reset: ``pwreset:<email>``.
        email_verification: ``verifyemail:<user id>``.
        account_unlock: ``unlock:<user id>``.
        sign_in_link: ``pwless:<email>``.
        sign_in_code: ``otp:signin:<email>``, for requesting and checking codes.

    """

    sign_in: RateLimiter | None = None
    password_reset: RateLimiter | None = None
    email_verification: RateLimiter | None = None
    account_unlock: RateLimiter | None = None
    sign_in_link: RateLimiter | None = None
    sign_in_code: RateLimiter | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class IdentityTtl:
    """How long each mailed link lives.

    Raises:
        ValueError: When a lifetime is not positive.

    """

    password_reset: timedelta = timedelta(hours=1)
    """How long a password reset link lives."""
    email_verification: timedelta = timedelta(hours=24)
    """How long an email verification link lives."""
    account_unlock: timedelta = timedelta(hours=1)
    """How long an account unlock link lives."""
    sign_in_link: timedelta = timedelta(minutes=15)
    """How long a sign-in link lives."""

    def __post_init__(self) -> None:
        """Check the lifetimes."""
        for name in ("password_reset", "email_verification", "account_unlock", "sign_in_link"):
            _check_ttl(name, getattr(self, name))


@dataclass(frozen=True, slots=True, kw_only=True)
class IdentityOtpOptions:
    """The emailed sign-in codes :meth:`IdentityService.request_sign_in_code` sends.

    Attributes:
        store: Where codes are kept.
        digits: Code length; ``None`` keeps the code service's default.
        ttl: Code lifetime; ``None`` keeps the default.
        max_attempts: Checks a code allows; ``None`` keeps the default.

    """

    store: OtpStore
    digits: int | None = None
    ttl: timedelta | None = None
    max_attempts: int | None = None


ResolveUnknownIdentifier: TypeAlias = Callable[[str, str], Awaitable[U | None]]
"""Called with ``(identifier, password)`` for an identifier no user has.

It may provision the account (just-in-time migration) and return it, or
return ``None``. The service then signs in only if the identifier and
password now sign in to that very account. Raise
:class:`PasswordNotCheckedError` when the password could not be checked.
"""


@dataclass(frozen=True, slots=True)
class EmailVerified:
    """A verified email.

    Attributes:
        user_id: The user.
        email: The address the link was issued for, when it carried one.

    """

    user_id: str
    email: str | None = None


class VerifyEmailRefusal(enum.StrEnum):
    """Why :meth:`IdentityService.verify_email` refused a link."""

    EXPIRED = "expired"
    INVALID = "invalid"
    SIGN_IN_REQUIRED = "sign-in-required"
    WRONG_ACCOUNT = "wrong-account"


VerifyEmailResult: TypeAlias = EmailVerified | VerifyEmailRefusal
"""What :meth:`IdentityService.verify_email` answers."""


@dataclass(frozen=True, slots=True)
class SignInLinkConsumed:
    """A redeemed sign-in link.

    Attributes:
        user_id: The user to sign in.
        email: The address the link was sent to, when it carried one.

    """

    user_id: str
    email: str | None = None


class SignInLinkRefusal(enum.StrEnum):
    """Why :meth:`IdentityService.consume_sign_in_link` refused a link.

    ``OTHER_BROWSER`` means the link is bound to the browser that asked for
    it and this request does not carry its nonce.
    """

    EXPIRED = "expired"
    INVALID = "invalid"
    OTHER_BROWSER = "other-browser"


ConsumeSignInLinkResult: TypeAlias = SignInLinkConsumed | SignInLinkRefusal
"""What :meth:`IdentityService.consume_sign_in_link` answers."""


@dataclass(frozen=True, slots=True)
class SignInCodeVerified:
    """An accepted sign-in code, and the user to sign in."""

    user_id: str
    """The id of the user to sign in."""


@dataclass(frozen=True, slots=True)
class AccountUnlocked:
    """An unlocked account."""

    user_id: str
    """The unlocked user's id."""


class UnlockAccountRefusal(enum.StrEnum):
    """Why :meth:`IdentityService.unlock_account` refused a link."""

    EXPIRED = "expired"
    INVALID = "invalid"


UnlockAccountResult: TypeAlias = AccountUnlocked | UnlockAccountRefusal
"""What :meth:`IdentityService.unlock_account` answers."""


_TokenHook: TypeAlias = Literal[
    "send_password_reset", "send_account_unlock", "send_email_verification", "send_sign_in_link"
]
_AuthenticateOutcome: TypeAlias = Literal[
    "authenticated", "no_password", "wrong_password", "not_checked", "refused"
]
_MintFlow: TypeAlias = Literal["password_reset", "signin_link", "signin_code"]
_Flow: TypeAlias = Literal[
    "sign_in",
    "password_reset",
    "email_verification",
    "account_unlock",
    "sign_in_link",
    "sign_in_code",
]

_URL_BUILDERS: Final[dict[_TokenHook, Callable[[str, Secret], str]]] = {
    "send_password_reset": build_reset_url,
    "send_account_unlock": build_unlock_url,
    "send_email_verification": build_verification_url,
    "send_sign_in_link": build_sign_in_url,
}
_HOOK_NAMES: Final[dict[_TokenHook, DeliveryHookName]] = {
    "send_password_reset": "sendPasswordReset",
    "send_account_unlock": "sendAccountUnlock",
    "send_email_verification": "sendEmailVerification",
    "send_sign_in_link": "sendSignInLink",
}
_DELIVERY_PURPOSES: Final[dict[_TokenHook, TokenPurpose]] = {
    "send_password_reset": TokenPurpose.PASSWORD_RESET,
    "send_account_unlock": TokenPurpose.ACCOUNT_UNLOCK,
    "send_email_verification": TokenPurpose.EMAIL_VERIFICATION,
    "send_sign_in_link": TokenPurpose.SIGN_IN,
}


class _NotChecked(enum.Enum):
    NOT_CHECKED = enum.auto()


_NOT_CHECKED: Final = _NotChecked.NOT_CHECKED


def _first(override: RateLimiter | None, fallback: RateLimiter | None) -> RateLimiter | None:
    return fallback if override is None else override


def _check_ttl(name: str, value: object) -> None:
    if not isinstance(value, timedelta) or value <= timedelta(0):
        raise ValueError(f"{name} must be a positive timedelta")


def _email_from(data: Mapping[str, object] | None) -> str | None:
    email = None if data is None else data.get("email")
    return email if isinstance(email, str) else None


def _with_binding(url: str, binding: str | None) -> str:
    if binding is None:
        return url
    parsed = parse_url(url)
    if parsed is None:  # pragma: no cover - the builders return URLs
        raise ValueError("not a URL")
    params = URLSearchParams(parsed.search)
    params.set(SIGN_IN_LINK_BINDING_PARAM, binding)
    parsed.search = str(params)
    return parsed.href


def _session_refusal(session_user_id: str | None, subject: str) -> VerifyEmailRefusal | None:
    if not session_user_id:
        return VerifyEmailRefusal.SIGN_IN_REQUIRED
    return None if session_user_id == subject else VerifyEmailRefusal.WRONG_ACCOUNT


def _other_browser(
    data: Mapping[str, object] | None, nonce: str | Secret | None, require_binding: bool
) -> SignInLinkRefusal | None:
    binding = None if data is None else data.get("binding")
    if not isinstance(binding, str):
        return SignInLinkRefusal.OTHER_BROWSER if require_binding else None
    return None if verify_sign_in_link_binding(nonce, binding) else SignInLinkRefusal.OTHER_BROWSER


def _message(error: BaseException) -> str:
    return str(error) or type(error).__name__


async def _default_sleep(duration: timedelta) -> None:
    await asyncio.sleep(duration.total_seconds())


async def _log_void_failure(credential: str, invalidate: Callable[[], Awaitable[object]]) -> None:
    try:
        await invalidate()
    except Exception as error:  # noqa: BLE001 - the reset already succeeded
        _LOGGER.error(  # noqa: TRY400 - the store's traceback adds nothing
            "reset_password could not void the outstanding %s, usable until expiry: %s",
            credential,
            _message(error),
        )


@dataclass(frozen=True, slots=True)
class _Refused:
    status: Literal["expired", "invalid"]


@dataclass(frozen=True, slots=True)
class _Consumed:
    resolved: ResolvedToken


@dataclass(frozen=True, slots=True)
class _LockReporters:
    """What a sign-in attempt reports through, bound to its service."""

    enforce: bool
    sign_in_locked: Callable[[str, str], Awaitable[None]]
    lockout: Callable[[str, str, LockoutFailureResult], Awaitable[None]]
    surviving_lock: Callable[[str, str], Awaitable[None]]


class _SignInAttempt:
    """One sign-in's lockout reservation, and what to report when it ends."""

    __slots__ = (
        "_identifier",
        "_lock_reported",
        "_lockout",
        "_report",
        "_reservation",
        "_user_id",
    )

    def __init__(
        self,
        report: _LockReporters,
        lockout: AccountLockout | None,
        user_id: str,
        identifier: str,
        *,
        lock_reported: bool,
    ) -> None:
        self._report = report
        self._lockout = lockout
        self._user_id = user_id
        self._identifier = identifier
        self._lock_reported = lock_reported
        self._reservation: LockoutFailureResult | None = None

    async def admit(self) -> bool:
        lockout = self._lockout
        if lockout is None:
            return True
        reservation = await lockout.reserve_attempt(self._user_id)
        self._reservation = reservation
        if not reservation.locked or reservation.just_locked:
            return True
        if not self._lock_reported:
            await self._report.sign_in_locked(self._user_id, self._identifier)
        if not self._report.enforce:
            return True
        await lockout.release_attempt(self._user_id)
        return False

    async def announce_lock(self) -> None:
        if self._reservation is not None:
            await self._report.lockout(self._user_id, self._identifier, self._reservation)

    async def release(self) -> None:
        lockout = self._lockout
        if lockout is None:
            return
        try:
            released = await lockout.release_attempt(self._user_id)
        except BaseException:
            await self.announce_lock()
            raise
        if released is not True:
            await self.announce_lock()
            return
        if self._reservation is not None and self._reservation.just_locked:
            await self._report.surviving_lock(self._user_id, self._identifier)


class IdentityService(Generic[U]):
    """Sign-up, password sign-in, reset, email verification, unlock and passwordless sign-in.

    Every flow that takes an address answers the same way whether or not an
    account has it, and a refused sign-in takes at least
    ``failed_sign_in_floor``, so neither the answer nor its timing tells an
    attacker which accounts exist. Mailed links and codes are single-use,
    expire, and work only while the address they were sent to still belongs
    to the same user.

    It runs over your own :class:`IdentityUserStore`; the add-login guide
    (``python/docs/guides/add-login.md``) builds one and signs a user up and
    in, as a tested example.
    """

    __slots__ = (
        "_base_url",
        "_clock",
        "_delivery",
        "_enforce",
        "_failed_sign_in_floor",
        "_legacy_verifiers",
        "_lockout",
        "_normalize_identifier",
        "_on_event",
        "_otp",
        "_password_policy",
        "_passwords",
        "_rate_limiters",
        "_resolve_unknown_identifier",
        "_sessions",
        "_sleep",
        "_tokens",
        "_ttl",
        "_users",
    )

    def __init__(
        self,
        *,
        users: IdentityUserStore[U],
        tokens: TokenFlowService | None = None,
        passwords: PasswordHasher | None = None,
        legacy_verifiers: Sequence[LegacyPasswordVerifier] = (),
        failed_sign_in_floor: timedelta = DEFAULT_FAILED_SIGN_IN_FLOOR,
        sleep: Callable[[timedelta], Awaitable[None]] | None = None,
        normalize_identifier: Callable[[str], str] | None = None,
        resolve_unknown_identifier: ResolveUnknownIdentifier[U] | None = None,
        sessions: RevocableSessionService | None = None,
        delivery: DeliveryHooks | None = None,
        base_url: str | None = None,
        ttl: IdentityTtl | None = None,
        otp: IdentityOtpOptions | None = None,
        password_policy: PasswordPolicy | None = None,
        rate_limiter: RateLimiter | None = None,
        rate_limiters: IdentityRateLimiters | None = None,
        lockout: AccountLockout | None = None,
        protection_mode: ProtectionMode = ProtectionMode.ENFORCE,
        on_event: IdentityEventHook | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create a service.

        Args:
            users: The application's users.
            tokens: Mints and redeems the mailed links; the link flows need it.
            passwords: Hashes passwords; PBKDF2-SHA256 by default.
            legacy_verifiers: Verify imported password hashes, which sign-in
                upgrades to native credentials.
            failed_sign_in_floor: The least time a refused sign-in, a
                mailed-link request, or an invalid sign-in code check takes,
                so its timing does not say whether the account exists.
            sleep: Waits out the floor; ``asyncio.sleep`` by default.
            normalize_identifier: Canonicalizes a trimmed sign-in identifier;
                without it, the sign-in throttle key is lower-cased.
            resolve_unknown_identifier: Provisions an account for an
                identifier no user has (just-in-time migration).
            sessions: Revoked after a password reset, for session state the
                user store's reset transaction does not cover.
            delivery: The application's senders.
            base_url: Where mailed links point; without it messages carry only the token.
            ttl: How long each mailed link lives.
            otp: Enables emailed sign-in codes.
            password_policy: Checked at sign-up and reset.
            rate_limiter: The default limiter for every flow. Without one,
                the mailed flows share an in-memory limiter of 10 requests
                per key per 15 minutes and sign-in is not throttled.
            rate_limiters: Per-flow overrides.
            lockout: Locks accounts after repeated failed sign-ins.
            protection_mode: Whether limits and locks refuse or only report.
            on_event: Receives every identity event.
            clock: The clock links, codes and the default limiter use.

        Raises:
            ValueError: When ``failed_sign_in_floor`` is negative or
                ``protection_mode`` is unknown.

        """
        if (
            not isinstance(failed_sign_in_floor, timedelta)  # pyright: ignore[reportUnnecessaryIsInstance]
            or failed_sign_in_floor < timedelta(0)
        ):
            raise ValueError("failed_sign_in_floor must be a non-negative timedelta")
        self._users = users
        self._tokens = tokens
        self._passwords: PasswordHasher = Pbkdf2PasswordHasher() if passwords is None else passwords
        self._legacy_verifiers = tuple(legacy_verifiers)
        self._failed_sign_in_floor = failed_sign_in_floor
        self._sleep = _default_sleep if sleep is None else sleep
        self._normalize_identifier = normalize_identifier
        self._resolve_unknown_identifier = resolve_unknown_identifier
        self._sessions = sessions
        self._delivery = delivery
        self._base_url = base_url
        self._ttl = IdentityTtl() if ttl is None else ttl
        self._password_policy = password_policy
        overrides = IdentityRateLimiters() if rate_limiters is None else rate_limiters
        mail_limiter: RateLimiter = (
            DefaultRateLimiter(store=MemoryRateLimitStore(), clock=clock)
            if rate_limiter is None
            else rate_limiter
        )
        self._rate_limiters: dict[_Flow, RateLimiter | None] = {
            "sign_in": _first(overrides.sign_in, rate_limiter),
            "password_reset": _first(overrides.password_reset, mail_limiter),
            "email_verification": _first(overrides.email_verification, mail_limiter),
            "account_unlock": _first(overrides.account_unlock, mail_limiter),
            "sign_in_link": _first(overrides.sign_in_link, mail_limiter),
            "sign_in_code": _first(overrides.sign_in_code, mail_limiter),
        }
        self._otp = None if otp is None else self._otp_service(otp, clock)
        self._lockout = lockout
        self._enforce = ProtectionMode(protection_mode) is ProtectionMode.ENFORCE
        self._on_event = on_event
        self._clock = clock

    @staticmethod
    def _otp_service(options: IdentityOtpOptions, clock: Clock) -> EmailOtpService:
        return EmailOtpService(
            store=options.store,
            digits=DEFAULT_OTP_DIGITS if options.digits is None else options.digits,
            ttl=DEFAULT_OTP_TTL if options.ttl is None else options.ttl,
            max_attempts=(
                DEFAULT_OTP_MAX_ATTEMPTS if options.max_attempts is None else options.max_attempts
            ),
            clock=clock,
        )

    # Sign-up and sign-in

    async def sign_up(self, *, password: str, profile: Mapping[str, object]) -> U:
        """Create a user with ``password``, checked against the password policy.

        Raises:
            IdentityError: ``weak_password`` when the policy refuses it.

        """
        await assert_password_policy(password, self._password_policy)
        credential = await self._passwords.hash(password)
        user = await self._users.create(profile, credential)
        await self._emit(SignUpEvent(user_id=user.id))
        return user

    async def sign_in(self, *, identifier: str, password: str) -> U | None:
        """Check a password sign-in and return the user, or ``None``.

        ``None`` covers an unknown identifier, a wrong password, an account
        with no password, a locked account under enforcement and a password
        that could not be checked, all taking at least
        ``failed_sign_in_floor``. A success resets the identifier's throttle
        and the account's lockout, and rehashes or upgrades the stored
        credential when it is out of date.

        Raises:
            IdentityError: ``rate_limited`` when the identifier is throttled.

        """
        started_at = time.monotonic()
        canonical = self._canonical_identifier(identifier)
        await self._throttle(
            "sign_in",
            f"signin:{self._sign_in_window(canonical)}",
            "too many sign-in attempts",
            lambda retry_after, enforced: SignInRateLimitedEvent(
                identifier=canonical, retry_after=retry_after, enforced=enforced
            ),
        )
        # An empty identifier names no account, even one a store keeps under "".
        user = None if canonical == "" else await self._users.find_by_identifier(canonical)
        if user is None:
            return await self._sign_in_unknown_identifier(canonical, password, started_at)
        lock_reported = await self._report_lock(user.id, canonical)
        if lock_reported and self._enforce:
            await self._equalize_timing(password)
            await self._reject_sign_in(started_at)
            return None
        attempt = _SignInAttempt(
            _LockReporters(
                self._enforce,
                self._emit_sign_in_locked,
                self._emit_lockout,
                self._announce_surviving_lock,
            ),
            self._lockout,
            user.id,
            canonical,
            lock_reported=lock_reported,
        )
        try:
            outcome = await self._authenticate(user.id, password, attempt)
        except BaseException:
            await attempt.announce_lock()
            raise
        if outcome == "refused":
            await self._reject_sign_in(started_at)
            return None
        if outcome != "authenticated":
            await self._emit(
                SignInFailedEvent(identifier=canonical, reason=outcome, user_id=user.id)
            )
            if outcome == "wrong_password":
                await attempt.announce_lock()
            if outcome == "not_checked":
                await attempt.release()
            await self._reject_sign_in(started_at)
            return None
        return await self._complete_sign_in(user, canonical)

    async def reset_sign_in_throttle(self, identifier: str) -> None:
        """Clear the sign-in throttle for ``identifier``.

        Call it after a flow that proves ownership, such as an account unlock
        or a password reset, with each identifier the user signs in with, or
        the failures that caused the lock still fill the window. Without a
        sign-in limiter it does nothing.
        """
        canonical = self._canonical_identifier(identifier)
        await self._reset_throttle("sign_in", f"signin:{self._sign_in_window(canonical)}")

    async def _sign_in_unknown_identifier(
        self, identifier: str, password: str, started_at: float
    ) -> U | None:
        resolved = await self._try_resolve_unknown_identifier(identifier, password)
        user = (
            None
            if resolved is None or resolved is _NOT_CHECKED
            else await self._bind_resolved_user(resolved, identifier, password)
        )
        if user is not None:
            if await self._report_lock(user.id, identifier) and self._enforce:
                await self._equalize_timing(password)
                await self._reject_sign_in(started_at)
                return None
            return await self._complete_sign_in(user, identifier)
        await self._equalize_timing(password)
        await self._emit(
            SignInFailedEvent(
                identifier=identifier,
                reason="not_checked" if resolved is _NOT_CHECKED else "unknown_identifier",
            )
        )
        await self._reject_sign_in(started_at)
        return None

    async def _try_resolve_unknown_identifier(
        self, identifier: str, password: str
    ) -> U | _NotChecked | None:
        resolve = self._resolve_unknown_identifier
        if resolve is None or identifier == "":
            return None
        try:
            resolved: U | None = await resolve(identifier, password)
        except PasswordNotCheckedError:
            return _NOT_CHECKED
        except Exception:  # noqa: BLE001 - a failed resolver is an unknown identifier
            _LOGGER.error("resolve_unknown_identifier raised")  # noqa: TRY400 - may hold the password
            return None
        return resolved

    async def _bind_resolved_user(self, resolved: U, identifier: str, password: str) -> U | None:
        found = await self._users.find_by_identifier(identifier)
        credential = (
            await self._users.get_credential(found.id)
            if found is not None and found.id == getattr(resolved, "id", None)
            else None
        )
        if (
            found is not None
            and credential is not None
            and await self._passwords.verify(password, credential) is True
        ):
            return found
        _LOGGER.error(
            "resolve_unknown_identifier returned an account the identifier and password "
            "do not sign in to; refused"
        )
        return None

    async def _complete_sign_in(self, user: U, identifier: str) -> U:
        await self._reset_throttle("sign_in", f"signin:{self._sign_in_window(identifier)}")
        if self._lockout is not None:
            await self._lockout.reset(user.id)
        await self._emit(SignInSucceededEvent(user_id=user.id, identifier=identifier))
        return user

    def _sign_in_window(self, canonical: str) -> str:
        return canonical if self._normalize_identifier is not None else canonical.lower()

    def _canonical_identifier(self, identifier: str) -> str:
        trimmed = trim_text(identifier)
        normalize = self._normalize_identifier
        return trimmed if normalize is None else trim_text(normalize(trimmed))

    # Password reset

    async def request_password_reset(self, email: str) -> None:
        """Mail a reset link to the account with ``email``, if there is one.

        It answers the same way and takes at least ``failed_sign_in_floor``
        whether or not the address has an account. The link goes to the
        stored address and works only while that address still belongs to
        the same user. A link that cannot be minted sends nothing and
        reports ``credential_mint.failed``.

        Raises:
            IdentityError: ``rate_limited`` when the address is throttled.
            RuntimeError: When the service has no ``tokens``.

        """
        tokens = self._require_tokens("request_password_reset")
        normalized = trim_text(email)
        await self._throttle(
            "password_reset",
            f"pwreset:{fold_email(normalized)}",
            "too many password reset requests",
            lambda retry_after, enforced: PasswordResetRateLimitedEvent(
                email=normalized, retry_after=retry_after, enforced=enforced
            ),
        )
        started_at = time.monotonic()
        user = await self._users.find_by_email(normalized)

        async def unmailed() -> None:
            await self._emit(PasswordResetRequestedEvent(email=normalized))

        if user is None:
            await self._hold_to_floor(started_at, unmailed())
            return
        found = user

        async def mint() -> None:
            to = await self._mail_address(found)
            if to is None:
                await unmailed()
                return
            await self._issue_and_deliver(
                tokens,
                hook="send_password_reset",
                to=to,
                subject=found.id,
                ttl=self._ttl.password_reset,
                requested=PasswordResetRequestedEvent(email=normalized, user_id=found.id),
            )

        await self._hold_to_floor(started_at, self._trap_mint_failure("password_reset", mint))

    async def reset_password(self, *, token: str, password: str) -> str | None:
        """Spend a reset link and set ``password``; return the user id, or ``None``.

        The credential write, dropping the imported hash and revoking every
        session happen in the user store's one ``reset_credential``
        transaction. Outstanding sign-in links and codes are voided, the
        ``sessions`` service is revoked and the lockout cleared. A step that
        fails reports ``password_reset.failed`` and raises.

        Raises:
            IdentityError: ``weak_password`` when the policy refuses the password.
            RuntimeError: When the service has no ``tokens``.

        """
        tokens = self._require_tokens("reset_password")
        await assert_password_policy(password, self._password_policy)
        consumed = await self._consume_token(
            tokens,
            TokenPurpose.PASSWORD_RESET,
            token,
            failed=lambda _: PasswordResetFailedEvent(reason="invalid_token"),
            address_bound=True,
        )
        if not isinstance(consumed, _Consumed):
            return None
        user_id = consumed.resolved.subject
        revoked = 0

        async def write_credential() -> None:
            nonlocal revoked
            credential = await self._passwords.hash(password)
            revoked = await self._users.reset_credential(user_id, credential)

        await self._fail_reset_on_error(user_id, "credential_write_failed", write_credential)
        await self._void_passwordless_credentials(
            tokens, user_id, _email_from(consumed.resolved.data)
        )
        sessions = self._sessions
        if sessions is not None:

            async def revoke_sessions() -> None:
                nonlocal revoked
                revoked += await sessions.revoke_all_by_user(user_id)

            await self._fail_reset_on_error(user_id, "session_revocation_failed", revoke_sessions)
        lockout = self._lockout
        if lockout is not None:
            await self._fail_reset_on_error(
                user_id, "lockout_reset_failed", lambda: lockout.reset(user_id)
            )
        await self._emit(PasswordResetCompletedEvent(user_id=user_id, sessions_revoked=revoked))
        return user_id

    async def _fail_reset_on_error(
        self,
        user_id: str,
        reason: PasswordResetFailureReason,
        step: Callable[[], Awaitable[object]],
    ) -> None:
        try:
            await step()
        except BaseException:
            await self._emit(PasswordResetFailedEvent(reason=reason, user_id=user_id))
            raise

    # Email verification

    async def request_email_verification(self, *, user_id: str, email: str) -> None:
        """Mail a verification link for ``email`` to it.

        Call it right after sign-up or from an authenticated resend action,
        never from an unauthenticated route: the caller chooses the user id.

        Raises:
            IdentityError: ``rate_limited`` when the user is throttled.
            RuntimeError: When the service has no ``tokens``.

        """
        tokens = self._require_tokens("request_email_verification")
        await self._throttle(
            "email_verification",
            f"verifyemail:{user_id}",
            "too many verification email requests",
            lambda retry_after, enforced: EmailVerificationRateLimitedEvent(
                user_id=user_id, email=email, retry_after=retry_after, enforced=enforced
            ),
        )
        await self._issue_and_deliver(
            tokens,
            hook="send_email_verification",
            to=email,
            subject=user_id,
            ttl=self._ttl.email_verification,
            requested=EmailVerificationRequestedEvent(user_id=user_id, email=email),
        )

    async def verify_email(self, token: str, *, session_user_id: str | None) -> VerifyEmailResult:
        """Spend a verification link for the signed-in user.

        The link must be opened while signed in as the user it was issued
        for (``SIGN_IN_REQUIRED``, ``WRONG_ACCOUNT``), so a link forwarded to
        or planted on someone else verifies nothing. The store's
        ``mark_email_verified`` runs before the link is spent.

        Raises:
            RuntimeError: When the service has no ``tokens``.

        """
        tokens = self._require_tokens("verify_email")

        async def mark(subject: str, data: Mapping[str, object] | None) -> None:
            await self._users.mark_email_verified(subject, _email_from(data))

        result = await self._consume_token(
            tokens,
            TokenPurpose.EMAIL_VERIFICATION,
            token,
            failed=lambda reason: EmailVerificationFailedEvent(reason=reason),
            refuse=lambda subject, _: _session_refusal(session_user_id, subject),
            before_consume=mark,
        )
        if isinstance(result, _Refused):
            return VerifyEmailRefusal(result.status)
        if isinstance(result, VerifyEmailRefusal):
            return result
        user_id = result.resolved.subject
        email = _email_from(result.resolved.data)
        await self._emit(EmailVerificationCompletedEvent(user_id=user_id, email=email))
        return EmailVerified(user_id, email)

    # Account unlock

    async def request_account_unlock(self, *, user_id: str, email: str) -> None:
        """Mail an unlock link for a locked account to ``email``.

        ``email`` must be the address stored for the account (what
        :meth:`IdentityUserStore.email_of` returns), never the identifier a
        ``lockout`` event carries; :meth:`unlock_account` refuses the link
        once :meth:`IdentityUserStore.find_by_email` no longer finds the user
        by it.

        Raises:
            IdentityError: ``rate_limited`` when the user is throttled.
            RuntimeError: When the service has no ``tokens``.

        """
        tokens = self._require_tokens("request_account_unlock")
        await self._throttle(
            "account_unlock",
            f"unlock:{user_id}",
            "too many account unlock requests",
            lambda retry_after, enforced: AccountUnlockRateLimitedEvent(
                user_id=user_id, email=email, retry_after=retry_after, enforced=enforced
            ),
        )
        await self._issue_and_deliver(
            tokens,
            hook="send_account_unlock",
            to=email,
            subject=user_id,
            ttl=self._ttl.account_unlock,
            requested=AccountUnlockRequestedEvent(user_id=user_id, email=email),
        )

    async def unlock_account(self, token: str) -> UnlockAccountResult:
        """Spend an unlock link and clear the account's lockout.

        Raises:
            RuntimeError: When the service has no ``tokens``.

        """
        tokens = self._require_tokens("unlock_account")
        result = await self._consume_token(
            tokens,
            TokenPurpose.ACCOUNT_UNLOCK,
            token,
            failed=lambda reason: AccountUnlockFailedEvent(reason=reason),
            address_bound=True,
        )
        if isinstance(result, _Refused):
            return UnlockAccountRefusal(result.status)
        user_id = result.resolved.subject
        if self._lockout is not None:
            await self._lockout.reset(user_id)
        await self._emit(AccountUnlockCompletedEvent(user_id=user_id))
        return AccountUnlocked(user_id)

    # Passwordless

    async def request_sign_in_link(
        self, email: str, *, ttl: timedelta | None = None, binding: str | None = None
    ) -> None:
        """Mail a sign-in link to the account with ``email``, if there is one.

        Pass the ``binding`` from ``create_sign_in_link_binding`` to tie the
        link to the browser that asked. It answers like
        :meth:`request_password_reset`.

        Raises:
            IdentityError: ``rate_limited`` when the address is throttled.
            RuntimeError: When the service has no ``tokens``.
            ValueError: When ``ttl`` is not positive.

        """
        tokens = self._require_tokens("request_sign_in_link")
        if ttl is not None:
            _check_ttl("ttl", ttl)
        normalized = trim_text(email)
        await self._throttle(
            "sign_in_link",
            f"pwless:{fold_email(normalized)}",
            "too many sign-in link requests",
            lambda retry_after, enforced: SignInLinkRateLimitedEvent(
                email=normalized, retry_after=retry_after, enforced=enforced
            ),
        )
        started_at = time.monotonic()
        user = await self._users.find_by_email(normalized)

        async def unmailed() -> None:
            await self._emit(SignInLinkRequestedEvent(email=normalized))

        if user is None:
            await self._hold_to_floor(started_at, unmailed())
            return
        found = user

        async def mint() -> None:
            to = await self._mail_address(found)
            if to is None:
                await unmailed()
                return
            await self._issue_and_deliver(
                tokens,
                hook="send_sign_in_link",
                to=to,
                subject=found.id,
                ttl=self._ttl.sign_in_link if ttl is None else ttl,
                requested=SignInLinkRequestedEvent(email=normalized, user_id=found.id),
                binding=binding,
            )

        await self._hold_to_floor(started_at, self._trap_mint_failure("signin_link", mint))

    async def consume_sign_in_link(
        self,
        token: str,
        *,
        nonce: str | Secret | None = None,
        require_binding: bool = False,
    ) -> ConsumeSignInLinkResult:
        """Spend a sign-in link and return the user to sign in.

        Starting the session, and any MFA gate before it, is the
        application's job, as is treating a user deleted or disabled since
        the link was minted as invalid. A link whose address no longer finds
        this user answers ``INVALID`` and stays unspent. A link bound to a
        browser needs that browser's ``nonce``, checked against the binding
        stored with the token; any other nonce answers ``OTHER_BROWSER`` and
        leaves the link unspent. With ``require_binding`` an unbound link is
        refused too. An expired or spent link answers ``EXPIRED`` or
        ``INVALID`` whatever the nonce.

        Raises:
            RuntimeError: When the service has no ``tokens``.

        """
        tokens = self._require_tokens("consume_sign_in_link")
        result = await self._consume_token(
            tokens,
            TokenPurpose.SIGN_IN,
            token,
            failed=lambda reason: SignInLinkFailedEvent(reason=reason),
            address_bound=True,
            refuse=lambda _, data: _other_browser(data, nonce, require_binding),
        )
        if isinstance(result, SignInLinkRefusal):
            await self._emit(SignInLinkFailedEvent(reason="other_browser"))
            return result
        if isinstance(result, _Refused):
            return SignInLinkRefusal(result.status)
        user_id = result.resolved.subject
        await self._emit(SignInLinkConsumedEvent(user_id=user_id))
        return SignInLinkConsumed(user_id, _email_from(result.resolved.data))

    async def request_sign_in_code(self, email: str) -> None:
        """Mail a sign-in code to the account with ``email``, if there is one.

        It answers like :meth:`request_password_reset`.

        Raises:
            IdentityError: ``rate_limited`` when the address is throttled.
            RuntimeError: When the service has no ``otp``.

        """
        otp = self._require_otp("request_sign_in_code")
        normalized = trim_text(email)
        await self._throttle(
            "sign_in_code",
            otp_rate_key(TokenPurpose.SIGN_IN, normalized),
            "too many sign-in code requests",
            lambda retry_after, enforced: SignInCodeRateLimitedEvent(
                email=normalized, retry_after=retry_after, enforced=enforced
            ),
        )
        started_at = time.monotonic()
        user = await self._users.find_by_email(normalized)

        async def unmailed() -> None:
            await self._emit(SignInCodeRequestedEvent(email=normalized))

        if user is None:
            await self._hold_to_floor(started_at, unmailed())
            return
        found = user

        async def mint() -> None:
            to = await self._mail_address(found)
            if to is None:
                await unmailed()
                return

            async def deliver(code: Secret, expires_at: datetime, code_id: str) -> None:
                await self._deliver_code(to, code, found.id, expires_at, code_id)

            await otp.request(
                email=to,
                purpose=TokenPurpose.SIGN_IN,
                on_deliver=deliver,
                subject=found.id,
            )
            await self._emit(SignInCodeRequestedEvent(email=normalized, user_id=found.id))

        await self._hold_to_floor(started_at, self._trap_mint_failure("signin_code", mint))

    async def verify_sign_in_code(self, *, email: str, code: str) -> SignInCodeVerified | None:
        """Check a sign-in code; return the user to sign in, or ``None``.

        An unknown address does the same work and answers ``None``, as does
        an expired code or one whose wrong-guess budget ran out, so the answer
        does not say which accounts exist. Every invalid result is held to the
        failed-sign-in floor from account lookup through failure-event dispatch.
        A success spends the code without waiting for the floor and resets the
        throttle; a throttle reset that raises is logged.

        Raises:
            IdentityError: ``rate_limited`` when the address is throttled.
            RuntimeError: When the service has no ``otp``.

        """
        otp = self._require_otp("verify_sign_in_code")
        normalized = trim_text(email)
        await self._throttle(
            "sign_in_code",
            otp_rate_key(TokenPurpose.SIGN_IN, normalized),
            "too many sign-in code attempts",
            lambda retry_after, enforced: SignInCodeRateLimitedEvent(
                email=normalized, retry_after=retry_after, enforced=enforced
            ),
        )
        started_at = time.monotonic()
        user = await self._users.find_by_email(normalized)
        address = None if user is None else await self._code_address(user)
        result = await otp.verify(
            email=normalized if address is None else address,
            purpose=TokenPurpose.SIGN_IN,
            code=code,
            subject=None if user is None else user.id,
        )
        if user is None or address is None:
            await self._emit(SignInCodeFailedEvent(email=normalized, reason="unknown_email"))
            await self._wait_out_floor(started_at)
            return None
        if result is not VerifyOtpResult.SUCCESS:
            reason: Literal["invalid", "expired", "locked"] = (
                "expired"
                if result is VerifyOtpResult.EXPIRED
                else "locked"
                if result is VerifyOtpResult.LOCKED
                else "invalid"
            )
            await self._emit(SignInCodeFailedEvent(email=normalized, reason=reason))
            await self._wait_out_floor(started_at)
            return None
        try:
            await self._reset_throttle(
                "sign_in_code", otp_rate_key(TokenPurpose.SIGN_IN, normalized)
            )
        except Exception as error:  # noqa: BLE001 - the code is already spent
            self._log_persist_failure("sign-in code throttle reset", error)
        await self._emit(SignInCodeVerifiedEvent(user_id=user.id))
        return SignInCodeVerified(user.id)

    # Throttles, timing and lockout

    async def _throttle(
        self, purpose: _Flow, key: str, message: str, event: RateLimitedEventFactory
    ) -> None:
        await enforce_rate_limit(
            self._rate_limiters[purpose],
            key,
            message=message,
            enforce=self._enforce,
            event=event,
            emit=self._emit,
        )

    async def _reset_throttle(self, purpose: _Flow, key: str) -> None:
        limiter = self._rate_limiters[purpose]
        if limiter is not None:
            await limiter.reset(key)

    async def _equalize_timing(self, password: str) -> None:
        await self._passwords.hash(password)

    async def _wait_out_floor(self, started_at: float) -> None:
        remaining = self._failed_sign_in_floor - timedelta(seconds=time.monotonic() - started_at)
        if remaining > timedelta(0):
            await self._sleep(remaining)

    async def _hold_to_floor(self, started_at: float, work: Coroutine[Any, Any, None]) -> None:
        try:
            await work
        finally:
            await self._wait_out_floor(started_at)

    async def _reject_sign_in(self, started_at: float) -> None:
        await self._wait_out_floor(started_at)

    async def _report_lock(self, user_id: str, identifier: str) -> bool:
        if self._lockout is None:
            return False
        status = await self._lockout.status(user_id)
        if not status.locked:
            return False
        await self._emit_sign_in_locked(user_id, identifier)
        return True

    async def _emit_sign_in_locked(self, user_id: str, identifier: str) -> None:
        await self._emit(
            SignInLockedEvent(user_id=user_id, identifier=identifier, enforced=self._enforce)
        )

    async def _authenticate(
        self, user_id: str, password: str, attempt: _SignInAttempt
    ) -> _AuthenticateOutcome:
        credential = await self._users.get_credential(user_id)
        legacy_hash = None if credential is not None else await self._legacy_credential(user_id)
        if credential is None and not legacy_hash:
            await self._equalize_timing(password)
            return "no_password"
        if not await attempt.admit():
            await self._equalize_timing(password)
            return "refused"
        if credential is not None and await self._passwords.verify(password, credential) is True:
            rehashed = await self._rehash_credential(user_id, password, credential)
            return "authenticated" if rehashed else "wrong_password"
        if not legacy_hash:
            return "wrong_password"
        verifier = find_legacy_verifier(self._legacy_verifiers, legacy_hash)
        check = (
            "rejected"
            if verifier is None
            else await self._try_legacy(verifier, password, legacy_hash)
        )
        if verifier is None or check != "verified":
            await self._equalize_timing(password)
            return "not_checked" if check == "not_checked" else "wrong_password"
        upgraded = await self._upgrade_credential(user_id, password, verifier.id, legacy_hash)
        return "authenticated" if upgraded else "wrong_password"

    async def _legacy_credential(self, user_id: str) -> str | None:
        if not self._legacy_verifiers:
            return None
        return await self._users.get_legacy_credential(user_id)

    @staticmethod
    async def _try_legacy(
        verifier: LegacyPasswordVerifier, password: str, phc: str
    ) -> Literal["verified", "rejected", "not_checked"]:
        try:
            return "verified" if await verifier.verify(password, phc) is True else "rejected"
        except PasswordNotCheckedError:
            return "not_checked"
        except Exception:  # noqa: BLE001 - a failing verifier rejects
            _LOGGER.error("legacy password verifier %s raised", verifier.id)  # noqa: TRY400
            return "rejected"

    async def _rehash_credential(
        self, user_id: str, password: str, credential: PasswordCredential
    ) -> bool:
        if not self._passwords.needs_rehash(credential):
            return True
        try:
            replaced = await self._users.replace_credential(
                user_id, credential, await self._passwords.hash(password)
            )
        except Exception as error:  # noqa: BLE001 - the password was right
            self._log_persist_failure("password rehash", error)
            return True
        return replaced is True or await self._verify_current_credential(user_id, password)

    async def _upgrade_credential(
        self, user_id: str, password: str, verifier_id: str, legacy_credential: str
    ) -> bool:
        try:
            upgraded = await self._users.replace_credential(
                user_id,
                None,
                await self._passwords.hash(password),
                ReplaceCredentialBinding(legacy_credential=legacy_credential),
            )
        except Exception as error:  # noqa: BLE001 - the password was right
            self._log_persist_failure("upgrade-on-login", error)
            return True
        if upgraded is not True:
            return await self._verify_current_credential(user_id, password)
        try:
            await self._users.clear_legacy_credential(user_id)
        except Exception as error:  # noqa: BLE001 - the native credential is written
            self._log_persist_failure("upgrade-on-login", error)
        await self._emit(PasswordUpgradedEvent(user_id=user_id, verifier_id=verifier_id))
        return True

    async def _verify_current_credential(self, user_id: str, password: str) -> bool:
        current = await self._users.get_credential(user_id)
        return current is not None and await self._passwords.verify(password, current) is True

    @staticmethod
    def _log_persist_failure(operation: str, error: BaseException) -> None:
        _LOGGER.error("%s persist failed: %s", operation, _message(error))

    async def _announce_surviving_lock(self, user_id: str, identifier: str) -> None:
        lockout = self._lockout
        if lockout is None:  # pragma: no cover - only reached through a lockout
            return
        status = await lockout.status(user_id)
        if not status.locked:
            return
        await self._emit_lockout(
            user_id,
            identifier,
            LockoutFailureResult(
                failures=status.failures,
                locked=True,
                just_locked=True,
                locked_until=status.locked_until,
            ),
        )

    async def _emit_lockout(
        self, user_id: str, identifier: str, result: LockoutFailureResult
    ) -> None:
        if not result.just_locked:
            return
        await self._emit(
            LockoutEvent(
                user_id=user_id,
                identifier=identifier,
                failures=result.failures,
                locked_until=result.locked_until,
                enforced=self._enforce,
            )
        )

    # Tokens and delivery

    async def _void_passwordless_credentials(
        self, tokens: TokenFlowService, subject: str, email: str | None
    ) -> None:
        await _log_void_failure(
            "sign-in links", lambda: tokens.invalidate(TokenPurpose.SIGN_IN, subject)
        )
        otp = self._otp
        if email and otp is not None:
            await _log_void_failure(
                "sign-in code", lambda: otp.invalidate(email, TokenPurpose.SIGN_IN)
            )

    async def _trap_mint_failure(
        self, flow: _MintFlow, mint: Callable[[], Awaitable[None]]
    ) -> None:
        try:
            await mint()
        except IdentityError:
            raise
        except Exception as error:  # noqa: BLE001 - answered as for an unknown address
            message = _message(error)
            _LOGGER.error(  # noqa: TRY400 - the store's traceback adds nothing
                "%s request could not mint its credential; nothing was sent: %s", flow, message
            )
            await self._emit(CredentialMintFailedEvent(flow=flow, error=message))

    async def _issue_and_deliver(
        self,
        tokens: TokenFlowService,
        *,
        hook: _TokenHook,
        to: str,
        subject: str,
        ttl: timedelta,
        requested: IdentityEvent,
        binding: str | None = None,
    ) -> None:
        data: dict[str, object] = {"email": to}
        if binding is not None:
            data["binding"] = binding
        created = await tokens.create(
            purpose=_DELIVERY_PURPOSES[hook],
            subject=subject,
            data=data,
            ttl=ttl,
            invalidate_existing=True,
        )
        await self._deliver(hook, to, created.token, subject, created.expires_at, binding=binding)
        await self._emit(requested)

    async def _consume_token(
        self,
        tokens: TokenFlowService,
        purpose: TokenPurpose,
        token: str,
        *,
        failed: Callable[[Literal["expired", "invalid"]], IdentityEvent],
        address_bound: bool = False,
        refuse: Callable[[str, Mapping[str, object] | None], R | None] | None = None,
        before_consume: Callable[[str, Mapping[str, object] | None], Awaitable[None]] | None = None,
    ) -> _Refused | _Consumed | R:
        status = await tokens.inspect(purpose, token)
        if status is TokenRefusal.EXPIRED:
            await self._emit(failed("expired"))
            return _Refused("expired")
        if not isinstance(status, ResolvedToken) or (
            address_bound and not await self._still_addressed_to(status.subject, status.data)
        ):
            await self._emit(failed("invalid"))
            return _Refused("invalid")
        refusal = None if refuse is None else refuse(status.subject, status.data)
        if refusal is not None:
            return refusal
        if before_consume is not None:
            await before_consume(status.subject, status.data)
        resolved = await tokens.consume(purpose, token)
        if resolved is None:
            await self._emit(failed("invalid"))
            return _Refused("invalid")
        return _Consumed(resolved)

    async def _code_address(self, user: U) -> str | None:
        try:
            return await self._mail_address(user)
        except Exception as error:  # noqa: BLE001 - answered as an unknown address
            self._log_persist_failure("stored address lookup", error)
            return None

    async def _mail_address(self, user: U) -> str | None:
        stored = self._users.email_of(user)
        value: object = await stored if inspect.isawaitable(stored) else stored
        return value if isinstance(value, str) and trim_text(value) != "" else None

    async def _still_addressed_to(self, subject: str, data: Mapping[str, object] | None) -> bool:
        email = _email_from(data)
        if email is None:
            return True
        found = await self._users.find_by_email(email)
        return found is not None and found.id == subject

    async def _emit(self, event: IdentityEvent) -> None:
        await dispatch_identity_event(self._on_event, "identity", event)

    def _require_tokens(self, method: str) -> TokenFlowService:
        if self._tokens is None:
            raise RuntimeError(f"IdentityService.{method}() requires a `tokens` option")
        return self._tokens

    def _require_otp(self, method: str) -> EmailOtpService:
        if self._otp is None:
            raise RuntimeError(f"IdentityService.{method}() requires an `otp` option")
        return self._otp

    async def _deliver(
        self,
        hook: _TokenHook,
        to: str,
        token: Secret,
        subject: str,
        expires_at: datetime,
        *,
        binding: str | None,
    ) -> None:
        delivery = self._delivery
        send: DeliveryHook | None = None if delivery is None else getattr(delivery, hook)
        if send is None:
            return
        url = (
            None
            if self._base_url is None
            else _with_binding(_URL_BUILDERS[hook](self._base_url, token), binding)
        )
        message = DeliveryMessage(
            to=to, token=token, subject=subject, expires_at=expires_at, url=url, binding=binding
        )
        sender = send

        async def invalidate() -> None:
            if self._tokens is not None:
                await self._tokens.consume(_DELIVERY_PURPOSES[hook], token)

        await self._trap_delivery_failure(_HOOK_NAMES[hook], lambda: sender(message), invalidate)

    async def _deliver_code(
        self, to: str, code: Secret, subject: str, expires_at: datetime, code_id: str
    ) -> None:
        delivery = self._delivery
        send = None if delivery is None else delivery.send_sign_in_code
        if send is None:
            return
        message = CodeDeliveryMessage(to=to, code=code, subject=subject, expires_at=expires_at)
        sender = send

        async def invalidate() -> None:
            if self._otp is not None:
                await self._otp.invalidate_code(code_id)

        await self._trap_delivery_failure("sendSignInCode", lambda: sender(message), invalidate)

    async def _trap_delivery_failure(
        self,
        hook: DeliveryHookName,
        send: Callable[[], Awaitable[None] | None],
        invalidate: Callable[[], Awaitable[None]],
    ) -> None:
        try:
            sent = send()
            if inspect.isawaitable(sent):
                await sent
        except Exception as error:  # noqa: BLE001 - reported, and the credential retired
            message = _message(error)
            invalidated = await self._invalidate_after_failed_delivery(hook, invalidate, message)
            await self._emit(DeliveryFailedEvent(hook=hook, invalidated=invalidated, error=message))

    @staticmethod
    async def _invalidate_after_failed_delivery(
        hook: DeliveryHookName, invalidate: Callable[[], Awaitable[None]], message: str
    ) -> bool:
        try:
            await invalidate()
        except Exception as error:  # noqa: BLE001 - logged loudly: the credential stays live
            _LOGGER.error(  # noqa: TRY400
                "delivery hook %s failed AND the minted credential could not be invalidated; "
                "it stays live until it expires. Send failure: %s Invalidation failure: %s",
                hook,
                message,
                _message(error),
            )
            return False
        _LOGGER.error("delivery hook %s failed; minted credential invalidated: %s", hook, message)
        return True
