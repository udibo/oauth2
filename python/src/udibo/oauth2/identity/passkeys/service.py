"""The passkey ceremonies: registration, sign-in, and the user's own passkey list."""

from __future__ import annotations

import enum
import functools
import logging
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any, Final, Generic, NotRequired, TypeAlias, TypedDict, TypeVar, cast

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2._url import parse_url
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.crypto import random_token
from udibo.oauth2.identity._enforce import enforce_rate_limit
from udibo.oauth2.identity.errors import IdentityError, IdentityErrorCode
from udibo.oauth2.identity.events import (
    IdentityEvent,
    IdentityEventHook,
    PasskeyRegisteredEvent,
    PasskeyRegistrationFailedEvent,
    PasskeyRegistrationFailureReason,
    PasskeyRemovedEvent,
    PasskeyRenamedEvent,
    PasskeyVerifyFailedEvent,
    PasskeyVerifyFailureReason,
    PasskeyVerifyRateLimitedEvent,
    PasskeyVerifySucceededEvent,
    dispatch_identity_event,
)
from udibo.oauth2.identity.passkeys import _webauthn
from udibo.oauth2.identity.passkeys._algorithms import (
    DEFAULT_PASSKEY_ALGORITHMS,
    PasskeyAlgorithm,
)
from udibo.oauth2.identity.passkeys.store import (
    Passkey,
    PasskeyAddResult,
    PasskeyCeremonyKind,
    PasskeyChallenge,
    PasskeyChallengeStore,
    PasskeyStore,
    PasskeyUse,
)
from udibo.oauth2.identity.protection import ProtectionMode
from udibo.oauth2.identity.rate_limit import RateLimiter
from udibo.oauth2.text import trim_text

__all__ = [
    "DEFAULT_PASSKEY_CHALLENGE_TTL",
    "DEFAULT_PASSKEY_LIMIT",
    "PASSKEY_AMR",
    "PasskeyAuthenticationOptions",
    "PasskeyAuthenticationResponse",
    "PasskeyAuthenticatorSelection",
    "PasskeyCeremony",
    "PasskeyCredentialDescriptor",
    "PasskeyCredentialParameter",
    "PasskeyRegistered",
    "PasskeyRegistration",
    "PasskeyRegistrationFailureReason",
    "PasskeyRegistrationOptions",
    "PasskeyRegistrationRefused",
    "PasskeyRegistrationResponse",
    "PasskeyRejected",
    "PasskeyRelyingParty",
    "PasskeyRelyingPartyEntity",
    "PasskeyService",
    "PasskeyUser",
    "PasskeyUserEntity",
    "PasskeyUserVerification",
    "PasskeyVerification",
    "PasskeyVerified",
]

_LOGGER: Final = logging.getLogger("udibo.oauth2.identity")

PASSKEY_AMR: Final = "pop"
"""The RFC 8176 ``amr`` value a passkey sign-in contributes (proof of possession)."""

DEFAULT_PASSKEY_LIMIT: Final = 25
"""The most passkeys one user may register by default."""

DEFAULT_PASSKEY_CHALLENGE_TTL: Final = timedelta(minutes=5)
"""How long a ceremony stays open by default; also the timeout sent to the browser."""

_MAX_NAME_LENGTH: Final = 64
_MAX_USER_HANDLE_BYTES: Final = 64
_MAX_CREDENTIAL_ID_CHARS: Final = 1366
_BASE64URL: Final = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_PUBLIC_KEY: Final = "public-key"

OptionsT = TypeVar("OptionsT")


class PasskeyUserVerification(enum.StrEnum):
    """Whether a ceremony asks for user verification or requires it."""

    PREFERRED = "preferred"
    REQUIRED = "required"


def _is_serialised_origin(origin: object) -> bool:
    if not isinstance(origin, str):
        return False
    url = parse_url(origin)
    return url is not None and url.protocol in ("https:", "http:") and url.origin == origin


def _secure_origin_host(origin: object) -> str | None:
    url = parse_url(origin) if isinstance(origin, str) else None
    if url is None or url.origin != origin:
        return None
    host = url.hostname
    secure = url.protocol == "https:" or (
        url.protocol == "http:" and (host == "localhost" or host.endswith(".localhost"))
    )
    return host if secure else None


def _is_secure_origin(origin: object) -> bool:
    return _secure_origin_host(origin) is not None


def _is_relying_party_origin(origin: object, rp_id: str) -> bool:
    host = _secure_origin_host(origin)
    rp = rp_id.lower()
    return host is not None and (host == rp or host.endswith(f".{rp}"))


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyRelyingParty:
    """The site passkeys are registered for.

    Attributes:
        id: The relying party id, a registrable domain such as ``example.com``.
        name: The name a passkey manager shows.
        origins: The origins a ceremony may come from, such as
            ``https://login.example.com``.
        top_origins: The top-level origins allowed to embed a cross-origin
            ceremony; none by default, so a cross-origin ceremony is refused.
        related_origins: Origins on other domains that use this id through
            WebAuthn related origin requests, such as
            ``https://login.shop.example`` for the id ``login.example.com``. A
            response from one is accepted like one from ``origins``. Browsers
            allow it only when ``https://{id}/.well-known/webauthn`` lists the
            origin, so publish that document with the same list. None by
            default.

    """

    id: str
    name: str
    origins: tuple[str, ...]
    top_origins: tuple[str, ...] = ()
    related_origins: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Freeze the origin lists and check them.

        Raises:
            ValueError: Without an id or an origin, given one string in place
                of a list of origins, when an origin is not a serialised https
                origin (or http on ``localhost`` or a ``*.localhost`` host) on
                the id or a subdomain of it, when a related origin is not a
                serialised https origin (or http on ``localhost`` or a
                ``*.localhost`` host), or when a top origin is not a
                serialised http or https origin.

        """
        if (
            isinstance(self.origins, str)  # pyright: ignore[reportUnnecessaryIsInstance]
            or isinstance(self.top_origins, str)  # pyright: ignore[reportUnnecessaryIsInstance]
            or isinstance(self.related_origins, str)  # pyright: ignore[reportUnnecessaryIsInstance]
        ):
            raise ValueError(
                "relying_party origins, top_origins and related_origins take a list of origins"
            )
        object.__setattr__(self, "origins", tuple(self.origins))
        object.__setattr__(self, "top_origins", tuple(self.top_origins))
        object.__setattr__(self, "related_origins", tuple(self.related_origins))
        if not self.id or not self.origins:
            raise ValueError("relying_party needs an id and at least one origin")
        for origin in self.origins:
            if not _is_relying_party_origin(origin, self.id):
                raise ValueError(
                    "relying_party.origins must hold serialised https origins (or "
                    f"http on localhost or *.localhost) on the id or a subdomain of it: {origin!r}"
                )
        for origin in self.related_origins:
            if not _is_secure_origin(origin):
                raise ValueError(
                    "relying_party.related_origins must hold serialised https origins (or "
                    f"http on localhost or *.localhost): {origin!r}"
                )
        for origin in self.top_origins:
            if not _is_serialised_origin(origin):
                raise ValueError(
                    "relying_party.top_origins must hold serialised origins such as "
                    f"https://app.example.net: {origin!r}"
                )


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyUser:
    """The account a passkey is registered for.

    Attributes:
        id: The user id, 1 to 64 UTF-8 bytes; it becomes the WebAuthn user handle.
        name: The account name a passkey manager shows, such as an email.
        display_name: A friendlier name; ``name`` when ``None``.

    """

    id: str
    name: str
    display_name: str | None = None


class PasskeyRelyingPartyEntity(TypedDict):
    """``PublicKeyCredentialRpEntity``: the site, as registration options name it."""

    name: str
    """The site's display name."""
    id: str
    """The relying party id, a registrable domain."""


class PasskeyUserEntity(TypedDict):
    """``PublicKeyCredentialUserEntityJSON``: the account, with ``id`` base64url-encoded."""

    id: str
    """The base64url user handle."""
    name: str
    """The account name, such as an email address."""
    displayName: str
    """The name shown to the user."""


class PasskeyCredentialParameter(TypedDict):
    """``PublicKeyCredentialParameters``: one signature algorithm offered, by COSE id."""

    alg: int
    """The COSE algorithm id."""
    type: str
    """Always ``public-key``."""


class PasskeyCredentialDescriptor(TypedDict):
    """``PublicKeyCredentialDescriptorJSON``: a passkey to exclude or allow."""

    id: str
    """The base64url credential id."""
    type: str
    """Always ``public-key``."""
    transports: list[str]
    """Transport hints stored with the passkey."""


class PasskeyAuthenticatorSelection(TypedDict):
    """``AuthenticatorSelectionCriteria``: what kind of authenticator to use."""

    residentKey: str
    """Whether a discoverable credential is ``required``, ``preferred`` or ``discouraged``."""
    requireResidentKey: bool
    """Whether a discoverable credential is required (the Level 1 form of ``residentKey``)."""
    userVerification: str
    """``required``, ``preferred`` or ``discouraged``."""


class PasskeyRegistrationOptions(TypedDict):
    """``PublicKeyCredentialCreationOptionsJSON``: send it to the browser as JSON."""

    challenge: str
    """The base64url challenge to sign."""
    rp: PasskeyRelyingPartyEntity
    """The relying party."""
    user: PasskeyUserEntity
    """The account the passkey is created for."""
    pubKeyCredParams: list[PasskeyCredentialParameter]
    """The signature algorithms accepted, most preferred first."""
    timeout: int
    """How long the browser waits, in milliseconds."""
    attestation: str
    """The attestation conveyance preference; ``none``."""
    excludeCredentials: list[PasskeyCredentialDescriptor]
    """The user's existing passkeys, so an authenticator does not register twice."""
    authenticatorSelection: PasskeyAuthenticatorSelection
    """What kind of authenticator to use."""
    extensions: dict[str, object]
    """Client extension inputs, such as ``credProps``."""
    hints: list[str]
    """Hints for the browser's UI, such as ``client-device`` or ``hybrid``."""


class PasskeyAuthenticationOptions(TypedDict):
    """``PublicKeyCredentialRequestOptionsJSON``: send it to the browser as JSON."""

    rpId: str
    """The relying party id the passkey must belong to."""
    challenge: str
    """The base64url challenge to sign."""
    allowCredentials: NotRequired[list[PasskeyCredentialDescriptor]]
    """The user's passkeys, when signing in a known user; absent for a discoverable sign-in."""
    timeout: int
    """How long the browser waits, in milliseconds."""
    userVerification: str
    """``required``, ``preferred`` or ``discouraged``."""


PasskeyRegistrationResponse: TypeAlias = Mapping[str, Any]
"""The browser's ``RegistrationResponseJSON``, parsed from JSON; untrusted."""

PasskeyAuthenticationResponse: TypeAlias = Mapping[str, Any]
"""The browser's ``AuthenticationResponseJSON``, parsed from JSON; untrusted."""


@dataclass(frozen=True, slots=True)
class PasskeyCeremony(Generic[OptionsT]):
    """A started ceremony.

    Attributes:
        ceremony_id: Keep it server-side, such as in an HttpOnly cookie, and
            pass it back to finish the ceremony.
        options: Send them to the browser.

    """

    ceremony_id: str = field(repr=False)
    options: OptionsT


@dataclass(frozen=True, slots=True)
class PasskeyRegistered:
    """A stored passkey, and whether the authenticator verified the user."""

    passkey: Passkey
    """The passkey as stored."""
    user_verified: bool
    """Whether the authenticator verified the user (UV flag)."""


@dataclass(frozen=True, slots=True)
class PasskeyRegistrationRefused:
    """A refused registration."""

    reason: PasskeyRegistrationFailureReason
    """Why the registration was refused."""


PasskeyRegistration: TypeAlias = PasskeyRegistered | PasskeyRegistrationRefused
"""What :meth:`PasskeyService.finish_registration` answers."""


@dataclass(frozen=True, slots=True)
class PasskeyVerified:
    """An accepted sign-in.

    Attributes:
        user_id: The user to sign in.
        passkey: The passkey as stored after this use.
        user_verified: Whether the authenticator verified the user (PIN or
            biometric); the application decides whether that satisfies MFA.

    """

    user_id: str
    passkey: Passkey
    user_verified: bool


@dataclass(frozen=True, slots=True)
class PasskeyRejected:
    """A refused sign-in."""

    reason: PasskeyVerifyFailureReason
    """Why the sign-in was refused."""


PasskeyVerification: TypeAlias = PasskeyVerified | PasskeyRejected
"""What :meth:`PasskeyService.finish_authentication` answers."""


@functools.cache
def _ml_dsa_supported(algorithm: PasskeyAlgorithm) -> bool:
    generate = {
        PasskeyAlgorithm.ML_DSA_44: mldsa.MLDSA44PrivateKey.generate,
        PasskeyAlgorithm.ML_DSA_65: mldsa.MLDSA65PrivateKey.generate,
        PasskeyAlgorithm.ML_DSA_87: mldsa.MLDSA87PrivateKey.generate,
    }.get(algorithm)
    if generate is None:
        return True
    try:
        generate()
    except UnsupportedAlgorithm:
        return False
    return True


def _algorithms(algorithms: Sequence[PasskeyAlgorithm]) -> tuple[PasskeyAlgorithm, ...]:
    if isinstance(algorithms, str) or not algorithms:
        raise ValueError("algorithms must list at least one passkey algorithm")
    checked: list[PasskeyAlgorithm] = []
    for algorithm in algorithms:
        try:
            known = PasskeyAlgorithm(algorithm)
        except ValueError:
            raise ValueError(f"unsupported passkey algorithm: {algorithm!r}") from None
        if known in checked:
            raise ValueError(f"passkey algorithm listed twice: {known}")
        if not _ml_dsa_supported(known):
            raise ValueError(
                f"passkey algorithm {known} needs an OpenSSL that implements ML-DSA (3.5 or later)"
            )
        checked.append(known)
    return tuple(checked)


def _normalize_name(name: str | None) -> str:
    trimmed = trim_text(name or "")[:_MAX_NAME_LENGTH]
    return trimmed or "Passkey"


def _credential_id_of(response: Mapping[str, Any]) -> str | None:
    value = response.get("id")
    if (
        isinstance(value, str)
        and 0 < len(value) <= _MAX_CREDENTIAL_ID_CHARS
        and set(value) <= _BASE64URL
        and _webauthn.is_canonical_base64url(value)
    ):
        return value
    return None


def _user_handle_matches(inner: Mapping[str, Any], user_id: str) -> bool:
    if "userHandle" not in inner:
        return True
    handle = inner["userHandle"]
    if not isinstance(handle, str):
        return False
    return handle == "" or handle == encode_base64url(user_id.encode("utf-8"))


def _text(mapping: Mapping[str, Any], key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str):
        raise _webauthn.Invalid
    return value


def _inner(response: Mapping[str, Any]) -> Mapping[str, Any]:
    if not isinstance(response, Mapping):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise _webauthn.Invalid
    inner = response.get("response")
    if not isinstance(inner, Mapping):
        raise _webauthn.Invalid
    return cast("Mapping[str, Any]", inner)


def _registration_input(response: Mapping[str, Any]) -> _webauthn.RegistrationInput:
    inner = _inner(response)
    transports = inner.get("transports", [])
    if not isinstance(transports, list) or not all(
        isinstance(item, str)
        for item in cast("list[object]", transports)  # pyright: ignore[reportUnnecessaryCast]
    ):
        raise _webauthn.Invalid
    return _webauthn.RegistrationInput(
        id=_text(response, "id"),
        raw_id=_text(response, "rawId"),
        type=_text(response, "type"),
        client_data_json=_text(inner, "clientDataJSON"),
        attestation_object=_text(inner, "attestationObject"),
        transports=cast("list[str]", transports),
    )


def _assertion_input(response: Mapping[str, Any]) -> _webauthn.AssertionInput:
    inner = _inner(response)
    return _webauthn.AssertionInput(
        id=_text(response, "id"),
        raw_id=_text(response, "rawId"),
        type=_text(response, "type"),
        client_data_json=_text(inner, "clientDataJSON"),
        authenticator_data=_text(inner, "authenticatorData"),
        signature=_text(inner, "signature"),
    )


class PasskeyService:
    """Passkey (WebAuthn) registration and sign-in over app-owned stores.

    The policy: no attestation; discoverable credentials, so sign-in needs no
    identifier and lists no credentials for an unknown user; user
    verification preferred and reported (or required); single-use
    challenges; a per-user cap; sign-count clone detection; rate limiting;
    and ``passkey.*`` events. Verification is this library's own, on
    pyca/cryptography, as ``spec/passkeys.yaml`` describes.

    Example:
        >>> import asyncio
        >>> from udibo.oauth2.identity.passkeys import (
        ...     MemoryPasskeyChallengeStore,
        ...     MemoryPasskeyStore,
        ...     PasskeyRelyingParty,
        ...     PasskeyService,
        ...     PasskeyUser,
        ... )
        >>> passkeys = PasskeyService(
        ...     store=MemoryPasskeyStore(), challenges=MemoryPasskeyChallengeStore()
        ... )
        >>> site = PasskeyRelyingParty(
        ...     id="login.example.com", name="Example", origins=("https://login.example.com",)
        ... )
        >>> ceremony = asyncio.run(passkeys.start_registration(
        ...     relying_party=site, user=PasskeyUser(id="user-1", name="ada@example.com")
        ... ))
        >>> ceremony.options["rp"]
        {'name': 'Example', 'id': 'login.example.com'}

    """

    __slots__ = (
        "_algorithms",
        "_challenge_ttl",
        "_challenges",
        "_clock",
        "_enforce",
        "_max_passkeys",
        "_on_event",
        "_rate_limiter",
        "_store",
        "_user_verification",
    )

    def __init__(
        self,
        *,
        store: PasskeyStore,
        challenges: PasskeyChallengeStore,
        max_passkeys_per_user: int = DEFAULT_PASSKEY_LIMIT,
        challenge_ttl: timedelta = DEFAULT_PASSKEY_CHALLENGE_TTL,
        algorithms: Sequence[PasskeyAlgorithm] = DEFAULT_PASSKEY_ALGORITHMS,
        rate_limiter: RateLimiter | None = None,
        protection_mode: ProtectionMode = ProtectionMode.ENFORCE,
        on_event: IdentityEventHook | None = None,
        clock: Clock = SYSTEM_CLOCK,
        user_verification: PasskeyUserVerification = PasskeyUserVerification.PREFERRED,
    ) -> None:
        """Create the service.

        Args:
            store: Registered passkeys.
            challenges: Outstanding ceremony challenges.
            max_passkeys_per_user: The most passkeys one user may register.
            challenge_ttl: How long a ceremony stays open, a whole number of
                milliseconds; also the timeout the browser is sent.
            algorithms: The signature algorithms new passkeys may use, most
                preferred first. Passkeys already stored keep signing in.
            rate_limiter: Throttles sign-in attempts per user, or per
                ``rate_limit_key`` for a sign-in without a known user.
            protection_mode: Whether the rate limit refuses or only reports.
            on_event: Receives every ``passkey.*`` event.
            clock: Times challenges and passkey use.
            user_verification: ``REQUIRED`` refuses a ceremony whose
                authenticator did not verify the user, which locks out
                stored passkeys whose authenticator cannot.

        Raises:
            ValueError: For a limit below 1, a TTL that is not a positive
                whole number of milliseconds, an empty, unknown, repeated or
                unsupported algorithm, or an unknown mode.

        """
        if isinstance(max_passkeys_per_user, bool) or not isinstance(max_passkeys_per_user, int):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("max_passkeys_per_user must be a positive integer")
        if max_passkeys_per_user <= 0:
            raise ValueError("max_passkeys_per_user must be a positive integer")
        if (
            not isinstance(challenge_ttl, timedelta)  # pyright: ignore[reportUnnecessaryIsInstance]
            or challenge_ttl <= timedelta(0)
            or challenge_ttl % timedelta(milliseconds=1)
        ):
            raise ValueError("challenge_ttl must be a positive whole number of milliseconds")
        self._store = store
        self._challenges = challenges
        self._max_passkeys = max_passkeys_per_user
        self._challenge_ttl = challenge_ttl
        self._algorithms = _algorithms(algorithms)
        self._rate_limiter = rate_limiter
        self._enforce = ProtectionMode(protection_mode) is ProtectionMode.ENFORCE
        self._on_event = on_event
        self._clock = clock
        self._user_verification = PasskeyUserVerification(user_verification)

    @property
    def max_passkeys_per_user(self) -> int:
        """The most passkeys one user may register."""
        return self._max_passkeys

    @property
    def _timeout_ms(self) -> int:
        return self._challenge_ttl // timedelta(milliseconds=1)

    # Registration

    async def start_registration(
        self, *, relying_party: PasskeyRelyingParty, user: PasskeyUser
    ) -> PasskeyCeremony[PasskeyRegistrationOptions]:
        """Start registering a passkey for a signed-in user.

        Raises:
            ValueError: When ``user.id`` is not 1 to 64 UTF-8 bytes.
            IdentityError: ``passkey_limit_reached`` when the user is at the cap.

        """
        try:
            handle = user.id.encode("utf-8")
        except UnicodeEncodeError:
            handle = b""
        if not 0 < len(handle) <= _MAX_USER_HANDLE_BYTES:
            raise ValueError("user.id must be 1 to 64 UTF-8 bytes")
        existing = await self._store.list_passkeys(user.id, None)
        if len(existing) >= self._max_passkeys:
            raise IdentityError(
                IdentityErrorCode.PASSKEY_LIMIT_REACHED,
                f"a user may register at most {self._max_passkeys} passkeys",
            )
        challenge = encode_base64url(secrets.token_bytes(32))
        options: PasskeyRegistrationOptions = {
            "challenge": challenge,
            "rp": {"name": relying_party.name, "id": relying_party.id},
            "user": {
                "id": encode_base64url(handle),
                "name": user.name,
                "displayName": user.name if user.display_name is None else user.display_name,
            },
            "pubKeyCredParams": [
                {"alg": algorithm.cose_id, "type": _PUBLIC_KEY} for algorithm in self._algorithms
            ],
            "timeout": self._timeout_ms,
            "attestation": "none",
            "excludeCredentials": [
                _descriptor(passkey) for passkey in existing if passkey.rp_id == relying_party.id
            ],
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": True,
                "userVerification": self._user_verification.value,
            },
            "extensions": {"credProps": True},
            "hints": [],
        }
        ceremony_id = await self._put_challenge(
            challenge, PasskeyCeremonyKind.REGISTRATION, relying_party, user.id
        )
        return PasskeyCeremony(ceremony_id, options)

    async def finish_registration(
        self,
        *,
        relying_party: PasskeyRelyingParty,
        ceremony_id: str,
        user_id: str,
        response: PasskeyRegistrationResponse,
        name: str | None = None,
    ) -> PasskeyRegistration:
        """Verify the browser's response and store the new passkey.

        ``name`` is trimmed and cut to 64 characters; an empty one becomes
        ``Passkey``. Any attestation statement is ignored, and the passkey is
        stored unattested.
        """
        challenge = await self._take_challenge(ceremony_id)
        if challenge is None:
            return await self._registration_failed(
                user_id, PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE
            )
        if (
            challenge.ceremony is not PasskeyCeremonyKind.REGISTRATION
            or challenge.rp_id != relying_party.id
            or challenge.user_id != user_id
        ):
            return await self._registration_failed(
                user_id, PasskeyRegistrationFailureReason.INVALID
            )
        try:
            verified = _webauthn.verify_registration(
                _registration_input(response),
                self._expected(challenge.challenge, relying_party),
                self._algorithms,
            )
        except _webauthn.Invalid:
            return await self._registration_failed(
                user_id, PasskeyRegistrationFailureReason.INVALID
            )
        passkey = Passkey(
            credential_id=verified.credential_id,
            user_id=user_id,
            rp_id=relying_party.id,
            public_key=verified.public_key,
            sign_count=verified.sign_count,
            transports=verified.transports,
            aaguid=verified.aaguid,
            multi_device=verified.multi_device,
            backed_up=verified.backed_up,
            name=_normalize_name(name),
            created_at=self._clock.now(),
            last_used_at=None,
        )
        added = await self._store.add_passkey(passkey, self._max_passkeys)
        if added != PasskeyAddResult.ADDED:
            if added == PasskeyAddResult.DUPLICATE:
                return await self._registration_failed(
                    user_id, PasskeyRegistrationFailureReason.DUPLICATE
                )
            if added == PasskeyAddResult.LIMIT_REACHED:
                return await self._registration_failed(
                    user_id, PasskeyRegistrationFailureReason.LIMIT_REACHED
                )
            raise TypeError(f"PasskeyStore.add_passkey answered {added!r}")
        await self._emit(
            PasskeyRegisteredEvent(
                user_id=user_id,
                credential_id=passkey.credential_id,
                multi_device=passkey.multi_device,
            )
        )
        return PasskeyRegistered(passkey, verified.user_verified)

    # Sign-in

    async def start_authentication(
        self, *, relying_party: PasskeyRelyingParty, user_id: str | None = None
    ) -> PasskeyCeremony[PasskeyAuthenticationOptions]:
        """Start a passkey sign-in.

        Without ``user_id`` the options list no credentials (a discoverable
        sign-in), so they say nothing about which accounts exist. With it,
        they list the user's passkeys for this relying party, as for a second
        factor.

        Raises:
            IdentityError: ``passkey_not_registered`` when ``user_id`` has no
                passkey for this relying party.

        """
        challenge = encode_base64url(secrets.token_bytes(32))
        options: PasskeyAuthenticationOptions = {
            "rpId": relying_party.id,
            "challenge": challenge,
            "timeout": self._timeout_ms,
            "userVerification": self._user_verification.value,
        }
        if user_id is not None:
            passkeys = await self._store.list_passkeys(user_id, relying_party.id)
            if not passkeys:
                raise IdentityError(
                    IdentityErrorCode.PASSKEY_NOT_REGISTERED,
                    "the user has no passkey for this relying party",
                )
            options["allowCredentials"] = [_descriptor(passkey) for passkey in passkeys]
        ceremony_id = await self._put_challenge(
            challenge, PasskeyCeremonyKind.AUTHENTICATION, relying_party, user_id
        )
        return PasskeyCeremony(ceremony_id, options)

    async def finish_authentication(  # noqa: PLR0911 - one return per refusal
        self,
        *,
        relying_party: PasskeyRelyingParty,
        ceremony_id: str,
        response: PasskeyAuthenticationResponse,
        user_id: str | None = None,
        rate_limit_key: str | None = None,
    ) -> PasskeyVerification:
        """Verify a sign-in response and record the passkey's use.

        Pass ``user_id`` when the user is already known (a second factor):
        the passkey must be theirs. A discoverable sign-in is throttled per
        ``rate_limit_key`` (such as the client's address) when one is given.

        Raises:
            IdentityError: ``rate_limited`` when attempts are throttled.

        """
        challenge = await self._take_challenge(ceremony_id)
        credential_id = (
            _credential_id_of(response)
            if isinstance(response, Mapping)  # pyright: ignore[reportUnnecessaryIsInstance]
            else None
        )
        bound_user_id = None if challenge is None else challenge.user_id
        throttled_user_id = bound_user_id if user_id is None else user_id
        rate_key = (
            f"passkey:verify:{throttled_user_id}"
            if throttled_user_id is not None
            else f"passkey:verify:anonymous:{rate_limit_key}"
            if rate_limit_key is not None
            else None
        )
        if rate_key is not None:
            await self._throttle(rate_key, throttled_user_id, credential_id)
        if challenge is None:
            return await self._verify_failed(
                PasskeyVerifyFailureReason.EXPIRED_CHALLENGE, credential_id, user_id
            )
        if (
            challenge.ceremony is not PasskeyCeremonyKind.AUTHENTICATION
            or challenge.rp_id != relying_party.id
            or (user_id is not None and bound_user_id != user_id)
        ):
            return await self._verify_failed(
                PasskeyVerifyFailureReason.INVALID, credential_id, throttled_user_id
            )
        passkey = None if credential_id is None else await self._store.find_passkey(credential_id)
        if passkey is None or passkey.rp_id != relying_party.id:
            return await self._verify_failed(
                PasskeyVerifyFailureReason.UNKNOWN_PASSKEY, credential_id, bound_user_id
            )
        if bound_user_id is not None and passkey.user_id != bound_user_id:
            # Name the account the ceremony was for, not the credential's
            # owner, so audit and lockout hooks charge the right user.
            return await self._verify_failed(
                PasskeyVerifyFailureReason.INVALID, credential_id, bound_user_id
            )
        try:
            if not _user_handle_matches(_inner(response), passkey.user_id):
                return await self._verify_failed(
                    PasskeyVerifyFailureReason.INVALID, credential_id, passkey.user_id
                )
            assertion = _assertion_input(response)
            verified = _webauthn.verify_assertion(
                assertion, self._expected(challenge.challenge, relying_party), passkey.public_key
            )
        except _webauthn.Invalid:
            return await self._verify_failed(
                PasskeyVerifyFailureReason.INVALID, credential_id, passkey.user_id
            )
        if verified.multi_device != passkey.multi_device:
            return await self._verify_failed(
                PasskeyVerifyFailureReason.INVALID, credential_id, passkey.user_id
            )
        if (
            verified.sign_count > 0 or passkey.sign_count > 0
        ) and verified.sign_count <= passkey.sign_count:
            return await self._verify_failed(
                PasskeyVerifyFailureReason.SIGN_COUNT, credential_id, passkey.user_id
            )
        used_at = self._clock.now()
        recorded = await self._store.record_use(
            passkey.credential_id,
            PasskeyUse(
                previous_sign_count=passkey.sign_count,
                sign_count=verified.sign_count,
                backed_up=verified.backed_up,
                used_at=used_at,
            ),
        )
        if recorded is not True:
            return await self._verify_failed(
                PasskeyVerifyFailureReason.REPLAYED, credential_id, passkey.user_id
            )
        if rate_key is not None:
            await self._reset_throttle(rate_key)
        await self._emit(
            PasskeyVerifySucceededEvent(
                user_id=passkey.user_id,
                credential_id=passkey.credential_id,
                user_verified=verified.user_verified,
            )
        )
        return PasskeyVerified(
            passkey.user_id,
            replace(
                passkey,
                sign_count=verified.sign_count,
                backed_up=verified.backed_up,
                last_used_at=used_at,
            ),
            verified.user_verified,
        )

    # Management

    async def list_passkeys(self, user_id: str, rp_id: str | None = None) -> list[Passkey]:
        """The user's passkeys, optionally for one relying party."""
        return await self._store.list_passkeys(user_id, rp_id)

    async def rename_passkey(self, user_id: str, credential_id: str, name: str) -> bool:
        """Rename one of the user's passkeys; ``False`` when it is not theirs."""
        renamed = await self._store.rename_passkey(user_id, credential_id, _normalize_name(name))
        if renamed is True:
            await self._emit(PasskeyRenamedEvent(user_id=user_id, credential_id=credential_id))
        return renamed is True

    async def remove_passkey(self, user_id: str, credential_id: str) -> bool:
        """Remove one of the user's passkeys; ``False`` when it is not theirs."""
        removed = await self._store.remove_passkey(user_id, credential_id)
        if removed is True:
            await self._emit(PasskeyRemovedEvent(user_id=user_id, credential_id=credential_id))
        return removed is True

    # Internals

    def _expected(self, challenge: str, relying_party: PasskeyRelyingParty) -> _webauthn.Expected:
        return _webauthn.Expected(
            challenge=challenge,
            origins=relying_party.origins + relying_party.related_origins,
            top_origins=relying_party.top_origins,
            rp_id=relying_party.id,
            require_user_verification=self._user_verification is PasskeyUserVerification.REQUIRED,
        )

    async def _put_challenge(
        self,
        challenge: str,
        ceremony: PasskeyCeremonyKind,
        relying_party: PasskeyRelyingParty,
        user_id: str | None,
    ) -> str:
        ceremony_id = random_token(32)
        await self._challenges.put(
            ceremony_id,
            PasskeyChallenge(
                challenge=challenge,
                ceremony=ceremony,
                rp_id=relying_party.id,
                expires_at=self._clock.now() + self._challenge_ttl,
                user_id=user_id,
            ),
        )
        return ceremony_id

    async def _take_challenge(self, ceremony_id: str) -> PasskeyChallenge | None:
        if not isinstance(ceremony_id, str) or not ceremony_id:  # pyright: ignore[reportUnnecessaryIsInstance]
            return None
        challenge = await self._challenges.take(ceremony_id)
        if challenge is None or challenge.expires_at <= self._clock.now():
            return None
        return challenge

    async def _registration_failed(
        self, user_id: str, reason: PasskeyRegistrationFailureReason
    ) -> PasskeyRegistrationRefused:
        await self._emit(PasskeyRegistrationFailedEvent(user_id=user_id, reason=reason))
        return PasskeyRegistrationRefused(reason)

    async def _verify_failed(
        self,
        reason: PasskeyVerifyFailureReason,
        credential_id: str | None,
        user_id: str | None,
    ) -> PasskeyRejected:
        await self._emit(
            PasskeyVerifyFailedEvent(reason=reason, user_id=user_id, credential_id=credential_id)
        )
        return PasskeyRejected(reason)

    async def _throttle(self, key: str, user_id: str | None, credential_id: str | None) -> None:
        def event(retry_after: timedelta, enforced: bool) -> PasskeyVerifyRateLimitedEvent:
            return PasskeyVerifyRateLimitedEvent(
                retry_after=retry_after,
                enforced=enforced,
                user_id=user_id,
                credential_id=credential_id,
            )

        await enforce_rate_limit(
            self._rate_limiter,
            key,
            message="too many passkey attempts",
            enforce=self._enforce,
            event=event,
            emit=self._emit,
        )

    async def _reset_throttle(self, key: str) -> None:
        if self._rate_limiter is None:
            return
        try:
            await self._rate_limiter.reset(key)
        except Exception as error:  # noqa: BLE001 - the sign-in already succeeded
            _LOGGER.error(  # noqa: TRY400 - the backend's traceback adds nothing
                "passkey rate-limit reset failed; the window stays filled until it lapses: %s",
                error,
            )

    async def _emit(self, event: IdentityEvent) -> None:
        await dispatch_identity_event(self._on_event, "passkeys", event)


def _descriptor(passkey: Passkey) -> PasskeyCredentialDescriptor:
    return {
        "id": passkey.credential_id,
        "type": _PUBLIC_KEY,
        "transports": list(passkey.transports),
    }
