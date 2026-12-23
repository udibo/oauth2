"""Passkeys: the stores registered credentials and ceremony challenges live in."""

from __future__ import annotations

import enum
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Protocol

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock

__all__ = [
    "MemoryPasskeyChallengeStore",
    "MemoryPasskeyStore",
    "Passkey",
    "PasskeyAddResult",
    "PasskeyCeremonyKind",
    "PasskeyChallenge",
    "PasskeyChallengeStore",
    "PasskeyStore",
    "PasskeyUse",
]


@dataclass(frozen=True, slots=True, kw_only=True)
class Passkey:
    """A registered WebAuthn credential.

    ``public_key`` is the COSE key as the authenticator sent it; a store
    keeps it byte for byte, post-quantum sizes included.
    """

    credential_id: str
    """The credential id, base64url. Chosen by the registering client, not by the server, so it must
    be unique across every row ``PasskeyStore.find_passkey`` can return.
    """
    user_id: str
    """The account this passkey signs in to."""
    rp_id: str
    """The RP ID the passkey was created under; it can be used only there."""
    public_key: bytes
    """The COSE-encoded public key."""
    sign_count: int
    """The last signature counter seen. Synced passkeys always report ``0``."""
    transports: tuple[str, ...]
    """Transport hints the browser reported (``internal``, ``hybrid``, ``usb``, …)."""
    aaguid: str
    """The authenticator model id the authenticator *claims*. Unattested, so treat it as a display
    hint only — never as a security decision.
    """
    multi_device: bool
    """Whether the passkey may be synced between devices (the backup-eligible flag). ``False`` means
    it is bound to one device or security key.
    """
    backed_up: bool
    """Whether the passkey was synced or backed up when last seen."""
    name: str
    """A label the person can recognize and change."""
    created_at: datetime
    """When it was registered."""
    last_used_at: datetime | None = None
    """When it last signed in, or ``None`` when never."""

    def __post_init__(self) -> None:
        """Copy a mutable key or transport list, so the passkey cannot change after the fact."""
        object.__setattr__(self, "public_key", bytes(self.public_key))
        object.__setattr__(self, "transports", tuple(self.transports))


class PasskeyAddResult(enum.StrEnum):
    """What :meth:`PasskeyStore.add_passkey` did."""

    ADDED = "added"
    DUPLICATE = "duplicate"
    LIMIT_REACHED = "limit_reached"


@dataclass(frozen=True, slots=True)
class PasskeyUse:
    """A verified sign-in with a passkey, recorded against the count it was verified at."""

    previous_sign_count: int
    """The sign count read before verification — the compare-and-set guard."""
    sign_count: int
    """The sign count the authenticator just reported."""
    backed_up: bool
    """The backup state the authenticator just reported."""
    used_at: datetime
    """When the passkey was used."""


class PasskeyStore(Protocol):
    """Registered passkeys, shared by every instance.

    ``add_passkey`` and ``record_use`` must each be atomic: the per-user
    limit and the signature counter hold only if concurrent calls see each
    other's writes.
    """

    async def list_passkeys(self, user_id: str, rp_id: str | None = None, /) -> list[Passkey]:
        """Return the user's passkeys oldest first, for one relying party if ``rp_id`` is set."""
        ...

    async def find_passkey(self, credential_id: str, /) -> Passkey | None:
        """Return the passkey with this credential id, or ``None``."""
        ...

    async def add_passkey(self, passkey: Passkey, limit: int, /) -> PasskeyAddResult:
        """Insert ``passkey`` in one step, unless its id exists or the user holds ``limit``.

        A credential id is unique across users and relying parties.
        """
        ...

    async def record_use(self, credential_id: str, use: PasskeyUse, /) -> bool:
        """Record ``use`` in one step while the stored count is ``use.previous_sign_count``.

        Answer ``False``, changing nothing, for a removed passkey or a count
        another sign-in moved: of concurrent uses at one count, one wins.
        """
        ...

    async def rename_passkey(self, user_id: str, credential_id: str, name: str, /) -> bool:
        """Rename the passkey if ``user_id`` owns it."""
        ...

    async def remove_passkey(self, user_id: str, credential_id: str, /) -> bool:
        """Delete the passkey if ``user_id`` owns it."""
        ...


class MemoryPasskeyStore:
    """Passkeys in memory, for one process, tests and local development."""

    __slots__ = ("_passkeys",)

    def __init__(self) -> None:
        """Create an empty store."""
        self._passkeys: dict[str, Passkey] = {}

    async def list_passkeys(self, user_id: str, rp_id: str | None = None, /) -> list[Passkey]:
        """Return the user's passkeys, oldest first."""
        held = [
            passkey
            for passkey in self._passkeys.values()
            if passkey.user_id == user_id and (rp_id is None or passkey.rp_id == rp_id)
        ]
        return sorted(held, key=lambda passkey: passkey.created_at)

    async def find_passkey(self, credential_id: str, /) -> Passkey | None:
        """Return the passkey, or ``None``."""
        return self._passkeys.get(credential_id)

    async def add_passkey(self, passkey: Passkey, limit: int, /) -> PasskeyAddResult:
        """Insert unless duplicate or over the limit, in one step."""
        if passkey.credential_id in self._passkeys:
            return PasskeyAddResult.DUPLICATE
        held = sum(1 for existing in self._passkeys.values() if existing.user_id == passkey.user_id)
        if held >= limit:
            return PasskeyAddResult.LIMIT_REACHED
        self._passkeys[passkey.credential_id] = passkey
        return PasskeyAddResult.ADDED

    async def record_use(self, credential_id: str, use: PasskeyUse, /) -> bool:
        """Record a use while the count still matches, in one step."""
        passkey = self._passkeys.get(credential_id)
        if passkey is None or passkey.sign_count != use.previous_sign_count:
            return False
        self._passkeys[credential_id] = replace(
            passkey, sign_count=use.sign_count, backed_up=use.backed_up, last_used_at=use.used_at
        )
        return True

    async def rename_passkey(self, user_id: str, credential_id: str, name: str, /) -> bool:
        """Rename one of the user's passkeys."""
        passkey = self._passkeys.get(credential_id)
        if passkey is None or passkey.user_id != user_id:
            return False
        self._passkeys[credential_id] = replace(passkey, name=name)
        return True

    async def remove_passkey(self, user_id: str, credential_id: str, /) -> bool:
        """Delete one of the user's passkeys."""
        passkey = self._passkeys.get(credential_id)
        if passkey is None or passkey.user_id != user_id:
            return False
        del self._passkeys[credential_id]
        return True


class PasskeyCeremonyKind(enum.StrEnum):
    """The WebAuthn ceremony a challenge was issued for."""

    REGISTRATION = "registration"
    AUTHENTICATION = "authentication"


@dataclass(frozen=True, slots=True)
class PasskeyChallenge:
    """A challenge issued for one ceremony, redeemable once before ``expires_at``."""

    challenge: str
    """The base64url challenge the browser must sign."""
    ceremony: PasskeyCeremonyKind
    """Which ceremony issued it; a challenge never crosses ceremonies."""
    rp_id: str
    """The RP ID the ceremony runs under."""
    expires_at: datetime
    """When the challenge is refused."""
    user_id: str | None = None
    """The user the ceremony is bound to: always set for registration, set for authentication only
    when the user was already identified (a second factor or a re-authentication).
    """


class PasskeyChallengeStore(Protocol):
    """Outstanding ceremony challenges, shared by every instance.

    ``take`` must be atomic: a challenge is redeemable once.
    """

    async def put(self, ceremony_id: str, challenge: PasskeyChallenge, /) -> None:
        """Store ``challenge`` for the ceremony."""
        ...

    async def take(self, ceremony_id: str, /) -> PasskeyChallenge | None:
        """Remove and return the ceremony's challenge in one step, or ``None``."""
        ...


class MemoryPasskeyChallengeStore:
    """Challenges in memory, for one process, tests and local development.

    Expired challenges are dropped as new ones arrive.
    """

    __slots__ = ("_challenges", "_clock")

    def __init__(self, *, clock: Clock = SYSTEM_CLOCK) -> None:
        """Create an empty store whose ``clock`` decides when challenges expire."""
        self._clock = clock
        self._challenges: dict[str, PasskeyChallenge] = {}

    async def put(self, ceremony_id: str, challenge: PasskeyChallenge, /) -> None:
        """Store a challenge, dropping expired ones first."""
        now = self._clock.now()
        for expired in [k for k, stored in self._challenges.items() if stored.expires_at <= now]:
            del self._challenges[expired]
        self._challenges[ceremony_id] = challenge

    async def take(self, ceremony_id: str, /) -> PasskeyChallenge | None:
        """Remove and return a challenge."""
        return self._challenges.pop(ceremony_id, None)
