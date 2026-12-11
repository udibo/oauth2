"""The MFA store: TOTP credentials and recovery codes, shared by every instance."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Protocol

from udibo.oauth2.secret import Secret

__all__ = ["MemoryMfaStore", "MfaStore", "MfaTotpRecord"]


@dataclass(frozen=True, slots=True, eq=False)
class MfaTotpRecord:
    """A user's TOTP credential, the last time step it accepted, and any enrollment in progress.

    Records do not compare with ``==``: their secrets compare only in
    constant time, with :meth:`Secret.equals`.
    """

    secret_base32: Secret | None = None
    """The active, confirmed secret. Absent until enrollment is confirmed."""
    last_step: int | None = None
    """The highest time-step counter a code has been accepted for — the replay guard. Present
    whenever ``secret_base32`` is.
    """
    pending_secret_base32: Secret | None = None
    """A generated-but-unconfirmed secret awaiting ``MfaService.confirm_enrollment``."""


class MfaStore(Protocol):
    """TOTP credentials and recovery-code hashes, shared by every instance.

    ``activate_totp``, ``advance_last_step`` and ``consume_recovery_hash``
    must each be atomic: a pending secret, a time step and a recovery code
    are each spendable once.
    """

    async def get_totp(self, user_id: str, /) -> MfaTotpRecord | None:
        """Return the user's TOTP record, or ``None`` when there is none."""
        ...

    async def set_pending_totp(self, user_id: str, secret_base32: Secret, /) -> None:
        """Start an enrollment, replacing any pending secret and keeping an active one.

        Store ``secret_base32.expose()``, never ``str(secret_base32)``, which
        is the placeholder, and read it back wrapped in a :class:`Secret`.
        """
        ...

    async def activate_totp(self, user_id: str, secret_base32: Secret, last_step: int, /) -> bool:
        """Promote the pending secret to active, in one step, if it is ``secret_base32``.

        The pending secret is cleared and ``last_step`` recorded. Answer
        ``False``, changing nothing, when nothing or another secret is pending.
        """
        ...

    async def clear_totp(self, user_id: str, /) -> None:
        """Remove the active credential and any pending secret."""
        ...

    async def advance_last_step(self, user_id: str, step: int, /) -> bool:
        """Record ``step`` as spent, in one step, if it is past the last one.

        Answer ``False``, changing nothing, for a spent or earlier step or a
        user with no record: the caller reads that as a replay.
        """
        ...

    async def get_recovery_hashes(self, user_id: str, /) -> list[str]:
        """Return the user's unspent recovery-code hashes."""
        ...

    async def set_recovery_hashes(self, user_id: str, hashes: Sequence[str], /) -> None:
        """Replace the user's recovery-code hashes with ``hashes``."""
        ...

    async def consume_recovery_hash(self, user_id: str, hash_: str, /) -> bool:
        """Burn ``hash_``, in one step; answer ``True`` only to the call that removed it."""
        ...


class MemoryMfaStore:
    """Records in memory, for one process, tests and local development."""

    __slots__ = ("_recovery", "_totp")

    def __init__(self) -> None:
        """Create an empty store."""
        self._totp: dict[str, MfaTotpRecord] = {}
        self._recovery: dict[str, list[str]] = {}

    async def get_totp(self, user_id: str, /) -> MfaTotpRecord | None:
        """Return the user's TOTP record, or ``None``."""
        return self._totp.get(user_id)

    async def set_pending_totp(self, user_id: str, secret_base32: Secret, /) -> None:
        """Start an enrollment."""
        record = self._totp.get(user_id, MfaTotpRecord())
        self._totp[user_id] = replace(record, pending_secret_base32=secret_base32)

    async def activate_totp(self, user_id: str, secret_base32: Secret, last_step: int, /) -> bool:
        """Promote the matching pending secret in one step."""
        record = self._totp.get(user_id)
        pending = None if record is None else record.pending_secret_base32
        if pending is None or not pending.equals(secret_base32):
            return False
        self._totp[user_id] = MfaTotpRecord(secret_base32=pending, last_step=last_step)
        return True

    async def clear_totp(self, user_id: str, /) -> None:
        """Remove the user's TOTP record."""
        self._totp.pop(user_id, None)

    async def advance_last_step(self, user_id: str, step: int, /) -> bool:
        """Spend ``step`` in one step."""
        record = self._totp.get(user_id)
        if record is None or step <= (-1 if record.last_step is None else record.last_step):
            return False
        self._totp[user_id] = replace(record, last_step=step)
        return True

    async def get_recovery_hashes(self, user_id: str, /) -> list[str]:
        """Return a copy of the user's hashes."""
        return list(self._recovery.get(user_id, ()))

    async def set_recovery_hashes(self, user_id: str, hashes: Sequence[str], /) -> None:
        """Replace the user's hashes."""
        self._recovery[user_id] = list(hashes)

    async def consume_recovery_hash(self, user_id: str, hash_: str, /) -> bool:
        """Burn ``hash_`` in one step."""
        hashes = self._recovery.get(user_id)
        if hashes is None or hash_ not in hashes:
            return False
        hashes.remove(hash_)
        return True
