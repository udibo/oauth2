"""Reference identity user and session stores for the contract suites, with injectable faults.

Each fault names one way a real store goes wrong; the kit tests check that the
suite fails it. Ids must be UUIDs, so the suites pass only ids an app accepts.
"""

from __future__ import annotations

import asyncio
import copy
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace

from udibo.oauth2.identity import (
    PasswordCredential,
    ReplaceCredentialBinding,
    SessionSummary,
)
from udibo.oauth2.testing.contract import (
    IdentityResetStep,
    IdentitySessionContractState,
    IdentityUserContractProfile,
    IdentityUserStoreContract,
    ListableSessionServiceContract,
    RevocableSessionServiceContract,
)

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def uuid(sequence: int) -> str:
    return f"019b0000-0000-7000-8000-{sequence:012d}"


def _require_uuid(value: str) -> None:
    if not _UUID.match(value):
        raise TypeError("Fixture requires an app-valid UUID")


@dataclass(slots=True)
class ContractUser:
    id: str
    email: str


@dataclass(slots=True)
class _Session:
    user_id: str
    live: bool


class _InjectedResetError(RuntimeError):
    pass


class ContractUserStore:
    """An identity user store over dicts, staging a reset so a failure changes nothing."""

    def __init__(self, fault: str | None = None) -> None:
        self.fault = fault
        self.users: dict[str, ContractUser] = {}
        self.credentials: dict[str, PasswordCredential] = {}
        self.verified: set[str] = set()
        self.stale: dict[str, PasswordCredential] = {}
        self.legacy: dict[str, str] = {}
        self.sessions: dict[str, _Session] = {}
        self.fail_reset: IdentityResetStep | None = None
        self._sequence = 0
        self._session_sequence = 0

    def _revoke_sessions(self, sessions: dict[str, _Session], user_id: str) -> int:
        revoked = 0
        for session in sessions.values():
            if session.user_id != user_id or not session.live:
                continue
            if self.fault != "reset-sessions":
                session.live = False
            revoked += 1
        return revoked

    def _take_reset_fault(self, step: IdentityResetStep) -> None:
        if self.fail_reset is not step:
            return
        self.fail_reset = None
        raise _InjectedResetError(f"injected {step} failure")

    async def create(
        self, profile: Mapping[str, object], credential: PasswordCredential, /
    ) -> ContractUser:
        self._sequence += 1
        user = ContractUser(uuid(self._sequence), str(profile["email"]))
        self.users[user.id] = user
        self.credentials[user.id] = credential
        return copy.copy(user)

    async def find_by_email(self, email: str, /) -> ContractUser | None:
        found = next((user for user in self.users.values() if user.email == email), None)
        return None if found is None else copy.copy(found)

    async def find_by_identifier(self, identifier: str, /) -> ContractUser | None:
        return await self.find_by_email(identifier)

    def email_of(self, user: ContractUser, /) -> str | None:
        stored = self.users.get(user.id)
        return None if stored is None else stored.email

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        _require_uuid(user_id)
        return self.stale.get(user_id) or self.credentials.get(user_id)

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        self.credentials[user_id] = credential

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        if (
            self.fault != "cas-legacy"
            and binding is not None
            and self.legacy.get(user_id) != binding.legacy_credential
        ):
            return False
        current = self.credentials.get(user_id)
        if expected is None:
            same = current is None
        elif self.fault == "cas-identity":
            same = current is expected
        else:
            same = (
                current is not None
                and current.hash == expected.hash
                and current.salt == expected.salt
                and (self.fault == "cas-params" or current.params == expected.params)
            )
        if not same:
            if (
                self.fault == "cas-stale"
                and expected is not None
                and expected.hash == "11" * 32
                and current is not None
                and current.hash == "33" * 32
            ):
                self.stale[user_id] = expected
            return False
        if self.fault == "cas-race":
            await asyncio.sleep(0)
        self.credentials[user_id] = credential
        return True

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        user = self.users.get(user_id)
        if user is not None and (self.fault == "email-guard" or email in {None, user.email}):
            self.verified.add(user_id)

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        return self.legacy.get(user_id)

    async def clear_legacy_credential(self, user_id: str, /) -> None:
        if self.fault != "legacy-clear":
            self.legacy.pop(user_id, None)

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        await asyncio.sleep(0)
        if self.fault == "reset-not-atomic":
            self.credentials[user_id] = credential
            self._take_reset_fault(IdentityResetStep.CREDENTIAL)
            self.legacy.pop(user_id, None)
            self._take_reset_fault(IdentityResetStep.LEGACY)
            revoked = self._revoke_sessions(self.sessions, user_id)
            self._take_reset_fault(IdentityResetStep.SESSIONS)
            return revoked
        if self.fault == "reset-sessions-early":
            revoked = self._revoke_sessions(self.sessions, user_id)
            self._take_reset_fault(IdentityResetStep.SESSIONS)
            self._take_reset_fault(IdentityResetStep.CREDENTIAL)
            self._take_reset_fault(IdentityResetStep.LEGACY)
            self.credentials[user_id] = credential
            self.legacy.pop(user_id, None)
            return revoked
        if self.fault == "reset-legacy-early":
            self.legacy.pop(user_id, None)
            self._take_reset_fault(IdentityResetStep.LEGACY)
            self._take_reset_fault(IdentityResetStep.CREDENTIAL)
            self._take_reset_fault(IdentityResetStep.SESSIONS)
            self.credentials[user_id] = credential
            return self._revoke_sessions(self.sessions, user_id)
        credentials = {**self.credentials, user_id: credential}
        legacy = {key: value for key, value in self.legacy.items() if key != user_id}
        sessions = {key: replace(value) for key, value in self.sessions.items()}
        revoked = self._revoke_sessions(sessions, user_id)
        for step in IdentityResetStep:
            self._take_reset_fault(step)
        self.credentials, self.legacy, self.sessions = credentials, legacy, sessions
        if self.fault == "reset-count-bool":
            return bool(revoked)
        return revoked

    def start_session(self, user_id: str) -> str:
        self._session_sequence += 1
        session_id = uuid(self._session_sequence + 500)
        self.sessions[session_id] = _Session(user_id, live=True)
        return session_id


class ContractUserStoreSuite(IdentityUserStoreContract[ContractUser]):
    """Runs the suite over :class:`ContractUserStore`; set :attr:`fault` to break it."""

    fault: str | None = None
    unknown_user_id = uuid(999)

    async def make_store(self) -> ContractUserStore:
        return ContractUserStore(self.fault)

    def make_profile(self, sequence: int) -> IdentityUserContractProfile:
        email = f"user{sequence}@example.invalid"
        return IdentityUserContractProfile(profile={"email": email}, identifier=email, email=email)

    async def remove_credential(self, store: object, user_id: str) -> None:
        _store(store).credentials.pop(user_id, None)

    async def set_email(self, store: object, user_id: str, email: str) -> None:
        _store(store).users[user_id].email = email
        _store(store).verified.discard(user_id)

    async def is_email_verified(self, store: object, user_id: str) -> bool:
        return user_id in _store(store).verified

    async def set_legacy_credential(self, store: object, user_id: str, phc: str) -> None:
        _store(store).legacy[user_id] = phc

    async def start_session(self, store: object, user_id: str) -> str:
        return _store(store).start_session(user_id)

    async def is_session_live(self, store: object, session_id: str) -> bool:
        session = _store(store).sessions.get(session_id)
        return session is not None and session.live

    async def fail_next_reset(self, store: object, step: IdentityResetStep) -> None:
        _store(store).fail_reset = step


def _store(store: object) -> ContractUserStore:
    assert isinstance(store, ContractUserStore)
    return store


@dataclass(slots=True)
class _Row:
    user_id: str
    summary: SessionSummary
    state: IdentitySessionContractState
    secret: str


@dataclass(frozen=True, slots=True, kw_only=True)
class _LeakySummary(SessionSummary):
    secret: str


class ContractSessionService:
    """A revocable, listable session service over a dict."""

    def __init__(self, fault: str | None = None) -> None:
        self.fault = fault
        self.rows: dict[str, _Row] = {}

    def _revoke(self, user_id: str, keep: str | None = None) -> int:
        _require_uuid(user_id)
        if keep is not None:
            _require_uuid(keep)
        count = 0
        for row in self.rows.values():
            if (
                (self.fault == "revoke-owner" or row.user_id == user_id)
                and row.summary.id != keep
                and row.state is IdentitySessionContractState.LIVE
            ):
                if self.fault != "revoke-advisory":
                    row.state = IdentitySessionContractState.REVOKED
                count += 1
        return count

    async def revoke_all_by_user(self, user_id: str, /) -> int:
        return self._revoke(user_id)

    async def revoke_others(self, user_id: str, keep_session_id: str, /) -> int:
        return self._revoke(user_id, keep_session_id)

    async def list_by_user(self, user_id: str, /) -> list[SessionSummary]:
        _require_uuid(user_id)
        rows = [
            row
            for row in self.rows.values()
            if row.user_id == user_id
            and (self.fault == "list-ended" or row.state is IdentitySessionContractState.LIVE)
        ]
        if self.fault != "list-order":
            rows.sort(key=lambda row: row.summary.last_seen_at, reverse=True)
        if self.fault == "list-secret":
            leaked: list[SessionSummary] = [
                _LeakySummary(
                    id=row.summary.id,
                    created_at=row.summary.created_at,
                    last_seen_at=row.summary.last_seen_at,
                    user_agent=row.summary.user_agent,
                    location=row.summary.location,
                    secret=row.secret,
                )
                for row in rows
            ]
            return leaked
        return [row.summary for row in rows]


class _SessionFixture:
    fault: str | None = None
    user_id = uuid(1)
    other_user_id = uuid(2)

    async def make_service(self) -> ContractSessionService:
        return ContractSessionService(self.fault)

    def session_id(self, sequence: int) -> str:
        return uuid(sequence + 100)

    async def add_session(
        self,
        service: object,
        user_id: str,
        summary: SessionSummary,
        state: IdentitySessionContractState,
    ) -> None:
        assert isinstance(service, ContractSessionService)
        _require_uuid(user_id)
        _require_uuid(summary.id)
        service.rows[summary.id] = _Row(user_id, summary, state, "private-session-material")

    async def is_live(self, service: object, session_id: str) -> bool:
        assert isinstance(service, ContractSessionService)
        row = service.rows.get(session_id)
        return row is not None and row.state is IdentitySessionContractState.LIVE


class ContractRevocableSuite(_SessionFixture, RevocableSessionServiceContract):
    """Runs the revocable suite over :class:`ContractSessionService`."""


class ContractListableSuite(_SessionFixture, ListableSessionServiceContract):
    """Runs the listable suite over :class:`ContractSessionService`."""


__all__ = [
    "ContractListableSuite",
    "ContractRevocableSuite",
    "ContractUserStoreSuite",
]
