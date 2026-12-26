"""A stdlib ``sqlite3`` reference store, for the contract cases that need independent handles.

Each handle runs every call on a fresh connection to one database file, in a
worker thread, inside ``BEGIN IMMEDIATE``: separate handles race as separate
workers with their own connections do, and atomicity comes from the database,
not from the event loop. Records hold digests and plain fields only, pickled
from the in-memory store's own record types.
"""

from __future__ import annotations

import asyncio
import json
import pickle
import sqlite3
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import TypeVar

from udibo.oauth2 import AuthorizationCode, Client, RefreshToken, Secret, Token, User
from udibo.oauth2.client import (
    AuthRequestRecord,
    StoredAuthRequestRecord,
    restore_auth_request_record,
    stored_auth_request_record,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, is_past
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.server import (
    CodeClaimed,
    CodeExchange,
    CodeExchanged,
    TokenTypeHint,
)
from udibo.oauth2.testing import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryTokenStore,
    MemoryUserService,
)
from udibo.oauth2.testing._memory import (
    _StoredCode,  # pyright: ignore[reportPrivateUsage]
    _StoredToken,  # pyright: ignore[reportPrivateUsage]
)
from udibo.oauth2.testing.contract import CodeExchangeServices, TokenRotationServices

_T = TypeVar("_T")

_SCHEMA = """
CREATE TABLE codes (code_hash TEXT PRIMARY KEY, record BLOB NOT NULL);
CREATE TABLE tokens (
    access_hash TEXT PRIMARY KEY,
    refresh_hash TEXT UNIQUE,
    access_live INTEGER NOT NULL,
    refresh_state TEXT,
    family_id TEXT,
    user_id TEXT,
    code_hash TEXT,
    record BLOB NOT NULL
);
CREATE TABLE code_buckets (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    verifier_hash TEXT
);
CREATE TABLE revoked_families (family_id TEXT PRIMARY KEY);
CREATE TABLE auth_requests (state TEXT PRIMARY KEY, created_at REAL NOT NULL, record TEXT NOT NULL);
"""


@dataclass(slots=True)
class SqliteHandle:
    """One worker's way into the database: a fresh connection per call."""

    path: Path
    closed: bool = field(default=False)

    def _run(self, work: Callable[[sqlite3.Connection], _T]) -> _T:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                result = work(connection)
            except BaseException:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
            return result
        finally:
            connection.close()

    async def run(self, work: Callable[[sqlite3.Connection], _T]) -> _T:
        """Run ``work`` in one transaction on its own connection, off the event loop."""
        assert not self.closed, "a closed handle was used"
        return await asyncio.to_thread(self._run, work)


def _dump(record: object) -> bytes:
    return pickle.dumps(record)


def _load_token(blob: bytes) -> _StoredToken:
    record = pickle.loads(blob)
    assert isinstance(record, _StoredToken)
    return record


class SqliteAuthorizationCodeService(MemoryAuthorizationCodeService[Client, User]):
    """Authorization codes in sqlite; code generation and lifetimes as in memory."""

    def __init__(self, *, handle: SqliteHandle, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.handle = handle

    async def save(
        self, authorization_code: AuthorizationCode[Client, User], /
    ) -> AuthorizationCode[Client, User]:
        code_hash = sha256_hash(authorization_code.code.expose())
        record = _StoredCode(
            expires_at=authorization_code.expires_at,
            client_id=authorization_code.client.id,
            user_id=authorization_code.user.id,
            scope=authorization_code.scope,
            redirect_uri=authorization_code.redirect_uri,
            challenge=authorization_code.challenge,
            challenge_method=authorization_code.challenge_method,
            nonce=authorization_code.nonce,
            authentication_context=authorization_code.authentication_context,
            resource=authorization_code.resource,
            actor=authorization_code.actor,
            dpop_jkt=authorization_code.dpop_jkt,
        )
        blob = _dump(record)
        await self.handle.run(
            lambda db: db.execute("INSERT OR REPLACE INTO codes VALUES (?, ?)", (code_hash, blob))
        )
        return authorization_code

    async def get(self, code: str, /) -> AuthorizationCode[Client, User] | None:
        code_hash = sha256_hash(code)

        def read(db: sqlite3.Connection) -> bytes | None:
            row = db.execute(
                "SELECT record FROM codes WHERE code_hash = ?", (code_hash,)
            ).fetchone()
            return None if row is None else bytes(row[0])

        blob = await self.handle.run(read)
        if blob is None:
            return None
        stored = pickle.loads(blob)
        assert isinstance(stored, _StoredCode)
        client = await self._clients.get(stored.client_id)  # pyright: ignore[reportPrivateUsage]
        user = await self._users.get(stored.user_id)  # pyright: ignore[reportPrivateUsage]
        if client is None or user is None:
            return None
        return AuthorizationCode(
            code=Secret(code),
            expires_at=stored.expires_at,
            client=client,
            user=user,
            scope=stored.scope,
            redirect_uri=stored.redirect_uri,
            challenge=stored.challenge,
            challenge_method=stored.challenge_method,
            nonce=stored.nonce,
            authentication_context=stored.authentication_context,
            resource=stored.resource,
            actor=stored.actor,
            dpop_jkt=stored.dpop_jkt,
        )

    async def revoke(self, code: str, /) -> bool:
        code_hash = sha256_hash(code)
        return await self.handle.run(
            lambda db: (
                db.execute("DELETE FROM codes WHERE code_hash = ?", (code_hash,)).rowcount == 1
            )
        )


def _family_revoked(db: sqlite3.Connection, family_id: str | None) -> bool:
    if not family_id:
        return False
    row = db.execute("SELECT 1 FROM revoked_families WHERE family_id = ?", (family_id,))
    return row.fetchone() is not None


def _insert(db: sqlite3.Connection, stored: _StoredToken) -> None:
    if stored.code_hash is not None:
        db.execute(
            "INSERT OR IGNORE INTO code_buckets VALUES (?, ?, ?)",
            (stored.code_hash, stored.client_id, stored.code_verifier_hash),
        )
    refresh_state: str | None = None
    access_live = 1
    if stored.refresh_token_hash is not None:
        refresh_state = "live"
        if _family_revoked(db, stored.family_id):
            refresh_state, access_live = "revoked", 0
    db.execute(
        "INSERT OR REPLACE INTO tokens VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            stored.access_token_hash,
            stored.refresh_token_hash,
            access_live,
            refresh_state,
            stored.family_id,
            stored.user_id,
            stored.code_hash,
            _dump(stored),
        ),
    )


def _end(db: sqlite3.Connection, where: str, params: tuple[object, ...]) -> int:
    """End the matching tokens: tombstone live refresh tokens and drop access tokens."""
    ended = db.execute(
        "UPDATE tokens SET refresh_state = 'revoked' WHERE refresh_state = 'live' AND " + where,
        params,
    ).rowcount
    return (
        ended
        + db.execute(
            "UPDATE tokens SET access_live = 0 WHERE access_live = 1 AND " + where, params
        ).rowcount
    )


def _revoke_family(db: sqlite3.Connection, family_id: str) -> bool:
    db.execute("INSERT OR IGNORE INTO revoked_families VALUES (?)", (family_id,))
    return _end(db, "family_id = ?", (family_id,)) > 0


class SqliteTokenStore(MemoryTokenStore[Client, User]):
    """Tokens in sqlite. Records are built and read back by the in-memory store's helpers."""

    def __init__(
        self,
        *,
        handle: SqliteHandle,
        client_service: MemoryClientService[Client, User],
        user_service: MemoryUserService[User],
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        super().__init__(client_service=client_service, user_service=user_service, clock=clock)
        self.handle = handle

    async def _read(self, query: str, value: str) -> _StoredToken | None:
        digest = sha256_hash(value)

        def read(db: sqlite3.Connection) -> bytes | None:
            row = db.execute(query, (digest,)).fetchone()
            return None if row is None else bytes(row[0])

        blob = await self.handle.run(read)
        return None if blob is None else _load_token(blob)

    async def get_token(self, access_token: str, /) -> Token[Client, User] | None:
        digest = sha256_hash(access_token)

        def read(db: sqlite3.Connection) -> bytes | None:
            row = db.execute(
                "SELECT record FROM tokens WHERE access_hash = ? AND access_live = 1", (digest,)
            ).fetchone()
            if row is None:
                return None
            stored = _load_token(bytes(row[0]))
            parent, seen = stored.exchanged_from, set[str]()
            while parent is not None and parent not in seen:
                seen.add(parent)
                ancestor = db.execute(
                    "SELECT record FROM tokens WHERE access_hash = ? AND access_live = 1",
                    (parent,),
                ).fetchone()
                if ancestor is None:
                    db.execute("UPDATE tokens SET access_live = 0 WHERE access_hash = ?", (digest,))
                    return None
                parent = _load_token(bytes(ancestor[0])).exchanged_from
            return bytes(row[0])

        blob = await self.handle.run(read)
        return None if blob is None else await self._hydrate(_load_token(blob), access_token)  # pyright: ignore[reportPrivateUsage]

    async def get_refresh_token(self, refresh_token: str, /) -> RefreshToken[Client, User] | None:
        stored = await self._read(
            "SELECT record FROM tokens WHERE refresh_hash = ? AND refresh_state = 'live'",
            refresh_token,
        )
        return None if stored is None else await self._hydrate_refresh(stored, refresh_token)  # pyright: ignore[reportPrivateUsage]

    async def get_revoked_refresh_token(
        self, refresh_token: str, /
    ) -> RefreshToken[Client, User] | None:
        stored = await self._read(
            "SELECT record FROM tokens WHERE refresh_hash = ? AND refresh_state = 'revoked'",
            refresh_token,
        )
        return None if stored is None else await self._hydrate_refresh(stored, refresh_token)  # pyright: ignore[reportPrivateUsage]

    async def save(self, token: Token[Client, User], /) -> Token[Client, User]:
        if isinstance(token, RefreshToken):
            raise TypeError("save takes no refresh token; use save_refresh_token")
        stored = self._prepare(token)  # pyright: ignore[reportPrivateUsage]
        await self.handle.run(lambda db: _insert(db, stored))
        return token

    async def save_refresh_token(
        self, token: RefreshToken[Client, User], /
    ) -> RefreshToken[Client, User]:
        stored = self._prepare(token)  # pyright: ignore[reportPrivateUsage]
        await self.handle.run(lambda db: _insert(db, stored))
        return token

    async def revoke(self, value: str, token_type: TokenTypeHint, /) -> bool:
        digest = sha256_hash(value)
        if token_type == TokenTypeHint.REFRESH_TOKEN:
            where = "refresh_hash = ? AND refresh_state = 'live'"
        else:
            where = "access_hash = ? AND access_live = 1"

        def revoke(db: sqlite3.Connection) -> bool:
            row = db.execute("SELECT access_hash FROM tokens WHERE " + where, (digest,)).fetchone()
            if row is None:
                return False
            _end(db, "access_hash = ?", (row[0],))
            return True

        return await self.handle.run(revoke)

    async def rotate(
        self, current: RefreshToken[Client, User], successor: RefreshToken[Client, User], /
    ) -> RefreshToken[Client, User] | None:
        current_hash = sha256_hash(current.refresh_token.expose())
        prepared = self._prepare(successor)  # pyright: ignore[reportPrivateUsage]
        now = self._clock.now()  # pyright: ignore[reportPrivateUsage]

        def rotate(db: sqlite3.Connection) -> bool:
            row = db.execute(
                "SELECT record FROM tokens WHERE refresh_hash = ? AND refresh_state = 'live'",
                (current_hash,),
            ).fetchone()
            if row is None:
                return False
            stored = _load_token(bytes(row[0]))
            if _family_revoked(db, stored.family_id) or _family_revoked(db, prepared.family_id):
                return False
            stored.rotated_at = now
            db.execute(
                "UPDATE tokens SET refresh_state = 'revoked', access_live = 0, record = ?"
                " WHERE refresh_hash = ?",
                (_dump(stored), current_hash),
            )
            _insert(db, prepared)
            return True

        return successor if await self.handle.run(rotate) else None

    async def has_live_refresh_token(self, family_id: str, /) -> bool:
        now = self._clock.now()  # pyright: ignore[reportPrivateUsage]

        def read(db: sqlite3.Connection) -> list[bytes]:
            rows = db.execute(
                "SELECT record FROM tokens WHERE family_id = ? AND refresh_state = 'live'",
                (family_id,),
            )
            return [bytes(row[0]) for row in rows]

        for blob in await self.handle.run(read):
            expires_at = _load_token(blob).refresh_token_expires_at
            if expires_at is None or not is_past(expires_at, now):
                return True
        return False

    async def is_within_replay_grace(
        self, tombstone: RefreshToken[Client, User], grace_seconds: float, /
    ) -> bool:
        stored = await self._read(
            "SELECT record FROM tokens WHERE refresh_hash = ? AND refresh_state = 'revoked'",
            tombstone.refresh_token.expose(),
        )
        if stored is None or stored.rotated_at is None:
            return False
        rotated_at: datetime = stored.rotated_at
        return self._clock.now() - rotated_at <= timedelta(seconds=grace_seconds)  # pyright: ignore[reportPrivateUsage]

    async def revoke_family(self, family_id: str, /) -> bool:
        return await self.handle.run(lambda db: _revoke_family(db, family_id))

    async def revoke_by_user(self, user_id: str, /) -> bool:
        def revoke(db: sqlite3.Connection) -> bool:
            families = [
                str(row[0])
                for row in db.execute(
                    "SELECT DISTINCT family_id FROM tokens WHERE user_id = ? AND family_id != ''",
                    (user_id,),
                )
                if row[0]
            ]
            revoked = False
            for family_id in families:
                revoked = _revoke_family(db, family_id) or revoked
            return _end(db, "user_id = ?", (user_id,)) > 0 or revoked

        return await self.handle.run(revoke)

    async def revoke_code(
        self,
        code: str,
        client: Client | None = None,
        code_verifier_hash: str | None = None,
        /,
    ) -> bool:
        code_hash = sha256_hash(code)

        def revoke(db: sqlite3.Connection) -> bool:
            bucket = db.execute(
                "SELECT client_id, verifier_hash FROM code_buckets WHERE code_hash = ?",
                (code_hash,),
            ).fetchone()
            if bucket is None:
                return False
            if client is not None and client.id != bucket[0]:
                return False
            if code_verifier_hash is not None and code_verifier_hash != bucket[1]:
                return False
            families = [
                str(row[0])
                for row in db.execute(
                    "SELECT DISTINCT family_id FROM tokens WHERE code_hash = ?", (code_hash,)
                )
                if row[0]
            ]
            for family_id in families:
                _revoke_family(db, family_id)
            _end(db, "code_hash = ?", (code_hash,))
            db.execute("DELETE FROM code_buckets WHERE code_hash = ?", (code_hash,))
            return True

        return await self.handle.run(revoke)

    async def exchange_code(
        self,
        code: str,
        authorization_code: AuthorizationCode[Client, User],
        token: Token[Client, User],
        /,
    ) -> CodeExchange[Token[Client, User]]:
        stored = self._prepare(replace(token, code=Secret(code)))  # pyright: ignore[reportPrivateUsage]
        code_hash = sha256_hash(code)

        def exchange(db: sqlite3.Connection) -> bool:
            if db.execute("DELETE FROM codes WHERE code_hash = ?", (code_hash,)).rowcount != 1:
                return False
            _insert(db, stored)
            return True

        return CodeExchanged(token) if await self.handle.run(exchange) else CodeClaimed()


@dataclass(slots=True)
class SqliteDatabase:
    """A fresh database file with the schema, and the shared user and client services."""

    path: Path
    users: MemoryUserService[User]
    clients: MemoryClientService[Client, User]

    @classmethod
    def create(cls) -> SqliteDatabase:
        path = Path(tempfile.mkdtemp(prefix="udibo-oauth2-")) / "store.sqlite3"
        connection = sqlite3.connect(path)
        try:
            connection.executescript(_SCHEMA)
        finally:
            connection.close()
        users = MemoryUserService[User]()
        return cls(path, users, MemoryClientService[Client, User](user_service=users))

    def code_exchange_services(self) -> CodeExchangeServices[Client, User]:
        """Services on a new handle."""
        handle = SqliteHandle(self.path)
        return CodeExchangeServices(
            user_service=self.users,
            client_service=self.clients,
            authorization_code_service=SqliteAuthorizationCodeService(
                handle=handle, client_service=self.clients, user_service=self.users
            ),
            token_store=SqliteTokenStore(
                handle=handle, client_service=self.clients, user_service=self.users
            ),
        )

    def rotation_services(self) -> TokenRotationServices[Client, User]:
        """Services on a new handle."""
        return TokenRotationServices(
            user_service=self.users,
            client_service=self.clients,
            token_store=SqliteTokenStore(
                handle=SqliteHandle(self.path), client_service=self.clients, user_service=self.users
            ),
        )


def database_of(
    services: CodeExchangeServices[Client, User] | TokenRotationServices[Client, User],
) -> SqliteDatabase:
    """The database another handle on ``services``' store opens."""
    store = services.token_store
    assert isinstance(store, SqliteTokenStore)
    assert isinstance(services.user_service, MemoryUserService)
    assert isinstance(services.client_service, MemoryClientService)
    return SqliteDatabase(store.handle.path, services.user_service, services.client_service)


def close(
    services: CodeExchangeServices[Client, User] | TokenRotationServices[Client, User],
) -> None:
    """Close the handle ``services`` runs on; using it afterwards fails."""
    store = services.token_store
    assert isinstance(store, SqliteTokenStore)
    store.handle.closed = True


class SqliteAuthRequestStorage:
    """Auth requests in sqlite, shared by every user: ``clear`` removes only expired records."""

    def __init__(
        self,
        handle: SqliteHandle,
        *,
        ttl: timedelta = timedelta(minutes=10),
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self.handle = handle
        self.ttl = ttl
        self.clock = clock

    async def get(self, state: str, /) -> AuthRequestRecord | None:
        def read(db: sqlite3.Connection) -> str | None:
            row = db.execute(
                "SELECT record FROM auth_requests WHERE state = ?", (state,)
            ).fetchone()
            return None if row is None else str(row[0])

        return _restore(await self.handle.run(read))

    async def set(self, state: str, record: AuthRequestRecord, /) -> None:
        text = json.dumps(stored_auth_request_record(record))
        created_at = record.created_at.timestamp()
        await self.handle.run(
            lambda db: db.execute(
                "INSERT OR REPLACE INTO auth_requests VALUES (?, ?, ?)", (state, created_at, text)
            )
        )

    async def take(self, state: str, /) -> AuthRequestRecord | None:
        def take(db: sqlite3.Connection) -> str | None:
            row = db.execute(
                "DELETE FROM auth_requests WHERE state = ? RETURNING record", (state,)
            ).fetchone()
            return None if row is None else str(row[0])

        return _restore(await self.handle.run(take))

    async def delete(self, state: str, /) -> None:
        await self.handle.run(
            lambda db: db.execute("DELETE FROM auth_requests WHERE state = ?", (state,))
        )

    async def clear(self) -> None:
        cutoff = (self.clock.now() - self.ttl).timestamp()
        await self.handle.run(
            lambda db: db.execute("DELETE FROM auth_requests WHERE created_at < ?", (cutoff,))
        )


def _restore(text: str | None) -> AuthRequestRecord | None:
    if text is None:
        return None
    stored: StoredAuthRequestRecord = json.loads(text)
    return restore_auth_request_record(stored)


def auth_request_storage() -> SqliteAuthRequestStorage:
    """A store on a fresh database."""
    return SqliteAuthRequestStorage(SqliteHandle(SqliteDatabase.create().path))


def open_auth_request_handle(store: object) -> SqliteAuthRequestStorage:
    """Another handle on ``store``'s database."""
    assert isinstance(store, SqliteAuthRequestStorage)
    return SqliteAuthRequestStorage(
        SqliteHandle(store.handle.path), ttl=store.ttl, clock=store.clock
    )


def close_auth_request_handle(store: object) -> None:
    """Close ``store``'s handle; using it afterwards fails."""
    assert isinstance(store, SqliteAuthRequestStorage)
    store.handle.closed = True
