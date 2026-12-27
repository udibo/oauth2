"""The Python identity harness for the language-neutral conformance suite.

It serves the identity harness control API that ``conformance/HARNESS.md``
defines, mirroring ``typescript/conformance/identity-harness.ts``: each op in
``conformance/identity-ops.yaml`` calls the library export it names, and the
adapter only renames arguments and serialises results. Run it from
``python/`` with ``uv run python conformance/identity_harness.py``; it prints
``Listening on <url>``.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import dataclasses
import enum
import json
import os
import signal
import threading
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, cast
from urllib.parse import parse_qsl, urlsplit

from ada_url import URLSearchParams
from aiohttp import web

from udibo.oauth2.clock import epoch_milliseconds
from udibo.oauth2.identity import (
    AccountUnlocked,
    CodeDeliveryMessage,
    DefaultAccountLockout,
    DefaultRateLimiter,
    DeliveryHooks,
    DeliveryMessage,
    EmailVerified,
    IdentityError,
    IdentityEvent,
    IdentityOtpOptions,
    IdentityRateLimiters,
    IdentityService,
    LockoutRecord,
    MemoryLockoutStore,
    MemoryOtpStore,
    MemoryRateLimitStore,
    MemoryTokenFlowStore,
    OtpRecord,
    PasswordCredential,
    Pbkdf2PasswordHasher,
    ProtectionMode,
    RateLimitWindow,
    ReplaceCredentialBinding,
    SignInLinkConsumed,
    TokenFlowRecord,
    TokenFlowService,
    identity_error_status,
)
from udibo.oauth2.identity.external import (
    AzpPolicy,
    ExternalAuthError,
    ExternalAuthFlow,
    ExternalConnector,
    OAuth2ProfileMapping,
    StoredExternalAuthTransient,
    apple_provider,
    discord_provider,
    github_provider,
    google_provider,
    microsoft_provider,
    oauth2_provider,
    oidc_provider,
    restore_external_auth_transient,
    stored_external_auth_transient,
)
from udibo.oauth2.identity.mfa import (
    MemoryMfaStore,
    MfaMethod,
    MfaService,
    MfaTotpOptions,
    MfaTotpRecord,
    MfaVerified,
)
from udibo.oauth2.identity.migration import PasswordNotCheckedError, Pbkdf2Verifier
from udibo.oauth2.identity.passkeys import (
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    Passkey,
    PasskeyAddResult,
    PasskeyAlgorithm,
    PasskeyChallenge,
    PasskeyRegistered,
    PasskeyRelyingParty,
    PasskeyService,
    PasskeyUse,
    PasskeyUser,
    PasskeyUserVerification,
    PasskeyVerified,
)
from udibo.oauth2.secret import Secret
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.transport import AiohttpTransport, HttpLimits, RequestRefusedError

if TYPE_CHECKING:
    from udibo.oauth2.http import Request, Response

START_MS: Final = 1_000_000_000_000
UNBOUNDED: Final = "unbounded"
_MS: Final = timedelta(milliseconds=1)
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)

JsonObject = dict[str, Any]


def _at(ms: int) -> datetime:
    return _EPOCH + ms * _MS


def _ms(moment: datetime | None) -> int | None:
    return None if moment is None else epoch_milliseconds(moment)


def _duration_ms(duration: timedelta) -> int:
    return duration // _MS


class BadArgsError(Exception):
    """A scenario mistake: a missing, extra or mistyped argument."""


# Configuration -------------------------------------------------------------------

_CONFIG_KEYS: Final[dict[str, tuple[str, ...]]] = {
    "": (
        "password",
        "lockout",
        "rate_limit",
        "rate_limits",
        "log_only",
        "failed_sign_in_floor_ms",
        "resolver",
        "legacy",
        "mfa",
        "mail",
        "external",
        "passkeys",
        "faults",
    ),
    "passkeys": (
        "rp_id",
        "rp_name",
        "origins",
        "top_origins",
        "related_origins",
        "user_verification",
        "max_passkeys_per_user",
        "challenge_ttl_ms",
        "algorithms",
        "rate_limit",
        "log_only",
    ),
    "passkeys.rate_limit": ("limit", "window_ms"),
    "external": (
        "provider",
        "issuer",
        "client_id",
        "client_secret",
        "scopes",
        "max_transient_age_ms",
        "upstream",
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
        "require_iss",
        "uses_pkce",
        "scope_separator",
        "authorization_params",
        "audience",
        "azp",
        "team_id",
        "key_id",
        "private_key",
    ),
    "mail": ("codes",),
    "mail.codes": ("digits", "ttl_ms", "max_attempts"),
    "resolver": ("returns", "password", "login"),
    "legacy": ("id",),
    "password": ("iterations",),
    "lockout": ("max_attempts", "lock_duration_ms", "store"),
    "lockout.store": ("ttl_ms", "max_entries"),
    "rate_limit": ("limit", "window_ms"),
    "rate_limits": ("default", "sign_in"),
    "rate_limits.default": ("limit", "window_ms"),
    "rate_limits.sign_in": ("limit", "window_ms"),
    "mfa": ("recovery_code_count", "totp", "rate_limit", "log_only"),
    "mfa.totp": ("algorithm", "digits", "period_ms"),
    "mfa.rate_limit": ("limit", "window_ms"),
}
_RESOLVER_RETURNS: Final = ("create", "none", "fail", "not_checked", "existing")


def _apple_provider(
    config: JsonObject, transport: _UpstreamTransport, clock: ManualClock
) -> ExternalConnector:
    apple: JsonObject = {
        "client_id": _str(config.get("client_id")),
        "team_id": _str(config.get("team_id")),
        "key_id": _str(config.get("key_id")),
        "private_key": _str(config.get("private_key")),
        "transport": transport,
        "clock": clock,
    }
    if config.get("scopes") is not None:
        apple["scopes"] = [_str(scope) for scope in config["scopes"]]
    return apple_provider(**apple)


def _oauth2_provider(config: JsonObject, transport: _UpstreamTransport) -> ExternalConnector:
    """The provider: oauth2 connector with the fixed harness mapping."""
    if not isinstance(config.get("authorization_endpoint"), str) or not isinstance(
        config.get("token_endpoint"), str
    ):
        raise ValueError("provider: oauth2 needs authorization_endpoint and token_endpoint")
    params: object = config.get("authorization_params") or {}
    if not isinstance(params, dict):
        raise ValueError("external.authorization_params must map names to values")
    oauth2_options: JsonObject = {
        "id": "oauth2",
        "display_name": "Example",
        "authorization_endpoint": config["authorization_endpoint"],
        "token_endpoint": config["token_endpoint"],
        "client_id": _str(config.get("client_id")),
        "client_secret": _str(config.get("client_secret") or ""),
        "map_profile": _harness_profile,
        "default_scopes": ["profile", "email"],
        "transport": transport,
        "authorization_params": {
            _str(k): _str(v) for k, v in cast("dict[object, object]", params).items()
        },
    }
    if config.get("userinfo_endpoint") is not None:
        oauth2_options["user_info_endpoint"] = _str(config["userinfo_endpoint"])
    if config.get("scopes") is not None:
        oauth2_options["scopes"] = [_str(scope) for scope in config["scopes"]]
    if config.get("issuer") is not None:
        oauth2_options["issuer"] = _str(config["issuer"])
    if config.get("require_iss") is not None:
        oauth2_options["authorization_response_iss_parameter_supported"] = bool(
            config["require_iss"]
        )
    if config.get("uses_pkce") is not None:
        oauth2_options["uses_pkce"] = bool(config["uses_pkce"])
    if config.get("scope_separator") is not None:
        oauth2_options["scope_separator"] = _str(config["scope_separator"])
    return oauth2_provider(**oauth2_options)


def _harness_profile(profile: Mapping[str, object], _tokens: object) -> OAuth2ProfileMapping:
    """HARNESS.md's fixed mapping for provider: oauth2."""

    def text(name: str) -> str | None:
        value = profile.get(name)
        return value if isinstance(value, str) else None

    raw_id = profile.get("id")
    if isinstance(raw_id, str):
        subject = raw_id
    elif isinstance(raw_id, int) and not isinstance(raw_id, bool) and abs(raw_id) <= 2**53 - 1:
        subject = str(raw_id)
    else:
        subject = ""
    verified = profile.get("email_verified")
    return OAuth2ProfileMapping(
        subject=subject,
        email=text("email"),
        email_verified=verified if isinstance(verified, bool) else False,
        name=text("name"),
        given_name=text("given_name"),
        family_name=text("family_name"),
        picture=text("picture"),
    )


def _unknown_key(value: Mapping[str, Any], path: str = "") -> str | None:
    allowed = _CONFIG_KEYS.get(path)
    if allowed is None:
        return None
    for key, inner in value.items():
        if key not in allowed:
            return f"{path}.{key}" if path else key
        if isinstance(inner, dict):
            deeper = _unknown_key(cast("JsonObject", inner), f"{path}.{key}" if path else key)
            if deeper is not None:
                return deeper
    return None


def _duration(value: object) -> timedelta:
    """A ``*_ms`` setting; ``unbounded`` is the largest duration Python has."""
    if value == UNBOUNDED:
        return timedelta.max
    return _int(value) * _MS


def _optional_duration(value: object) -> timedelta | None:
    return None if value == UNBOUNDED else _int(value) * _MS


def _optional_count(value: object) -> int | None:
    return None if value == UNBOUNDED else _int(value)


def _int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BadArgsError(f"expected an integer, got {json.dumps(value)}")
    return value


def _str(value: object) -> str:
    if not isinstance(value, str):
        raise BadArgsError(f"expected a string, got {json.dumps(value)}")
    return value


def _section(config: Mapping[str, Any], key: str) -> JsonObject | None:
    value = config.get(key)
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{key} must be an object")
    return cast("JsonObject", value)


# Serialising ---------------------------------------------------------------------


def event_json(event: object) -> JsonObject:
    """An identity or MFA event with snake_case fields, times and durations in milliseconds."""
    out: JsonObject = {}
    for item in dataclasses.fields(cast("Any", event)):
        value = getattr(event, item.name)
        if value is None:
            continue
        if isinstance(value, datetime):
            out[f"{item.name}_ms"] = epoch_milliseconds(value)
        elif isinstance(value, timedelta):
            out[f"{item.name}_ms"] = _duration_ms(value)
        elif isinstance(value, enum.Enum):
            out[item.name] = value.value
        else:
            out[item.name] = value
    return out


def error_json(error: BaseException) -> JsonObject:
    """The outermost error: identity by code and status, external by code and message.

    Anything else is ``unexpected``.
    """
    if isinstance(error, ExternalAuthError):
        return {"code": str(error.code), "message": error.message}
    if type(error) is not IdentityError:
        return {"code": "unexpected"}
    out: JsonObject = {"code": str(error.code), "status": identity_error_status(error.code)}
    if error.retry_after is not None:
        out["retry_after_ms"] = _duration_ms(error.retry_after)
    return out


# The harness user store ----------------------------------------------------------


@dataclass(slots=True)
class HarnessUser:
    """A user the identity service addresses by id."""

    id: str
    login: str
    email: str


@dataclass(slots=True)
class UserRecord:
    """One account, with its credential, imported hash and verification flag."""

    user: HarnessUser
    credential: PasswordCredential | None = None
    legacy: str | None = None
    verified: bool = False


def _clashes(user: HarnessUser, login: str, email: str) -> bool:
    return user.login == login or any(
        value != "" and value in {user.login, user.email} for value in (login, email)
    )


def _copy(user: HarnessUser) -> HarnessUser:
    return HarnessUser(user.id, user.login, user.email)


Hit = Callable[[str], Awaitable[bool]]


async def _no_fault(_point: str) -> bool:
    return False


class HarnessUsers:
    """The harness's own in-memory user store, wrapped by fault points."""

    def __init__(self, hit: Hit = _no_fault) -> None:
        self.records: dict[str, UserRecord] = {}
        self.sessions: dict[str, str] = {}
        self.fail_reset: str | None = None
        self._hit = hit
        self._next_user = 0
        self._next_session = 0

    def _new_id(self) -> str:
        self._next_user += 1
        return f"user-{self._next_user}"

    def _find(self, match: Callable[[HarnessUser], bool]) -> HarnessUser | None:
        found = next((record.user for record in self.records.values() if match(record.user)), None)
        return None if found is None else _copy(found)

    def seed(self, login: str, email: str, legacy: str | None = None) -> str | None:
        """Add an account with no password credential; ``None`` when the login or email is taken.

        ``legacy`` is an imported hash stored as the account's legacy credential.
        """
        if any(_clashes(record.user, login, email) for record in self.records.values()):
            return None
        user = HarnessUser(self._new_id(), login, email)
        self.records[user.id] = UserRecord(user, legacy=legacy)
        return user.id

    def start_session(self, user_id: str) -> str:
        """Start a session for ``user_id`` and return its key."""
        self._next_session += 1
        key = f"session-{self._next_session}"
        self.sessions[key] = user_id
        return key

    async def create(
        self, profile: Mapping[str, object], credential: PasswordCredential, /
    ) -> HarnessUser:
        """Create a user, refusing a login or email another account holds."""
        await self._hit("users.create")
        login = str(profile["login"])
        email = str(profile.get("email") or "")
        if self._find(lambda user: _clashes(user, login, email)) is not None:
            raise IdentityError("identifier_taken")
        user = HarnessUser(self._new_id(), login, email)
        self.records[user.id] = UserRecord(user, credential)
        return _copy(user)

    async def find_by_identifier(self, identifier: str, /) -> HarnessUser | None:
        """Find a user by login, or by a non-empty email."""
        await self._hit("users.find_by_identifier")
        return self._find(
            lambda user: user.login == identifier or (user.email != "" and user.email == identifier)
        )

    async def find_by_email(self, email: str, /) -> HarnessUser | None:
        """Find a user by a non-empty email."""
        await self._hit("users.find_by_email")
        return self._find(lambda user: user.email != "" and user.email == email)

    async def email_of(self, user: HarnessUser, /) -> str | None:
        """Return the user's stored email."""
        await self._hit("users.email_of")
        record = self.records.get(user.id)
        return None if record is None else record.user.email

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        """Return the user's password credential."""
        await self._hit("users.get_credential")
        record = self.records.get(user_id)
        return None if record is None else record.credential

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        """Replace the user's password credential."""
        await self._hit("users.set_credential")
        record = self.records.get(user_id)
        if record is not None:
            record.credential = credential

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        """Replace the credential, drop the imported hash and revoke sessions, all or nothing."""
        await self._hit("users.reset_credential")
        record = self.records.get(user_id)
        if record is None:
            return 0
        if self.fail_reset is not None:
            step, self.fail_reset = self.fail_reset, None
            raise RuntimeError(f"injected {step} failure")
        revoked = [key for key, owner in self.sessions.items() if owner == user_id]
        for key in revoked:
            del self.sessions[key]
        record.credential = credential
        record.legacy = None
        return len(revoked)

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        """Replace the credential only while it still equals ``expected``."""
        await self._hit("users.replace_credential")
        record = self.records.get(user_id)
        if record is None or record.credential != expected:
            return False
        if binding is not None:
            if record.legacy != binding.legacy_credential:
                return False
            record.legacy = None
        record.credential = credential
        return True

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        """Mark the email verified while it still equals ``email``."""
        await self._hit("users.mark_email_verified")
        record = self.records.get(user_id)
        if record is not None and email in {None, record.user.email}:
            record.verified = True

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        """Return the imported password hash."""
        await self._hit("users.get_legacy_credential")
        record = self.records.get(user_id)
        return None if record is None else record.legacy

    async def clear_legacy_credential(self, user_id: str, /) -> None:
        """Drop the imported password hash."""
        await self._hit("users.clear_legacy_credential")
        record = self.records.get(user_id)
        if record is not None:
            record.legacy = None


# Wrapped stores ------------------------------------------------------------------


class _LockStore:
    def __init__(self, inner: MemoryLockoutStore, hit: Hit) -> None:
        self._inner = inner
        self._hit = hit

    async def get(self, user_id: str, now: datetime, /) -> LockoutRecord | None:
        await self._hit("lockout_store.get")
        return await self._inner.get(user_id, now)

    async def increment(self, user_id: str, now: datetime, /) -> LockoutRecord:
        await self._hit("lockout_store.increment")
        return await self._inner.increment(user_id, now)

    async def set(self, user_id: str, record: LockoutRecord, /) -> None:
        await self._inner.set(user_id, record)

    async def lock(self, user_id: str, record: LockoutRecord, now: datetime, /) -> datetime | None:
        if await self._hit("lockout_store.lock"):
            return None
        return await self._inner.lock(user_id, record, now)

    async def release(self, user_id: str, max_attempts: int, now: datetime, /) -> None:
        await self._hit("lockout_store.release")
        await self._inner.release(user_id, max_attempts, now)

    async def clear(self, user_id: str, /) -> None:
        await self._hit("lockout_store.clear")
        await self._inner.clear(user_id)


class _RateStore:
    def __init__(self, inner: MemoryRateLimitStore, hit: Hit) -> None:
        self._inner = inner
        self._hit = hit

    async def increment(self, key: str, window: timedelta, now: datetime, /) -> RateLimitWindow:
        await self._hit("rate_store.increment")
        return await self._inner.increment(key, window, now)

    async def reset(self, key: str, /) -> None:
        await self._hit("rate_store.reset")
        await self._inner.reset(key)


class _MfaStore:
    def __init__(self, inner: MemoryMfaStore, hit: Hit) -> None:
        self._inner = inner
        self._hit = hit
        self._confirming: set[str] = set()

    async def get_totp(self, user_id: str, /) -> MfaTotpRecord | None:
        await self._hit("mfa_store.get")
        return await self._inner.get_totp(user_id)

    async def set_pending_totp(self, user_id: str, secret_base32: Secret, /) -> None:
        await self._inner.set_pending_totp(user_id, secret_base32)

    async def activate_totp(self, user_id: str, secret_base32: Secret, last_step: int, /) -> bool:
        await self._hit("mfa_store.confirm")
        activated = await self._inner.activate_totp(user_id, secret_base32, last_step)
        if activated:
            self._confirming.add(user_id)
        else:
            self._confirming.discard(user_id)
        return activated

    async def clear_totp(self, user_id: str, /) -> None:
        await self._inner.clear_totp(user_id)

    async def advance_last_step(self, user_id: str, step: int, /) -> bool:
        await self._hit("mfa_store.advance")
        return await self._inner.advance_last_step(user_id, step)

    async def get_recovery_hashes(self, user_id: str, /) -> list[str]:
        return await self._inner.get_recovery_hashes(user_id)

    async def set_recovery_hashes(self, user_id: str, hashes: Sequence[str], /) -> None:
        after_confirm = user_id in self._confirming
        self._confirming.discard(user_id)
        if not hashes:
            await self._hit("mfa_store.disable")
        elif not after_confirm:
            await self._hit("mfa_store.rotate_recovery")
        await self._inner.set_recovery_hashes(user_id, hashes)

    async def consume_recovery_hash(self, user_id: str, hash_: str, /) -> bool:
        await self._hit("mfa_store.spend_recovery")
        return await self._inner.consume_recovery_hash(user_id, hash_)


class _PasskeyStore:
    def __init__(self, inner: MemoryPasskeyStore, hit: Hit) -> None:
        self._inner = inner
        self._hit = hit

    async def list_passkeys(self, user_id: str, rp_id: str | None = None, /) -> list[Passkey]:
        await self._hit("passkey_store.list")
        return await self._inner.list_passkeys(user_id, rp_id)

    async def find_passkey(self, credential_id: str, /) -> Passkey | None:
        await self._hit("passkey_store.find")
        return await self._inner.find_passkey(credential_id)

    async def add_passkey(self, passkey: Passkey, limit: int, /) -> PasskeyAddResult:
        await self._hit("passkey_store.add")
        return await self._inner.add_passkey(passkey, limit)

    async def record_use(self, credential_id: str, use: PasskeyUse, /) -> bool:
        await self._hit("passkey_store.record_use")
        return await self._inner.record_use(credential_id, use)

    async def rename_passkey(self, user_id: str, credential_id: str, name: str, /) -> bool:
        await self._hit("passkey_store.rename")
        return await self._inner.rename_passkey(user_id, credential_id, name)

    async def remove_passkey(self, user_id: str, credential_id: str, /) -> bool:
        await self._hit("passkey_store.remove")
        return await self._inner.remove_passkey(user_id, credential_id)


class _ChallengeStore:
    def __init__(self, inner: MemoryPasskeyChallengeStore, hit: Hit) -> None:
        self._inner = inner
        self._hit = hit

    async def put(self, ceremony_id: str, challenge: PasskeyChallenge, /) -> None:
        await self._hit("challenge_store.put")
        await self._inner.put(ceremony_id, challenge)

    async def take(self, ceremony_id: str, /) -> PasskeyChallenge | None:
        await self._hit("challenge_store.take")
        return await self._inner.take(ceremony_id)


class _TokenStore:
    def __init__(self, inner: MemoryTokenFlowStore, hit: Hit) -> None:
        self._inner = inner
        self._hit = hit

    async def save(self, record: TokenFlowRecord, /) -> None:
        await self._hit("token_store.save")
        await self._inner.save(record)

    async def get(self, token_hash: str, /) -> TokenFlowRecord | None:
        await self._hit("token_store.get")
        return await self._inner.get(token_hash)

    async def mark_consumed(self, token_hash: str, consumed_at: datetime, /) -> bool:
        await self._hit("token_store.mark_consumed")
        return await self._inner.mark_consumed(token_hash, consumed_at)

    async def delete_by_subject(self, purpose: str, subject: str, /) -> None:
        await self._hit("token_store.delete_by_subject")
        await self._inner.delete_by_subject(purpose, subject)

    async def replace_pending(self, record: TokenFlowRecord, /) -> None:
        await self._hit("token_store.replace_pending")
        await self._inner.replace_pending(record)


class _OtpStore:
    def __init__(self, inner: MemoryOtpStore, hit: Hit) -> None:
        self._inner = inner
        self._hit = hit

    async def create(self, record: OtpRecord, /) -> None:
        await self._hit("otp_store.create")
        await self._inner.create(record)

    async def find_active(self, email: str, purpose: str, /) -> OtpRecord | None:
        await self._hit("otp_store.find_active")
        return await self._inner.find_active(email, purpose)

    async def record_attempt(self, code_id: str, /) -> int:
        await self._hit("otp_store.record_attempt")
        return await self._inner.record_attempt(code_id)

    async def consume(self, code_id: str, /) -> bool:
        await self._hit("otp_store.consume")
        return await self._inner.consume(code_id)

    async def invalidate_by_id(self, code_id: str, /) -> None:
        await self._hit("otp_store.invalidate_by_id")
        await self._inner.invalidate_by_id(code_id)

    async def invalidate(self, email: str, purpose: str, /) -> None:
        await self._hit("otp_store.invalidate")
        await self._inner.invalidate(email, purpose)


def _delivery(harness: Harness) -> DeliveryHooks:
    """Hooks that write what they receive to the outbox, after the ``delivery.send`` fault point."""

    def link(kind: str) -> Callable[[DeliveryMessage], Awaitable[None]]:
        async def send(message: DeliveryMessage) -> None:
            await harness.hit("delivery.send")
            entry: JsonObject = {
                "kind": kind,
                "to": message.to,
                "user_id": message.subject,
                "token": message.token.expose(),
                "expires_at_ms": _ms(message.expires_at),
            }
            if kind == "sign_in_link":
                entry["binding"] = message.binding
            harness.deliver(entry)

        return send

    async def send_code(message: CodeDeliveryMessage) -> None:
        await harness.hit("delivery.send")
        harness.deliver(
            {
                "kind": "sign_in_code",
                "to": message.to,
                "user_id": message.subject,
                "code": message.code.expose(),
                "expires_at_ms": _ms(message.expires_at),
            }
        )

    return DeliveryHooks(
        send_password_reset=link("password_reset"),
        send_email_verification=link("email_verification"),
        send_account_unlock=link("account_unlock"),
        send_sign_in_link=link("sign_in_link"),
        send_sign_in_code=send_code,
    )


# State ---------------------------------------------------------------------------


class _UpstreamTransport:
    """Sends each ``https://<host>`` request to the fake upstream mapped for that host.

    The original host goes in ``x-forwarded-host``. It rewrites scheme and
    authority only and adds no limit of its own: the library's limits pass
    through to the inner transport, which never follows a redirect. Any other
    URL is recorded and refused, and the runner fails the scenario.
    """

    def __init__(self, harness: Harness, upstream: dict[str, str]) -> None:
        self._harness = harness
        self._upstream = upstream

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        original = urlsplit(request.url)
        target = self._upstream.get(original.netloc) if original.scheme == "https" else None
        if target is None:
            self._harness.unmapped.append(request.url)
            raise RequestRefusedError(
                f"no fake upstream stands in for {original.scheme}://{original.netloc}"
            )
        path = original.path + (f"?{original.query}" if original.query else "")
        headers = [(name, value) for name, value in request.headers if name != "x-forwarded-host"]
        headers.append(("x-forwarded-host", original.netloc))
        rewritten = dataclasses.replace(
            request, url=target.rstrip("/") + path, headers=tuple(headers)
        )
        return await self._harness.upstream_transport().send(rewritten, limits)


class State:
    """Every service and store one ``configure`` builds."""

    def __init__(self, harness: Harness, config: Mapping[str, Any]) -> None:  # noqa: PLR0912, PLR0915 - mirrors State
        self.harness = harness
        clock = harness.clock
        hit = harness.hit
        self.users = HarnessUsers(hit)
        lockout = _section(config, "lockout")
        lock_store = _section(lockout or {}, "store") or {}
        store_options: JsonObject = {}
        if "ttl_ms" in lock_store:
            store_options["ttl"] = _optional_duration(lock_store["ttl_ms"])
        if "max_entries" in lock_store:
            store_options["max_entries"] = _optional_count(lock_store["max_entries"])
        self.locks = MemoryLockoutStore(clock=clock, **store_options)
        lockout_options: JsonObject = {}
        if lockout is not None and "max_attempts" in lockout:
            lockout_options["max_attempts"] = _int(lockout["max_attempts"])
        if lockout is not None and "lock_duration_ms" in lockout:
            lockout_options["lock_duration"] = _duration(lockout["lock_duration_ms"])
        self.lockout = DefaultAccountLockout(
            store=_LockStore(self.locks, hit), clock=clock, **lockout_options
        )
        self.rates = MemoryRateLimitStore()
        rate_store = _RateStore(self.rates, hit)

        def limiter(limit: JsonObject) -> DefaultRateLimiter:
            options: JsonObject = {}
            if "limit" in limit:
                options["limit"] = _int(limit["limit"])
            if "window_ms" in limit:
                options["window"] = _duration(limit["window_ms"])
            return DefaultRateLimiter(store=rate_store, clock=clock, **options)

        self.limiter = limiter(_section(config, "rate_limit") or {})
        password = config.get("password")
        if password is not None and not isinstance(password, dict):
            raise ValueError("password must be an object or null")
        password_options: dict[str, int] = {}
        if password is not None and "iterations" in password:
            password_options["iterations"] = _int(cast("JsonObject", password)["iterations"])
        passwords = Pbkdf2PasswordHasher(**password_options)
        options: JsonObject = {
            "users": self.users,
            "clock": clock,
            "on_event": harness.emit,
            "sleep": harness.wait,
        }
        if password is not None:
            options["passwords"] = passwords
        resolver = _section(config, "resolver")
        if resolver is not None:
            options["resolve_unknown_identifier"] = self._resolver(resolver, passwords)
        if lockout is not None:
            options["lockout"] = self.lockout
        legacy = _section(config, "legacy")
        if legacy is not None:
            options["legacy_verifiers"] = [
                Pbkdf2Verifier() if "id" not in legacy else Pbkdf2Verifier(id=_str(legacy["id"]))
            ]
        self.token_store = MemoryTokenFlowStore()
        self.otp_store = MemoryOtpStore()
        mail = _section(config, "mail")
        if mail is not None:
            options["tokens"] = TokenFlowService(
                store=_TokenStore(self.token_store, hit), clock=clock
            )
            options["delivery"] = _delivery(harness)
            codes = _section(mail, "codes")
            if codes is not None:
                options["otp"] = IdentityOtpOptions(
                    store=_OtpStore(self.otp_store, hit),
                    digits=None if codes.get("digits") is None else _int(codes["digits"]),
                    ttl=None if codes.get("ttl_ms") is None else _duration(codes["ttl_ms"]),
                    max_attempts=(
                        None if codes.get("max_attempts") is None else _int(codes["max_attempts"])
                    ),
                )
        if config.get("log_only"):
            options["protection_mode"] = ProtectionMode.LOG_ONLY
        if "failed_sign_in_floor_ms" in config:
            options["failed_sign_in_floor"] = _int(config["failed_sign_in_floor_ms"]) * _MS
        rate_limits = _section(config, "rate_limits") or {}
        if rate_limits.get("default") is not None:
            options["rate_limiter"] = limiter(_section(rate_limits, "default") or {})
        if rate_limits.get("sign_in") is not None:
            options["rate_limiters"] = IdentityRateLimiters(
                sign_in=limiter(_section(rate_limits, "sign_in") or {})
            )
        self.service: IdentityService[HarnessUser] = IdentityService(**options)
        self.mfa_store = MemoryMfaStore()
        self.mfa = self._mfa_service(_section(config, "mfa") or {}, limiter)
        self.passkeys: PasskeyService | None = None
        self.relying_party: PasskeyRelyingParty | None = None
        passkeys = _section(config, "passkeys")
        if passkeys is not None:
            self.passkeys, self.relying_party = self._passkeys(passkeys, limiter)
        self.external: ExternalAuthFlow | None = None
        self.external_refusal: ExternalAuthError | None = None
        self.transients: dict[str, str] = {}
        external = _section(config, "external")
        if external is not None:
            try:
                self.external = self._external(external)
            except ExternalAuthError as error:
                self.external_refusal = error

    def _external(self, config: JsonObject) -> ExternalAuthFlow:
        """The ``external`` setting: one provider whose every request goes to a fake upstream."""
        clock = self.harness.clock
        upstream: object = config.get("upstream") or {}
        if not isinstance(upstream, dict):
            raise ValueError("external.upstream must map hosts to fake upstream URLs")
        transport = _UpstreamTransport(self.harness, cast("dict[str, str]", upstream))
        provider = self._external_provider(config, transport)
        flow_options: JsonObject = {"provider": provider, "clock": clock}
        if config.get("max_transient_age_ms") is not None:
            flow_options["max_transient_age"] = _int(config["max_transient_age_ms"]) * _MS
        return ExternalAuthFlow(**flow_options)

    def _external_provider(
        self, config: JsonObject, transport: _UpstreamTransport
    ) -> ExternalConnector:
        kind = config.get("provider")
        if kind == "oidc":
            return self._oidc_provider(config, transport)
        if kind == "apple":
            return _apple_provider(config, transport, self.harness.clock)
        if kind == "microsoft":
            return microsoft_provider(
                client_id=_str(config.get("client_id")),
                client_secret=_str(config.get("client_secret")),
                audience=_str(config.get("audience")),
                scopes=[
                    _str(scope) for scope in config.get("scopes", ["openid", "email", "profile"])
                ],
                transport=transport,
                clock=self.harness.clock,
            )
        if kind == "google":
            google: JsonObject = {
                "client_id": _str(config.get("client_id")),
                "client_secret": _str(config.get("client_secret") or ""),
                "transport": transport,
                "clock": self.harness.clock,
            }
            if config.get("scopes") is not None:
                google["scopes"] = [_str(scope) for scope in config["scopes"]]
            if config.get("azp") is not None:
                google["azp"] = AzpPolicy(_str(config["azp"]))
            return google_provider(**google)
        if kind in ("github", "discord"):
            make = github_provider if kind == "github" else discord_provider
            fixed: JsonObject = {
                "client_id": _str(config.get("client_id")),
                "client_secret": _str(config.get("client_secret") or ""),
                "transport": transport,
            }
            if config.get("scopes") is not None:
                fixed["scopes"] = [_str(scope) for scope in config["scopes"]]
            return make(**fixed)
        if kind != "oauth2":
            raise ValueError(f"external.provider {kind} is not served")
        return _oauth2_provider(config, transport)

    def _oidc_provider(
        self, config: JsonObject, transport: _UpstreamTransport
    ) -> ExternalConnector:
        if not isinstance(config.get("issuer"), str):
            raise ValueError("external.issuer goes with provider: oidc")
        options: JsonObject = {
            "issuer": config["issuer"],
            "client_id": _str(config.get("client_id")),
            "transport": transport,
            "clock": self.harness.clock,
        }
        if config.get("client_secret") is not None:
            options["client_secret"] = _str(config["client_secret"])
        if config.get("scopes") is not None:
            options["scopes"] = [_str(scope) for scope in config["scopes"]]
        return oidc_provider(**options)

    def _passkeys(
        self, config: JsonObject, limiter: Callable[[JsonObject], DefaultRateLimiter]
    ) -> tuple[PasskeyService, PasskeyRelyingParty]:
        """The ``passkeys`` setting: one relying party over fault-wrapped stores."""
        relying_party = PasskeyRelyingParty(
            id=_str(config.get("rp_id")),
            name=_str(config.get("rp_name")),
            origins=tuple(_str(origin) for origin in config.get("origins") or ()),
            top_origins=tuple(_str(origin) for origin in config.get("top_origins") or ()),
            related_origins=tuple(_str(origin) for origin in config.get("related_origins") or ()),
        )
        clock = self.harness.clock
        options: JsonObject = {
            "store": _PasskeyStore(MemoryPasskeyStore(), self.harness.hit),
            "challenges": _ChallengeStore(
                MemoryPasskeyChallengeStore(clock=clock), self.harness.hit
            ),
            "clock": clock,
            "on_event": self.harness.emit,
        }
        if config.get("user_verification") is not None:
            options["user_verification"] = PasskeyUserVerification(
                _str(config["user_verification"])
            )
        if config.get("max_passkeys_per_user") is not None:
            options["max_passkeys_per_user"] = _int(config["max_passkeys_per_user"])
        if config.get("challenge_ttl_ms") is not None:
            options["challenge_ttl"] = _duration(config["challenge_ttl_ms"])
        if config.get("algorithms") is not None:
            options["algorithms"] = [PasskeyAlgorithm(_str(name)) for name in config["algorithms"]]
        if config.get("rate_limit") is not None:
            options["rate_limiter"] = limiter(_section(config, "rate_limit") or {})
        if config.get("log_only"):
            options["protection_mode"] = ProtectionMode.LOG_ONLY
        return PasskeyService(**options), relying_party

    def passkey_service(self) -> tuple[PasskeyService, PasskeyRelyingParty]:
        """The configured passkey service and its relying party."""
        if self.passkeys is None or self.relying_party is None:
            raise BadArgsError("configure passkeys first")
        return self.passkeys, self.relying_party

    def external_flow(self) -> ExternalAuthFlow:
        """The configured flow, or what building it threw."""
        if self.external_refusal is not None:
            raise self.external_refusal
        if self.external is None:
            raise BadArgsError("configure external first")
        return self.external

    def keep(self, stored: str) -> str:
        """Keep a stored transient under a fresh handle."""
        handle = f"transient-{len(self.transients) + 1}"
        self.transients[handle] = stored
        return handle

    def stored(self, handle: str) -> str:
        """The stored transient a handle names."""
        stored = self.transients.get(handle)
        if stored is None:
            raise BadArgsError(f"no transient {handle}")
        return stored

    def _mfa_service(
        self, mfa: JsonObject, limiter: Callable[[JsonObject], DefaultRateLimiter]
    ) -> MfaService:
        options: JsonObject = {
            "store": _MfaStore(self.mfa_store, self.harness.hit),
            "clock": self.harness.clock,
            "on_event": self.harness.emit,
        }
        if "recovery_code_count" in mfa:
            options["recovery_code_count"] = _int(mfa["recovery_code_count"])
        if mfa.get("log_only"):
            options["protection_mode"] = ProtectionMode.LOG_ONLY
        if mfa.get("rate_limit") is not None:
            options["rate_limiter"] = limiter(_section(mfa, "rate_limit") or {})
        totp = _section(mfa, "totp")
        if totp is not None:
            totp_options: JsonObject = {}
            if totp.get("algorithm"):
                totp_options["algorithm"] = _str(totp["algorithm"])
            if "digits" in totp:
                totp_options["digits"] = _int(totp["digits"])
            if "period_ms" in totp:
                totp_options["period"] = _int(totp["period_ms"]) * _MS
            options["totp"] = MfaTotpOptions(**totp_options)
        return MfaService(**options)

    def _resolver(
        self, config: JsonObject, passwords: Pbkdf2PasswordHasher
    ) -> Callable[[str, str], Awaitable[HarnessUser | None]]:
        returns, password, login = (
            config.get("returns"),
            config.get("password"),
            config.get("login"),
        )
        if returns not in _RESOLVER_RETURNS:
            raise ValueError(f"resolver.returns must be one of {', '.join(_RESOLVER_RETURNS)}")
        if (returns == "create") != isinstance(password, str):
            raise ValueError("resolver.password goes with returns: create, and only with it")
        if (returns == "existing") != isinstance(login, str):
            raise ValueError("resolver.login goes with returns: existing, and only with it")
        users = self.users

        async def resolve(identifier: str, submitted: str) -> HarnessUser | None:
            if returns == "create":
                if submitted != password:
                    return None
                return await users.create(
                    {"login": identifier, "email": identifier if "@" in identifier else ""},
                    await passwords.hash(submitted),
                )
            if returns == "fail":
                raise RuntimeError("the resolver failed")
            if returns == "not_checked":
                raise PasswordNotCheckedError
            if returns == "existing":
                record = next((r for r in users.records.values() if r.user.login == login), None)
                return None if record is None else _copy(record.user)
            return None

        return resolve


# Ops -----------------------------------------------------------------------------


def _lockout_status(failures: int, locked: bool, locked_until: datetime | None) -> JsonObject:
    return {"failures": failures, "locked": locked, "locked_until_ms": _ms(locked_until)}


def _record(value: LockoutRecord) -> JsonObject:
    return {"failures": value.failures, "locked_until_ms": _ms(value.locked_until)}


def _method(value: object) -> MfaMethod | None:
    if value is None:
        return None
    if value in {"totp", "recovery"}:
        return MfaMethod(value)
    raise BadArgsError(f'expected null, "totp" or "recovery", got {json.dumps(value)}')


Op = Callable[[State, JsonObject], Awaitable[object]]

OP_ARGS: Final[dict[str, tuple[str, ...]]] = {
    "users.get": ("id",),
    "users.seed": ("login", "email"),
    "users.import": ("login", "email", "legacy"),
    "sign_up": ("login", "email", "password"),
    "sign_in": ("identifier", "password"),
    "reset_sign_in_throttle": ("identifier",),
    "lockout.reserve": ("user",),
    "lockout.release": ("user",),
    "lockout.reset": ("user",),
    "lockout.status": ("user",),
    "lockout_store.increment": ("user", "at_ms"),
    "lockout_store.get": ("user", "at_ms"),
    "lockout_store.size": (),
    "rate.check": ("key",),
    "rate.reset": ("key",),
    "rate_store.increment": ("key", "window_ms", "at_ms"),
    "rate_store.size": (),
    "mfa_store.activate": ("user", "secret", "step"),
    "mfa.start_enrollment": ("user", "issuer", "account_name"),
    "mfa.confirm_enrollment": ("user", "code"),
    "mfa.verify": ("user", "code", "method"),
    "mfa.regenerate_recovery_codes": ("user",),
    "mfa.disable": ("user",),
    "mfa.status": ("user",),
    "request_password_reset": ("email",),
    "reset_password": ("token", "password"),
    "request_email_verification": ("user", "email"),
    "verify_email": ("token", "session_user"),
    "request_account_unlock": ("user", "email"),
    "unlock_account": ("token",),
    "request_sign_in_link": ("email", "binding"),
    "consume_sign_in_link": ("token", "nonce", "require_binding"),
    "request_sign_in_code": ("email",),
    "verify_sign_in_code": ("email", "code"),
    "external.start": ("redirect_uri", "scopes", "prompt"),
    "external.finish": ("params", "transient"),
    "external.alter_transient": ("transient", "set"),
    "passkeys.start_registration": ("user_id", "name", "display_name"),
    "passkeys.finish_registration": ("ceremony_id", "user_id", "response", "name"),
    "passkeys.start_authentication": ("user_id",),
    "passkeys.finish_authentication": ("ceremony_id", "response", "user_id"),
    "passkeys.list": ("user_id",),
    "passkeys.rename": ("user_id", "credential_id", "name"),
    "passkeys.remove": ("user_id", "credential_id"),
}


def _arg_problem(op: str, args: object) -> str | None:
    if not isinstance(args, dict):
        return f"{op}: args must be an object"
    wanted = OP_ARGS.get(op, ())
    extra = next((key for key in cast("JsonObject", args) if key not in wanted), None)
    if extra is not None:
        return f"{op} takes no argument {extra}"
    missing = next((key for key in wanted if key not in args), None)
    return None if missing is None else f"{op} needs argument {missing}"


ERROR_CODES: Final = (
    "invalid_credentials",
    "invalid_token",
    "rate_limited",
    "weak_password",
    "identifier_taken",
    "email_not_verified",
    "mfa_not_enrolled",
    "mfa_already_enrolled",
    "passkey_limit_reached",
    "passkey_not_registered",
    "captcha_failed",
    "forbidden_origin",
)


async def _users_get(state: State, args: JsonObject) -> object:
    record = state.users.records.get(_str(args["id"]))
    credential = None if record is None else record.credential
    params = None if credential is None else credential.params
    return {
        "has_credential": credential is not None,
        "credential_params": None
        if params is None
        else {
            "algorithm": params.algorithm,
            "iterations": params.iterations,
            **({"settings": params.settings} if params.settings is not None else {}),
        },
        "legacy": record is not None and record.legacy is not None,
        "verified": record is not None and record.verified,
    }


async def _users_seed(state: State, args: JsonObject) -> object:
    user_id = state.users.seed(_str(args["login"]), _str(args["email"]))
    if user_id is None:
        raise BadArgsError("users.seed: the login or email is taken")
    return {"user_id": user_id}


async def _users_import(state: State, args: JsonObject) -> object:
    user_id = state.users.seed(_str(args["login"]), _str(args["email"]), _str(args["legacy"]))
    if user_id is None:
        raise BadArgsError("users.import: the login or email is taken")
    return {"user_id": user_id}


def _nullable_str(value: object) -> str | None:
    return None if value is None else _str(value)


async def _request_password_reset(state: State, args: JsonObject) -> object:
    await state.service.request_password_reset(_str(args["email"]))
    return {}


async def _reset_password(state: State, args: JsonObject) -> object:
    user_id = await state.service.reset_password(
        token=_str(args["token"]), password=_str(args["password"])
    )
    return {"user_id": user_id}


async def _request_email_verification(state: State, args: JsonObject) -> object:
    await state.service.request_email_verification(
        user_id=_str(args["user"]), email=_str(args["email"])
    )
    return {}


async def _verify_email(state: State, args: JsonObject) -> object:
    result = await state.service.verify_email(
        _str(args["token"]), session_user_id=_nullable_str(args["session_user"])
    )
    if isinstance(result, EmailVerified):
        return {"status": "success", "user_id": result.user_id, "email": result.email}
    return {"status": result.value}


async def _request_account_unlock(state: State, args: JsonObject) -> object:
    await state.service.request_account_unlock(
        user_id=_str(args["user"]), email=_str(args["email"])
    )
    return {}


async def _unlock_account(state: State, args: JsonObject) -> object:
    result = await state.service.unlock_account(_str(args["token"]))
    if isinstance(result, AccountUnlocked):
        return {"status": "success", "user_id": result.user_id}
    return {"status": result.value}


async def _request_sign_in_link(state: State, args: JsonObject) -> object:
    await state.service.request_sign_in_link(
        _str(args["email"]), binding=_nullable_str(args["binding"])
    )
    return {}


async def _consume_sign_in_link(state: State, args: JsonObject) -> object:
    require_binding = args["require_binding"]
    if not isinstance(require_binding, bool):
        raise BadArgsError("require_binding must be a boolean")
    result = await state.service.consume_sign_in_link(
        _str(args["token"]), nonce=_nullable_str(args["nonce"]), require_binding=require_binding
    )
    if isinstance(result, SignInLinkConsumed):
        return {"status": "success", "user_id": result.user_id, "email": result.email}
    return {"status": result.value}


async def _request_sign_in_code(state: State, args: JsonObject) -> object:
    await state.service.request_sign_in_code(_str(args["email"]))
    return {}


async def _verify_sign_in_code(state: State, args: JsonObject) -> object:
    result = await state.service.verify_sign_in_code(
        email=_str(args["email"]), code=_str(args["code"])
    )
    if result is None:
        return {"status": "invalid"}
    return {"status": "success", "user_id": result.user_id}


def _split_url(raw: str) -> JsonObject:
    """An authorization URL as origin, path and query; a repeated query name reads as a list."""
    url = urlsplit(raw)
    query: JsonObject = {}
    for key, value in parse_qsl(url.query, keep_blank_values=True):
        current = query.get(key)
        if current is None:
            query[key] = value
        elif isinstance(current, list):
            cast("list[str]", current).append(value)
        else:
            query[key] = [current, value]
    return {"origin": f"{url.scheme}://{url.netloc}", "path": url.path, "query": query}


def _callback_params(value: object) -> URLSearchParams:
    """Callback parameters from a map whose list values repeat the name, in order."""
    if not isinstance(value, dict):
        raise BadArgsError("params must map names to strings or lists of strings")
    params = URLSearchParams("")
    for key, inner in cast("JsonObject", value).items():
        for item in cast("list[object]", inner) if isinstance(inner, list) else [inner]:
            params.append(key, _str(item))
    return params


_STORED_NAMES: Final = {
    "redirectUri": "redirect_uri",
    "createdAt": "created_at",
    "codeVerifier": "code_verifier",
}


async def _external_start(state: State, args: JsonObject) -> object:
    scopes: object = args["scopes"]
    prompt: object = args["prompt"]
    started = await state.external_flow().start(
        redirect_uri=_str(args["redirect_uri"]),
        scopes=None
        if scopes is None
        else [
            _str(scope)
            for scope in (cast("list[object]", scopes) if isinstance(scopes, list) else [scopes])
        ],
        prompt=None if prompt is None else _str(prompt),
    )
    return {
        "url": _split_url(started.url),
        "transient": state.keep(json.dumps(stored_external_auth_transient(started.transient))),
    }


async def _external_finish(state: State, args: JsonObject) -> object:
    flow = state.external_flow()
    stored = cast("StoredExternalAuthTransient", json.loads(state.stored(_str(args["transient"]))))
    profile = await flow.finish(
        params=_callback_params(args["params"]),
        transient=restore_external_auth_transient(stored),
    )
    return {
        "provider": profile.provider,
        "subject": profile.subject,
        "email": profile.email,
        "email_verified": profile.email_verified,
        "name": profile.name,
        "given_name": profile.given_name,
        "family_name": profile.family_name,
        "picture": profile.picture,
        "raw": dict(profile.raw),
    }


async def _external_alter_transient(state: State, args: JsonObject) -> object:
    """Change stored-form fields; the op names them as TypeScript stores them, times in ms."""
    changes = args["set"]
    if not isinstance(changes, dict):
        raise BadArgsError("set must map stored-form fields to values")
    stored = cast("JsonObject", json.loads(state.stored(_str(args["transient"]))))
    for key, value in cast("JsonObject", changes).items():
        name = _STORED_NAMES.get(key, key)
        stored[name] = (
            _at(value).isoformat()
            if name == "created_at" and isinstance(value, int) and not isinstance(value, bool)
            else value
        )
    return {"transient": state.keep(json.dumps(stored))}


async def _sign_up(state: State, args: JsonObject) -> object:
    user = await state.service.sign_up(
        password=_str(args["password"]),
        profile={"login": _str(args["login"]), "email": _str(args["email"])},
    )
    return {"user_id": user.id}


async def _sign_in(state: State, args: JsonObject) -> object:
    user = await state.service.sign_in(
        identifier=_str(args["identifier"]), password=_str(args["password"])
    )
    return {"user_id": None if user is None else user.id}


async def _reset_sign_in_throttle(state: State, args: JsonObject) -> object:
    await state.service.reset_sign_in_throttle(_str(args["identifier"]))
    return {}


async def _lockout_reserve(state: State, args: JsonObject) -> object:
    result = await state.lockout.reserve_attempt(_str(args["user"]))
    return {
        **_lockout_status(result.failures, result.locked, result.locked_until),
        "just_locked": result.just_locked,
    }


async def _lockout_release(state: State, args: JsonObject) -> object:
    await state.lockout.release_attempt(_str(args["user"]))
    return {}


async def _lockout_reset(state: State, args: JsonObject) -> object:
    await state.lockout.reset(_str(args["user"]))
    return {}


async def _lockout_status_op(state: State, args: JsonObject) -> object:
    status = await state.lockout.status(_str(args["user"]))
    return _lockout_status(status.failures, status.locked, status.locked_until)


async def _lockout_store_increment(state: State, args: JsonObject) -> object:
    return _record(await state.locks.increment(_str(args["user"]), _at(_int(args["at_ms"]))))


async def _lockout_store_get(state: State, args: JsonObject) -> object:
    value = await state.locks.get(_str(args["user"]), _at(_int(args["at_ms"])))
    return None if value is None else _record(value)


async def _lockout_store_size(state: State, _args: JsonObject) -> object:
    # The ops file names MemoryLockoutStore.__len__, which len() calls.
    return {"size": state.locks.__len__()}


async def _rate_check(state: State, args: JsonObject) -> object:
    result = await state.limiter.check(_str(args["key"]))
    return {
        "allowed": result.allowed,
        "remaining": result.remaining,
        "reset_at_ms": _ms(result.reset_at),
        "retry_after_ms": _duration_ms(result.retry_after),
    }


async def _rate_reset(state: State, args: JsonObject) -> object:
    await state.limiter.reset(_str(args["key"]))
    return {}


async def _rate_store_increment(state: State, args: JsonObject) -> object:
    bucket = await state.rates.increment(
        _str(args["key"]), _int(args["window_ms"]) * _MS, _at(_int(args["at_ms"]))
    )
    return {"count": bucket.count, "reset_at_ms": _ms(bucket.reset_at)}


async def _rate_store_size(state: State, _args: JsonObject) -> object:
    # The ops file names MemoryRateLimitStore.__len__, which len() calls.
    return {"size": state.rates.__len__()}


async def _mfa_store_activate(state: State, args: JsonObject) -> object:
    user, secret = _str(args["user"]), Secret(_str(args["secret"]))
    await state.mfa_store.set_pending_totp(user, secret)
    return {"activated": await state.mfa_store.activate_totp(user, secret, _int(args["step"]))}


async def _mfa_start_enrollment(state: State, args: JsonObject) -> object:
    start = await state.mfa.start_enrollment(
        _str(args["user"]), issuer=_str(args["issuer"]), account_name=_str(args["account_name"])
    )
    return {"secret": start.base32.expose(), "provisioning_uri": start.otpauth_uri.expose()}


async def _mfa_confirm_enrollment(state: State, args: JsonObject) -> object:
    result = await state.mfa.confirm_enrollment(_str(args["user"]), _str(args["code"]))
    return {
        "confirmed": result is not None,
        "recovery_codes": []
        if result is None
        else [code.expose() for code in result.recovery_codes],
    }


async def _mfa_verify(state: State, args: JsonObject) -> object:
    method = _method(args["method"])
    result = await state.mfa.verify(_str(args["user"]), _str(args["code"]), method=method)
    if isinstance(result, MfaVerified):
        return {
            "valid": True,
            "reason": None,
            "method": str(result.method),
            "remaining_recovery_codes": result.remaining_recovery_codes
            if result.method is MfaMethod.RECOVERY
            else None,
        }
    return {
        "valid": False,
        "reason": str(result.reason),
        "method": None,
        "remaining_recovery_codes": None,
    }


async def _mfa_regenerate_recovery_codes(state: State, args: JsonObject) -> object:
    codes = await state.mfa.regenerate_recovery_codes(_str(args["user"]))
    return {"recovery_codes": [code.expose() for code in codes]}


async def _mfa_disable(state: State, args: JsonObject) -> object:
    await state.mfa.disable(_str(args["user"]))
    return {}


async def _mfa_status(state: State, args: JsonObject) -> object:
    return {"status": str(await state.mfa.enrollment_status(_str(args["user"])))}


def _passkey_json(passkey: Passkey) -> JsonObject:
    """A passkey as scenarios read it: canonical names, times in epoch milliseconds, no key."""
    return {
        "credential_id": passkey.credential_id,
        "user_id": passkey.user_id,
        "rp_id": passkey.rp_id,
        "sign_count": passkey.sign_count,
        "transports": list(passkey.transports),
        "aaguid": passkey.aaguid,
        "multi_device": passkey.multi_device,
        "backed_up": passkey.backed_up,
        "name": passkey.name,
        "created_at_ms": _ms(passkey.created_at),
        "last_used_at_ms": _ms(passkey.last_used_at),
    }


def _response(value: object) -> JsonObject:
    if not isinstance(value, dict):
        raise BadArgsError("response must be an object")
    return cast("JsonObject", value)


async def _passkeys_start_registration(state: State, args: JsonObject) -> object:
    service, relying_party = state.passkey_service()
    ceremony = await service.start_registration(
        relying_party=relying_party,
        user=PasskeyUser(
            id=_str(args["user_id"]),
            name=_str(args["name"]),
            display_name=_nullable_str(args["display_name"]),
        ),
    )
    return {"ceremony_id": ceremony.ceremony_id, "options": ceremony.options}


async def _passkeys_finish_registration(state: State, args: JsonObject) -> object:
    service, relying_party = state.passkey_service()
    result = await service.finish_registration(
        relying_party=relying_party,
        ceremony_id=_str(args["ceremony_id"]),
        user_id=_str(args["user_id"]),
        response=_response(args["response"]),
        name=_nullable_str(args["name"]),
    )
    if isinstance(result, PasskeyRegistered):
        return {
            "status": "registered",
            "passkey": _passkey_json(result.passkey),
            "user_verified": result.user_verified,
        }
    return {"status": "refused", "reason": str(result.reason)}


async def _passkeys_start_authentication(state: State, args: JsonObject) -> object:
    service, relying_party = state.passkey_service()
    ceremony = await service.start_authentication(
        relying_party=relying_party, user_id=_nullable_str(args["user_id"])
    )
    return {"ceremony_id": ceremony.ceremony_id, "options": ceremony.options}


async def _passkeys_finish_authentication(state: State, args: JsonObject) -> object:
    service, relying_party = state.passkey_service()
    result = await service.finish_authentication(
        relying_party=relying_party,
        ceremony_id=_str(args["ceremony_id"]),
        response=_response(args["response"]),
        user_id=_nullable_str(args["user_id"]),
    )
    if isinstance(result, PasskeyVerified):
        return {
            "status": "verified",
            "user_id": result.user_id,
            "passkey": _passkey_json(result.passkey),
            "user_verified": result.user_verified,
        }
    return {"status": "refused", "reason": str(result.reason)}


async def _passkeys_list(state: State, args: JsonObject) -> object:
    service, relying_party = state.passkey_service()
    passkeys = await service.list_passkeys(_str(args["user_id"]), relying_party.id)
    return {"passkeys": [_passkey_json(passkey) for passkey in passkeys]}


async def _passkeys_rename(state: State, args: JsonObject) -> object:
    service, _ = state.passkey_service()
    renamed = await service.rename_passkey(
        _str(args["user_id"]), _str(args["credential_id"]), _str(args["name"])
    )
    return {"renamed": renamed}


async def _passkeys_remove(state: State, args: JsonObject) -> object:
    service, _ = state.passkey_service()
    removed = await service.remove_passkey(_str(args["user_id"]), _str(args["credential_id"]))
    return {"removed": removed}


OPS: Final[dict[str, Op]] = {
    "users.get": _users_get,
    "users.seed": _users_seed,
    "users.import": _users_import,
    "request_password_reset": _request_password_reset,
    "reset_password": _reset_password,
    "request_email_verification": _request_email_verification,
    "verify_email": _verify_email,
    "request_account_unlock": _request_account_unlock,
    "unlock_account": _unlock_account,
    "request_sign_in_link": _request_sign_in_link,
    "consume_sign_in_link": _consume_sign_in_link,
    "request_sign_in_code": _request_sign_in_code,
    "verify_sign_in_code": _verify_sign_in_code,
    "sign_up": _sign_up,
    "sign_in": _sign_in,
    "reset_sign_in_throttle": _reset_sign_in_throttle,
    "lockout.reserve": _lockout_reserve,
    "lockout.release": _lockout_release,
    "lockout.reset": _lockout_reset,
    "lockout.status": _lockout_status_op,
    "lockout_store.increment": _lockout_store_increment,
    "lockout_store.get": _lockout_store_get,
    "lockout_store.size": _lockout_store_size,
    "rate.check": _rate_check,
    "rate.reset": _rate_reset,
    "rate_store.increment": _rate_store_increment,
    "rate_store.size": _rate_store_size,
    "mfa_store.activate": _mfa_store_activate,
    "mfa.start_enrollment": _mfa_start_enrollment,
    "mfa.confirm_enrollment": _mfa_confirm_enrollment,
    "mfa.verify": _mfa_verify,
    "mfa.regenerate_recovery_codes": _mfa_regenerate_recovery_codes,
    "mfa.disable": _mfa_disable,
    "mfa.status": _mfa_status,
    "external.start": _external_start,
    "external.finish": _external_finish,
    "external.alter_transient": _external_alter_transient,
    "passkeys.start_registration": _passkeys_start_registration,
    "passkeys.finish_registration": _passkeys_finish_registration,
    "passkeys.start_authentication": _passkeys_start_authentication,
    "passkeys.finish_authentication": _passkeys_finish_authentication,
    "passkeys.list": _passkeys_list,
    "passkeys.rename": _passkeys_rename,
    "passkeys.remove": _passkeys_remove,
}

FAULT_POINTS: Final = (
    *(
        f"users.{method}"
        for method in (
            "create",
            "find_by_identifier",
            "find_by_email",
            "email_of",
            "get_credential",
            "set_credential",
            "replace_credential",
            "reset_credential",
            "mark_email_verified",
            "get_legacy_credential",
            "clear_legacy_credential",
        )
    ),
    *(f"lockout_store.{method}" for method in ("get", "increment", "lock", "release", "clear")),
    "rate_store.increment",
    "rate_store.reset",
    *(
        f"token_store.{method}"
        for method in ("save", "get", "mark_consumed", "delete_by_subject", "replace_pending")
    ),
    *(
        f"otp_store.{method}"
        for method in (
            "create",
            "find_active",
            "record_attempt",
            "consume",
            "invalidate_by_id",
            "invalidate",
        )
    ),
    "delivery.send",
    *(
        f"mfa_store.{point}"
        for point in ("confirm", "rotate_recovery", "advance", "spend_recovery", "disable", "get")
    ),
    *(
        f"passkey_store.{point}"
        for point in ("list", "find", "add", "record_use", "rename", "remove")
    ),
    "challenge_store.put",
    "challenge_store.take",
)
_FAULT_KEYS: Final = ("optional", "plain", "error", "refuse", "after", "times", "before")


def _fault_problem(faults: object) -> str | None:  # noqa: PLR0911 - one message per mistake
    if not isinstance(faults, dict):
        return "faults must be an object"
    for point, fault in cast("JsonObject", faults).items():
        if point not in FAULT_POINTS:
            return f"the harness does not wrap fault point {point}"
        if not isinstance(fault, dict):
            return f"fault {point} must be an object"
        fault = cast("JsonObject", fault)
        unknown = next((key for key in fault if key not in _FAULT_KEYS), None)
        if unknown is not None:
            return f"fault {point} has unknown field {unknown}"
        code = fault.get("error")
        if code is not None and code not in ERROR_CODES:
            return f"fault {point}: {code} is not an identity error code"
        for raw in cast("list[object]", fault.get("before") or []):
            step = cast("JsonObject", raw) if isinstance(raw, dict) else {}
            kinds = [key for key in step if key != "args"]
            if len(kinds) != 1 or ("call" in step) == ("clock" in step):
                return f"fault {point}: a before step is exactly one of call or clock"
            if "call" in step:
                if step["call"] not in OPS:
                    return f"fault {point}: the harness does not serve before op {step['call']}"
                bad = _arg_problem(step["call"], step.get("args") or {})
                if bad is not None:
                    return f"fault {point}: {bad}"
            elif _clock_problem(step["clock"]) is not None:
                return (
                    f"fault {point}: a before clock step needs exactly one of set_ms or a"
                    " positive advance_ms"
                )
    return None


def _clock_problem(body: object) -> str | None:
    move = cast("JsonObject", body) if isinstance(body, dict) else {}
    if len(move) == 1:
        to, by = move.get("set_ms"), move.get("advance_ms")
        if isinstance(to, int) and not isinstance(to, bool):
            return None
        if isinstance(by, int) and not isinstance(by, bool) and by > 0:
            return None
    return "the body is { set_ms } or { advance_ms } in epoch milliseconds"


# The harness ---------------------------------------------------------------------


def _invalid(description: str) -> JsonObject:
    return {"error": "invalid_request", "error_description": description}


@dataclass
class Harness:
    """The control API in front of the configured identity services."""

    clock: ManualClock = field(default_factory=lambda: ManualClock(_at(START_MS)))
    state: State | None = None
    faults: JsonObject = field(default_factory=dict[str, Any])
    hits: dict[str, int] = field(default_factory=dict[str, int])
    fired: dict[str, int] = field(default_factory=dict[str, int])
    running: set[str] = field(default_factory=set[str])
    sink: list[JsonObject] | None = None
    outbox: list[JsonObject] | None = None
    waited: timedelta | None = None
    befores: list[JsonObject] | None = None
    broken: str | None = None
    unmapped: list[str] = field(default_factory=list[str])
    transport: AiohttpTransport | None = None

    def upstream_transport(self) -> AiohttpTransport:
        """The one transport every fake upstream request goes through, opened on first use."""
        if self.transport is None:
            self.transport = AiohttpTransport(allow_private_network=True)
        return self.transport

    def set_faults(self, faults: JsonObject) -> None:
        """Replace the armed faults and their counts."""
        self.faults = faults
        self.hits.clear()
        self.fired.clear()
        self.running.clear()

    async def wait(self, duration: timedelta) -> None:
        """Record what the failed-sign-in floor asked to wait."""
        if self.waited is not None:
            self.waited += duration

    def emit(self, event: IdentityEvent) -> None:
        """Record an event for the running call's answer."""
        if self.sink is not None:
            self.sink.append(event_json(event))

    def deliver(self, entry: JsonObject) -> None:
        """Record what a delivery hook received for the running call's answer."""
        if self.outbox is not None:
            self.outbox.append(entry)

    def move_clock(self, body: object) -> str | None:
        """Apply a clock body and return why it was refused, if it was."""
        problem = _clock_problem(body)
        if problem is not None:
            return problem
        move = cast("JsonObject", body)
        if "set_ms" in move:
            self.clock.set(_at(move["set_ms"]))
        else:
            self.clock.advance(move["advance_ms"] * _MS)
        return None

    def now_ms(self) -> int:
        """The harness clock's time in epoch milliseconds."""
        return epoch_milliseconds(self.clock.now())

    async def hit(self, point: str) -> bool:
        """Apply the fault armed at ``point``; ``True`` means refuse without failing."""
        fault = cast("JsonObject | None", self.faults.get(point))
        if fault is None or point in self.running:
            return False
        count = self.hits.get(point, 0)
        self.hits[point] = count + 1
        after = fault.get("after") or 0
        times = fault.get("times")
        if count < after or (times is not None and count >= after + times):
            return False
        self.fired[point] = self.fired.get(point, 0) + 1
        before = cast("list[JsonObject]", fault.get("before") or [])
        if before:
            self.running.add(point)
            outer = self.befores
            try:
                for step in before:
                    if "clock" in step:
                        refused = self.move_clock(step["clock"])
                        if refused is not None:
                            self.broken = f"before clock step at {point}: {refused}"
                        continue
                    answer = await self.invoke(step["call"], step.get("args") or {}, record=True)
                    if outer is not None:
                        outer.append({"op": step["call"], **answer})
            finally:
                self.running.discard(point)
                self.befores = outer
        if fault.get("plain"):
            raise RuntimeError(f"harness fault at {point}")
        if fault.get("error"):
            raise IdentityError(fault["error"])
        return fault.get("refuse") is True

    async def invoke(self, op: str, args: JsonObject, *, record: bool) -> JsonObject:
        """Run one op and build its answer."""
        answer: JsonObject = {}
        events: list[JsonObject] = []
        befores: list[JsonObject] = []
        outbox: list[JsonObject] = []
        previous = (self.sink, self.outbox, self.befores, self.waited)
        if record:
            self.sink, self.outbox, self.befores = events, outbox, befores
            self.waited = timedelta(0)
        waited = timedelta(0)
        assert self.state is not None
        try:
            answer["ok"] = await OPS[op](self.state, args)
        except BadArgsError:
            raise
        except Exception as error:  # noqa: BLE001 - every failure is an answer
            answer["error"] = error_json(error)
        finally:
            if record:
                waited = self.waited or timedelta(0)
                self.sink, self.outbox, self.befores, self.waited = previous
        if self.unmapped:
            answer["unmapped"] = self.unmapped
            self.unmapped = []
        if record:
            answer["events"] = events
            answer["outbox"] = outbox
            answer["waited_ms"] = round(waited / _MS)
            if befores:
                answer["before_answers"] = befores
        answer["now_ms"] = self.now_ms()
        return answer

    async def handle(self, method: str, path: str, body: object) -> tuple[int, object]:  # noqa: PLR0911, PLR0912 - one branch per route
        """Answer one control request."""
        if method == "GET" and path == "/__conformance/info":
            return 200, {
                "language": "python",
                "role": "identity",
                "ops": list(OPS),
                "op_args": {op: list(args) for op, args in OP_ARGS.items()},
                "fault_points": list(FAULT_POINTS),
                "error_codes": list(ERROR_CODES),
            }
        if method == "GET" and path == "/__conformance/identity/faults":
            return 200, {"fired": dict(self.fired)}
        if method != "POST":
            return 404, {"error": "not_found"}
        if path == "/__conformance/identity/reset":
            self.state = None
            self.clock.set(_at(START_MS))
            self.set_faults({})
            return 204, None
        if path == "/__conformance/clock":
            refused = self.move_clock(body)
            if refused is not None:
                return 400, _invalid(refused)
            return 200, {"now_ms": self.now_ms()}
        if path == "/__conformance/identity/configure":
            config = cast("JsonObject", body) if isinstance(body, dict) else {}
            if body is not None and not isinstance(body, dict):
                return 400, _invalid("configure takes an object")
            unknown = _unknown_key(config)
            if unknown is not None:
                return 400, _invalid(f"unknown field {unknown}")
            faults: object = config.get("faults") or {}
            bad = _fault_problem(faults)
            if bad is not None:
                return 400, _invalid(bad)
            try:
                self.state = State(self, config)
            except (BadArgsError, ValueError, TypeError) as error:
                return 400, _invalid(str(error))
            self.set_faults(cast("JsonObject", faults))
            return 204, None
        if path == "/__conformance/identity/faults":
            faults = cast("object", {}) if body is None else body
            bad = _fault_problem(faults)
            if bad is not None:
                return 400, _invalid(bad)
            self.set_faults(cast("JsonObject", faults))
            return 204, None
        if path in {
            "/__conformance/identity/call",
            "/__conformance/identity/batch",
            "/__conformance/identity/parallel",
        }:
            return await self._calls(path, body)
        return 404, {"error": "not_found"}

    async def _calls(self, path: str, body: object) -> tuple[int, object]:  # noqa: PLR0911
        if self.state is None:
            return 503, {"error": "not_seeded"}
        single = path.endswith("/call")
        raw = [body] if single else cast("JsonObject", body or {}).get("calls")
        if not isinstance(raw, list) or not all(isinstance(call, dict) for call in raw):  # pyright: ignore[reportUnknownVariableType]
            return 400, {"error": "invalid_request", "error_description": "calls must be objects"}
        calls = cast("list[JsonObject]", raw)
        unknown = next((call for call in calls if call.get("op") not in OPS), None)
        if unknown is not None:
            return 404, {"error": "unknown_op", "op": unknown.get("op")}
        for call in calls:
            bad = _arg_problem(call["op"], call.get("args") or {})
            if bad is not None:
                return 400, _invalid(bad)
        self.broken = None
        try:
            if path.endswith("/parallel"):
                answers = list(
                    await asyncio.gather(
                        *(self.invoke(c["op"], c.get("args") or {}, record=False) for c in calls)
                    )
                )
            else:
                answers = [
                    await self.invoke(call["op"], call.get("args") or {}, record=True)
                    for call in calls
                ]
        except BadArgsError as error:
            return 400, _invalid(str(error))
        if self.broken is not None:
            return 500, {"error": "harness_failure", "error_description": self.broken}
        return 200, answers[0] if single else {"answers": answers}


def make_app(harness: Harness) -> web.Application:
    """The aiohttp application serving ``harness``."""

    async def handle(request: web.Request) -> web.StreamResponse:
        """Answer one control request."""
        try:
            text = await request.text()
            body: object = json.loads(text) if text else None
            status, payload = await harness.handle(request.method, request.path, body)
        except ValueError as error:
            status, payload = 400, {"error": "invalid_request", "error_description": str(error)}
        except Exception as error:  # noqa: BLE001 - the harness cannot answer
            status = 500
            payload = {"error": "harness_failure", "error_description": type(error).__name__}
        if payload is None:
            return web.Response(status=status)
        return web.json_response(payload, status=status)

    app = web.Application(client_max_size=1024**3)
    app.router.add_route("*", "/{tail:.*}", handle)
    return app


async def serve(port: int, *, exit_with_stdin: bool) -> None:
    """Serve the harness on ``127.0.0.1`` until a signal (or closed stdin) stops it."""
    runner = web.AppRunner(make_app(Harness()), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()
    bound = runner.addresses[0][1]
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"Listening on http://127.0.0.1:{bound}", flush=True)

    if exit_with_stdin:

        def watch_stdin() -> None:
            while os.read(0, 65536):
                pass
            with contextlib.suppress(RuntimeError):  # the loop already closed
                loop.call_soon_threadsafe(stop.set)

        threading.Thread(target=watch_stdin, name="stdin-watch", daemon=True).start()
    try:
        await stop.wait()
    finally:
        await runner.cleanup()


def main() -> None:
    """Parse ``--port`` and ``--exit-with-stdin`` and serve."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--exit-with-stdin", action="store_true")
    arguments = parser.parse_args()
    asyncio.run(serve(arguments.port, exit_with_stdin=arguments.exit_with_stdin))


if __name__ == "__main__":
    main()
