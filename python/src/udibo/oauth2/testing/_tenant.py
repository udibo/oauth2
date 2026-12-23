"""A stand-in for a Udibo Identity tenant, for testing an app that signs in against one.

Ported from ``typescript/src/testing/tenant.ts``.
"""

from __future__ import annotations

import asyncio
import base64
import re
import uuid
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final, TypeVar, cast

from udibo.oauth2 import _json
from udibo.oauth2._url import parse_url
from udibo.oauth2.asgi import AsgiApp
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.errors import AccessDeniedError, InvalidRequestError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.models import Token
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret
from udibo.oauth2.server import (
    AcceptScope,
    AccessTokenRequest,
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    AuthorizeAuthenticationRequest,
    ClientCredentialsGrant,
    GenerateTokenRequest,
    RefreshTokenGrant,
    RefreshTokenRequest,
    RejectScope,
    ScopeDecision,
    StaticSigningKeyProvider,
    TokenGenerator,
    TokenPolicy,
    TokenTypeHint,
    default_token_policy,
    generate_signing_key,
    generate_token,
    jwt_token_generator,
    opaque_token_generator,
)
from udibo.oauth2.testing._memory import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryTokenStore,
    MemoryUserService,
)
from udibo.oauth2.testing._tenant_models import (
    FakeTenantClient,
    FakeTenantGrant,
    FakeTenantLinkedAccount,
    FakeTenantMembership,
    FakeTenantOrganization,
    FakeTenantOrganizationRole,
    FakeTenantSignIn,
    FakeTenantTokenRequest,
    FakeTenantUser,
)
from udibo.oauth2.text import decode_form, forgiving_base64_decode, utf8_decode, utf16_length
from udibo.oauth2.transport import (
    HttpLimits,
    HttpTransport,
    RequestRefusedError,
    ResponseTooLargeError,
    TransportTimeoutError,
)
from udibo.oauth2.url import safe_return_to

__all__ = ["FakeTenant", "create_fake_tenant"]

_T = TypeVar("_T")

_PATHS: Final = {
    "authorization": "/api/oauth2/authorize",
    "token": "/api/oauth2/token",
    "revocation": "/api/oauth2/revoke",
    "introspection": "/api/oauth2/introspect",
    "userinfo": "/api/oauth2/userinfo",
    "jwks": "/api/oauth2/jwks",
}

_MAX_PERMISSIONS: Final = 50
_MAX_REGISTERED_PERMISSIONS: Final = 500
_MAX_BATCH_IDS: Final = 100
_DEFAULT_PAGE_SIZE: Final = 20
_MAX_PAGE_SIZE: Final = 100
_METADATA_MAX_BYTES: Final = 16 * 1024
_METADATA_MAX_DEPTH: Final = 8
_INVITATION_LIFETIME: Final = timedelta(days=7)
_RETURN_TO_MAX_LENGTH: Final = 2048
_SLUG: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# JavaScript's \s and String.prototype.trim set: whitespace plus line terminators.
_JS_SPACE_CHARS: Final = "".join(
    chr(code)
    for code in (
        *(9, 10, 11, 12, 13, 32, 0xA0, 0x1680),
        *range(0x2000, 0x200B),
        *(0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF),
    )
)
_JS_SPACE: Final = re.escape(_JS_SPACE_CHARS)
_EMAIL: Final = re.compile(f"[^{_JS_SPACE}@]+@[^{_JS_SPACE}@]+\\.[^{_JS_SPACE}@]+")
_CONTROL_CHARACTERS: Final = re.compile("[\x00-\x1f\x7f-\x9f]")
_ASCII_CONTROL_CHARACTERS: Final = re.compile("[\x00-\x1f\x7f]")
_PERCENT: Final = re.compile("%[0-9A-Fa-f]{2}")

_BUILT_IN_ROLES: Final = (("owner", "Owner"), ("admin", "Admin"), ("member", "Member"))
_ORGANIZATIONS_READ: Final = "identity:organizations:read"
_MACHINE_SCOPES: Final = (_ORGANIZATIONS_READ, "identity:organizations:write")
_OIDC_SCOPES: Final = ("openid", "profile", "email")
_RESOURCE_GRANTS_READ: Final = "resource_grants.read"
_RESOURCE_TYPE_MAX_LENGTH: Final = 64
_RESOURCE_ID_MAX_LENGTH: Final = 255
_UNSTATED_ALLOWLIST: Final = (
    "A client_credentials application has to state the scopes its tokens may "
    "be granted: pass `scopes`, an empty tuple to deny every scope."
)
_ORGANIZATION_ID_REFUSAL: Final = "organization_id is only accepted on the refresh_token grant"
_USER_TOKEN_REFUSAL: Final = (
    "Resource grants are placed and read by your application, not by the person "
    "using it. Call this with your application's own client credentials after "
    "deciding, in your own logic, that the share is allowed."
)
_MACHINE_TOKEN_REFUSAL: Final = "A machine credential has no self to answer for."
_OWNER: Final = "owner"
_MANAGER_ROLES: Final = ("owner", "admin")
_DEFAULT_ROLES: Final = ("member",)
_BUILT_IN_APP_ROLES: Final = ("owner", "admin", "support", "member")
_LOGIN_SESSION_COOKIE: Final = "fake_tenant_session"
_ORGANIZATION_NOT_FOUND: Final = "Organization not found"
_MEMBER_NOT_FOUND: Final = "organization member not found"
_PERSON_ONLY: Final[Mapping[str, object]] = {"reason": "machine_token"}


# Records -------------------------------------------------------------------


@dataclass(slots=True, kw_only=True)
class _Issuance:
    organization_id: str | None = None
    session_id: str | None = None


@dataclass(slots=True, kw_only=True, eq=False)
class _SignIn:
    user_id: str
    organization_id: str | None = None
    session_id: str | None = None


@dataclass(slots=True, kw_only=True)
class _Credential:
    organization_id: str | None = None
    session_id: str | None = None
    bound_session_id: str | None = None
    refresh_token: str | None = None
    sign_in: _SignIn | None = None


@dataclass(slots=True, kw_only=True)
class _ChosenSignIn:
    user_id: str
    organization_id: str | None
    user_agent: str | None
    ip_address: str | None


@dataclass(slots=True, kw_only=True)
class _DefinedRole:
    id: str
    slug: str
    name: str
    permissions: tuple[str, ...]


@dataclass(slots=True, kw_only=True)
class _AppRoleAssignment:
    id: str
    organization_id: str
    user_id: str
    role_id: str


@dataclass(slots=True, kw_only=True, eq=False)
class _MembershipGrant:
    id: str
    organization_id: str
    user_id: str
    role: str
    invited_by_user_id: str | None
    accepted_at: datetime | None
    return_to: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(slots=True, kw_only=True)
class _Organization:
    id: str
    slug: str
    name: str
    metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime
    grants: list[_MembershipGrant] = field(default_factory=list[_MembershipGrant])
    permissions: dict[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])


@dataclass(slots=True, kw_only=True)
class _Invitation:
    id: str
    organization_id: str
    email: str
    role: str
    invited_by_user_id: str | None
    expires_at: datetime
    accepted_at: datetime | None
    accepted_by_user_id: str | None
    return_to: str | None
    created_at: datetime
    updated_at: datetime
    deleted_at: datetime | None


@dataclass(slots=True, kw_only=True)
class _LoginSession:
    id: str
    secret: str
    user_id: str
    created_at: datetime
    last_active_at: datetime
    ip_address: str | None
    user_agent: str | None


@dataclass(slots=True, kw_only=True)
class _LinkedAccount:
    id: str
    user_id: str
    provider: str
    display_name: str
    email: str | None
    created_at: datetime


@dataclass(slots=True, kw_only=True)
class _Caller:
    user: FakeTenantUser
    organization_id: str | None
    access_token: str


@dataclass(slots=True, kw_only=True)
class _ResourceGrant:
    id: str
    grant: FakeTenantGrant
    role: str
    role_id: str | None


# Helpers -------------------------------------------------------------------


def _new_id() -> str:
    return str(uuid.uuid4())


def _machine_scope_ceiling(client: FakeTenantClient) -> tuple[str, ...]:
    return tuple(scope for scope in client.scopes or () if scope in _MACHINE_SCOPES)


def _is_built_in_role(slug: str) -> bool:
    return any(built_in == slug for built_in, _ in _BUILT_IN_ROLES)


def _role_slug_of(permissions: Iterable[str]) -> str:
    parts: list[str] = []
    for permission in permissions:
        part = re.sub("[^a-z0-9]+", "-", permission.lower()).strip("-")
        if part:
            parts.append(part)
    return "-".join(parts) or "grant"


def _json_response(body: object, status: int = 200) -> Response:
    return Response(
        status=status,
        headers=(("content-type", "application/json"),),
        body=_json.dumps(body).encode("utf-8"),
    )


def _no_content() -> Response:
    return Response(status=204)


def _problem(status: int, detail: str, extensions: Mapping[str, object] | None = None) -> Response:
    return Response(
        status=status,
        headers=(("content-type", "application/problem+json"),),
        body=_json.dumps({"status": status, "detail": detail, **(extensions or {})}).encode(
            "utf-8"
        ),
    )


def _invalid(field_name: str, message: str) -> Response:
    return _problem(400, message, {"fieldErrors": {field_name: message}})


def _no_store(response: Response) -> Response:
    kept = tuple(pair for pair in response.headers if pair[0] != "cache-control")
    return Response(
        status=response.status,
        headers=(*kept, ("cache-control", "no-store")),
        body=response.body,
    )


def _as_permissions(value: object) -> tuple[str, ...] | None:
    items: object = [value] if isinstance(value, str) else value
    if not isinstance(items, list):
        return None
    listed = cast("list[object]", items)
    if not 0 < len(listed) <= _MAX_PERMISSIONS:
        return None
    if not all(isinstance(entry, str) and entry for entry in listed):
        return None
    return tuple(cast("list[str]", listed))


def _text_of(request: Request) -> str:
    return utf8_decode(request.body)


def _json_body(request: Request) -> object:
    """The JSON body, or ``None`` when empty or not JSON (TypeScript's ``undefined``)."""
    text = _text_of(request)
    if not text:
        return None
    try:
        return _json.loads(text)
    except ValueError:
        return None


def _is_empty_body(request: Request) -> bool:
    text = _text_of(request)
    if not text.strip(_JS_SPACE_CHARS):
        return True
    try:
        body = _json.loads(text)
    except ValueError:
        return False
    return isinstance(body, dict) and not body


def _depth_of(value: object) -> int:
    if isinstance(value, dict):
        children: list[object] = list(cast("dict[str, object]", value).values())
    elif isinstance(value, list):
        children = cast("list[object]", value)
    else:
        return 0
    return 1 + max((_depth_of(child) for child in children), default=0)


def _metadata_problem(value: object) -> str | None:
    if not isinstance(value, dict):
        return "Metadata must be a JSON object"
    value = cast("dict[str, object]", value)
    if _depth_of(value) > _METADATA_MAX_DEPTH:
        return f"Metadata must not nest deeper than {_METADATA_MAX_DEPTH} levels"
    text = _json.dumps(value)
    if len(text.encode("utf-8", "surrogatepass")) > _METADATA_MAX_BYTES:
        return f"Metadata must be at most {_METADATA_MAX_BYTES} bytes"
    if "\\u0000" in text:
        return "Metadata must not contain NUL characters"
    return None


def _name_problem(value: object) -> str | None:
    if (
        not isinstance(value, str)
        or not 1 <= utf16_length(value) <= 100
        or _CONTROL_CHARACTERS.search(value)
    ):
        return "name must be 1 to 100 characters with no control characters"
    return None


def _slug_problem(value: object) -> str | None:
    if not isinstance(value, str) or utf16_length(value) > 100 or not _SLUG.fullmatch(value):
        return "Must be lowercase letters, numbers and single hyphens"
    return None


def _iso(date: datetime | None) -> str | None:
    """Format as JavaScript's ``Date.prototype.toISOString`` does."""
    if date is None:
        return None
    utc = date.astimezone(UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def _encode_cursor(row_id: str, direction: str) -> str:
    return base64.b64encode(
        _json.dumps({"id": row_id, "direction": direction}).encode("latin-1")
    ).decode("ascii")


def _decode_cursor(value: str | None) -> tuple[str, str] | None:
    if not value:
        return None
    decoded = forgiving_base64_decode(value)
    if decoded is None:
        return None
    try:
        cursor = _json.loads(decoded.decode("latin-1"))
    except ValueError:
        return None
    if not isinstance(cursor, dict):
        return None
    fields = cast("dict[str, object]", cursor)
    row_id, direction = fields.get("id"), fields.get("direction")
    if isinstance(row_id, str) and direction in ("next", "prev"):
        return row_id, str(direction)
    return None


def _query(request: Request) -> list[tuple[str, str]]:
    url = parse_url(request.url)
    if url is None:
        return []
    return decode_form(url.search.removeprefix("?"))


def _first(pairs: list[tuple[str, str]], name: str) -> str | None:
    return next((value for key, value in pairs if key == name), None)


_HEX_DIGITS: Final = "0123456789abcdefABCDEF"


def _js_number(value: str) -> float:
    """``Number(value)``: trimmed decimal, hex, binary or octal; ``nan`` otherwise."""
    text = value.strip(_JS_SPACE_CHARS)
    if not text:
        return 0.0
    for prefix, base, digits in (("0x", 16, _HEX_DIGITS), ("0b", 2, "01"), ("0o", 8, "01234567")):
        if text[:2].lower() == prefix:
            body = text[2:]
            if body and all(char in digits for char in body):
                return float(int(body, base))
            return float("nan")
    if re.fullmatch(r"[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)", text):
        return float(text.replace("Infinity", "inf"))
    return float("nan")


def _page(rows: list[dict[str, Any]], request: Request) -> dict[str, Any]:
    params = _query(request)
    limit_text = _first(params, "limit")
    requested = _DEFAULT_PAGE_SIZE if limit_text is None else _js_number(limit_text)
    if requested == requested and requested not in (float("inf"), float("-inf")):  # noqa: PLR0124 - NaN check
        limit = min(max(int(requested // 1), 1), _MAX_PAGE_SIZE)
    else:
        limit = _DEFAULT_PAGE_SIZE
    ordered = sorted(rows, key=lambda row: _utf16_key(row["id"]))
    cursor = _decode_cursor(_first(params, "cursor"))
    if cursor is not None and cursor[1] == "prev":
        before = [row for row in ordered if _utf16_key(row["id"]) < _utf16_key(cursor[0])]
        data = before[-limit:]
        has_more = len(before) > limit
    else:
        after = (
            [row for row in ordered if _utf16_key(row["id"]) > _utf16_key(cursor[0])]
            if cursor is not None
            else ordered
        )
        data = after[:limit]
        has_more = len(after) > limit
    if not data:
        return {"data": data, "cursors": {"next": None, "prev": None}, "hasMore": False}
    first = _utf16_key(data[0]["id"])
    return {
        "data": data,
        "cursors": {
            "next": _encode_cursor(data[-1]["id"], "next"),
            "prev": _encode_cursor(data[0]["id"], "prev")
            if any(_utf16_key(row["id"]) < first for row in ordered)
            else None,
        },
        "hasMore": has_more,
    }


def _utf16_key(value: str) -> bytes:
    """Order strings by UTF-16 code units, as JavaScript's ``<`` does."""
    return value.encode("utf-16-be", "surrogatepass")


def _locale_key(value: str) -> tuple[str, str]:
    """Approximate ``localeCompare``: case-insensitive first, then exact."""
    return value.casefold(), value


def _cookie_value(request: Request, name: str) -> str | None:
    for pair in (request.header("cookie") or "").split(";"):
        separator = pair.find("=")
        if separator == -1:
            continue
        if pair[:separator].strip(_JS_SPACE_CHARS) == name:
            return pair[separator + 1 :].strip(_JS_SPACE_CHARS)
    return None


def _decode_segment(segment: str) -> str | None:
    """``decodeURIComponent``: ``None`` for a malformed escape or invalid UTF-8."""
    out = bytearray()
    index = 0
    while index < len(segment):
        char = segment[index]
        if char == "%":
            if not _PERCENT.match(segment, index):
                return None
            out.append(int(segment[index + 1 : index + 3], 16))
            index += 3
        else:
            out.extend(char.encode("utf-8", "surrogatepass"))
            index += 1
    try:
        return bytes(out).decode("utf-8")
    except UnicodeDecodeError:
        return None


def _form_of(request: Request) -> list[tuple[str, str]] | None:
    content_type = (request.header("content-type") or "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        return None
    return decode_form(_text_of(request))


def _secret_text(value: str | Secret) -> str:
    return value.expose() if isinstance(value, Secret) else value


# Token policy and generator ---------------------------------------------------


@dataclass(frozen=True, slots=True)
class _TenantTokenPolicy:
    base: TokenPolicy[FakeTenantClient, FakeTenantUser]

    async def accepted_scope(
        self, client: FakeTenantClient, user: FakeTenantUser | None, scope: Scope | None, /
    ) -> ScopeDecision:
        if not scope or user is not None:
            return AcceptScope()
        ceiling = _machine_scope_ceiling(client)
        allowed = not any(name in _OIDC_SCOPES for name in scope) and all(
            name in ceiling for name in scope
        )
        return AcceptScope() if allowed else RejectScope()

    async def access_token_expires_at(
        self, client: FakeTenantClient, user: FakeTenantUser | None, scope: Scope | None, /
    ) -> datetime | None:
        return await self.base.access_token_expires_at(client, user, scope)

    async def refresh_token_expires_at(
        self, client: FakeTenantClient, user: FakeTenantUser, scope: Scope | None, /
    ) -> datetime | None:
        return await self.base.refresh_token_expires_at(client, user, scope)

    async def refresh_token_family_expires_at(
        self,
        client: FakeTenantClient,
        user: FakeTenantUser | None,
        family_created_at: datetime,
        scope: Scope | None,
        /,
    ) -> datetime | None:
        return await self.base.refresh_token_family_expires_at(
            client, user, family_created_at, scope
        )


@dataclass(frozen=True, slots=True)
class _TenantTokenGenerator:
    issuance_of: Callable[[str], _Issuance | None]
    record_credential: Callable[[str, _Issuance, FakeTenantClient], None]
    jwt_generator: Callable[
        [FakeTenantClient, FakeTenantUser | None, str | None],
        TokenGenerator[FakeTenantClient, FakeTenantUser],
    ]
    opaque: TokenGenerator[FakeTenantClient, FakeTenantUser]

    async def generate_access_token(
        self, request: AccessTokenRequest[FakeTenantClient, FakeTenantUser], /
    ) -> str | Secret:
        client, user = request.client, request.user
        issuance = (self.issuance_of(user.id) if user is not None else None) or _Issuance()
        if client.access_token_format == "jwt":
            generator = self.jwt_generator(client, user, issuance.organization_id)
            generated = await generator.generate_access_token(request)
        else:
            generated = await self.opaque.generate_access_token(request)
        access_token = _secret_text(generated)
        self.record_credential(access_token, issuance, client)
        return access_token

    async def generate_refresh_token(
        self, request: RefreshTokenRequest[FakeTenantClient, FakeTenantUser], /
    ) -> str | Secret:
        return await self.opaque.generate_refresh_token(request)


Route = Callable[[Request, list[str]], Awaitable[Response]]


class FakeTenant:
    """A stand-in for a Udibo Identity tenant, for testing an app that signs in against one.

    It answers the tenant's protocol surface (discovery, authorize, token,
    revocation, introspection, UserInfo, JWKS), the caller's own
    ``GET /api/memberships``, ``POST /api/check`` and ``POST /api/check/batch``,
    the organization API under ``/api/organizations`` and the account API under
    ``/api/account``, with the same shapes and refusals a real tenant uses. To
    the app itself it answers the ``client_credentials`` grant, for a client
    registered with it, and ``GET /api/resource-grants`` under that machine
    token once the client holds ``resource_grants.read``.

    Nothing here is interactive: :meth:`sign_in_as` decides who the next
    authorization request authenticates, and there is no consent step. Point
    the app under test at :attr:`issuer`, and send its requests through
    :attr:`transport` (in process) or serve :meth:`asgi` on that origin.
    Build one with :func:`create_fake_tenant`.
    """

    def __init__(self, *, issuer: str, clock: Clock = SYSTEM_CLOCK) -> None:
        """Answer as ``issuer`` (its origin), timing everything by ``clock``.

        Raises:
            ValueError: When ``issuer`` is not an absolute URL.

        """
        parsed = parse_url(issuer)
        if parsed is None or parsed.origin == "null":
            raise ValueError(f"{issuer!r} is not an absolute URL")
        self.issuer: Final = parsed.origin
        self._clock = clock
        self._signing_keys = StaticSigningKeyProvider([generate_signing_key()])
        self._users: dict[str, FakeTenantUser] = {}
        self._user_metadata: dict[str, dict[str, Any]] = {}
        self._organizations: dict[str, _Organization] = {}
        self._defined_roles: dict[str, _DefinedRole] = {}
        self._deregistered_permissions: set[str] = set()
        self._app_roles: list[_AppRoleAssignment] = []
        self._invitations: dict[str, _Invitation] = {}
        self._resource_types: set[str] = set()
        self._grants: list[_ResourceGrant] = []
        self._resource_role_ids: dict[str, str] = {}
        self._login_sessions: dict[str, _LoginSession] = {}
        self._linked_accounts: dict[str, _LinkedAccount] = {}
        self._credentials: dict[str, _Credential] = {}
        self._redirect_origins: set[str] = set()
        self._signed_in: _ChosenSignIn | None = None
        self._pending_issuance: dict[str, _Issuance] = {}
        self._issuance_locks: dict[str, asyncio.Lock] = {}
        self._issuance_waiters: dict[str, int] = {}
        self._sign_in_of_code: dict[str, _SignIn] = {}
        self._sign_in_of_refresh_token: dict[str, _SignIn] = {}

        self._user_service: MemoryUserService[FakeTenantUser] = MemoryUserService()
        self._client_service: MemoryClientService[FakeTenantClient, FakeTenantUser] = (
            MemoryClientService(user_service=self._user_service)
        )
        self._code_service: MemoryAuthorizationCodeService[FakeTenantClient, FakeTenantUser] = (
            MemoryAuthorizationCodeService(
                client_service=self._client_service, user_service=self._user_service, clock=clock
            )
        )
        self._token_service: MemoryTokenStore[FakeTenantClient, FakeTenantUser] = MemoryTokenStore(
            client_service=self._client_service,
            user_service=self._user_service,
            authorization_code_service=self._code_service,
            clock=clock,
        )
        self._token_policy: TokenPolicy[FakeTenantClient, FakeTenantUser] = _TenantTokenPolicy(
            cast("TokenPolicy[FakeTenantClient, FakeTenantUser]", default_token_policy(clock=clock))
        )
        self._token_generator: TokenGenerator[FakeTenantClient, FakeTenantUser] = (
            _TenantTokenGenerator(
                issuance_of=self._pending_issuance.get,
                record_credential=self._record_credential,
                jwt_generator=self._jwt_generator,
                opaque=cast(
                    "TokenGenerator[FakeTenantClient, FakeTenantUser]", opaque_token_generator()
                ),
            )
        )
        services: AuthorizationServerServices[FakeTenantClient, FakeTenantUser] = (
            AuthorizationServerServices(
                client_service=self._client_service,
                token_service=self._token_service,
                token_policy=self._token_policy,
                token_generator=self._token_generator,
                user_service=self._user_service,
                authorization_code_service=self._code_service,
            )
        )
        self._services = services
        base = self.issuer
        context = AuthorizationServerContext(
            services=services,
            issuer=base,
            authorization_endpoint=f"{base}{_PATHS['authorization']}",
            token_endpoint=f"{base}{_PATHS['token']}",
            revocation_endpoint=f"{base}{_PATHS['revocation']}",
            introspection_endpoint=f"{base}{_PATHS['introspection']}",
            userinfo_endpoint=f"{base}{_PATHS['userinfo']}",
            jwks_endpoint=f"{base}{_PATHS['jwks']}",
        )

        def resolve(
            _request: Request,
        ) -> AuthorizationServerContext[FakeTenantClient, FakeTenantUser]:
            return context

        self._server: AuthorizationServer[FakeTenantClient, FakeTenantUser] = AuthorizationServer(
            resolve=resolve,
            grants=AuthorizationServerGrants(
                authorization_code=AuthorizationCodeGrant(allow_refresh_token=True, clock=clock),
                refresh_token=RefreshTokenGrant(clock=clock),
                client_credentials=ClientCredentialsGrant(clock=clock),
            ),
            signing_keys=self._signing_keys,
            clock=clock,
            scopes_supported=["openid", "profile", "email", "offline_access", *_MACHINE_SCOPES],
            user_claims=self._user_claims,
            can_introspect_token=self._can_introspect_token,
            introspection_claims=self._introspection_claims,
        )
        self.transport: Final[HttpTransport] = _FakeTenantTransport(self)
        """Sends requests to this tenant in process: pass it as an app's HTTP transport."""
        self._routes: dict[str, Callable[[Request], Awaitable[Response]]] = {
            "GET /.well-known/oauth-authorization-server": self._server.handle_metadata_request,
            "GET /.well-known/openid-configuration": self._server.handle_oidc_metadata_request,
            f"GET {_PATHS['authorization']}": self._authorize,
            f"POST {_PATHS['token']}": self._token,
            f"POST {_PATHS['revocation']}": self._revocation,
            f"POST {_PATHS['introspection']}": self._server.handle_introspection_request,
            f"GET {_PATHS['userinfo']}": self._userinfo,
            f"POST {_PATHS['userinfo']}": self._userinfo,
            f"GET {_PATHS['jwks']}": self._server.handle_jwks_request,
            "GET /api/memberships": self._memberships,
            "POST /api/check": self._check,
            "POST /api/check/batch": self._check_batch,
            "GET /api/resource-grants": self._list_resource_grants,
        }
        segment = "([^/]+)"
        organization_api, account_api = self._organization_api, self._account_api
        self._patterns: list[tuple[str, re.Pattern[str], Route]] = [
            ("GET", re.compile("/api/organizations"), organization_api(self._list_organizations)),
            ("POST", re.compile("/api/organizations"), organization_api(self._create_organization)),
            ("GET", re.compile("/api/organizations/offers"), organization_api(self._list_offers)),
            (
                "POST",
                re.compile(f"/api/organizations/offers/{segment}/accept"),
                organization_api(self._accept_offer),
            ),
            (
                "GET",
                re.compile(f"/api/organizations/{segment}"),
                organization_api(self._get_organization),
            ),
            (
                "PATCH",
                re.compile(f"/api/organizations/{segment}"),
                organization_api(self._patch_organization),
            ),
            (
                "DELETE",
                re.compile(f"/api/organizations/{segment}"),
                organization_api(self._delete_organization),
            ),
            (
                "GET",
                re.compile(f"/api/organizations/{segment}/members"),
                organization_api(self._list_members),
            ),
            (
                "GET",
                re.compile(f"/api/organizations/{segment}/member-roles"),
                organization_api(self._list_member_roles),
            ),
            (
                "GET",
                re.compile(f"/api/organizations/{segment}/members/{segment}/roles"),
                organization_api(self._list_member_app_roles),
            ),
            (
                "POST",
                re.compile(f"/api/organizations/{segment}/members/{segment}/roles"),
                organization_api(self._grant_member_app_role),
            ),
            (
                "DELETE",
                re.compile(f"/api/organizations/{segment}/members/{segment}/roles/{segment}"),
                organization_api(self._revoke_member_app_role),
            ),
            (
                "DELETE",
                re.compile(f"/api/organizations/{segment}/members/{segment}/{segment}"),
                organization_api(self._revoke_membership),
            ),
            (
                "POST",
                re.compile(f"/api/organizations/{segment}/invitations"),
                organization_api(self._invite),
            ),
            (
                "GET",
                re.compile(f"/api/organizations/{segment}/invitations"),
                organization_api(self._list_invitations),
            ),
            (
                "DELETE",
                re.compile(f"/api/organizations/{segment}/invitations/{segment}"),
                organization_api(self._withdraw_invitation),
            ),
            ("GET", re.compile("/api/account"), account_api(self._read_account)),
            ("PATCH", re.compile("/api/account"), account_api(self._patch_account)),
            ("GET", re.compile("/api/account/sessions"), account_api(self._list_sessions)),
            (
                "POST",
                re.compile("/api/account/sessions/revoke-others"),
                account_api(self._revoke_other_sessions),
            ),
            (
                "DELETE",
                re.compile(f"/api/account/sessions/{segment}"),
                account_api(self._revoke_session),
            ),
            (
                "GET",
                re.compile("/api/account/linked-accounts"),
                account_api(self._list_linked_accounts),
            ),
            (
                "DELETE",
                re.compile(f"/api/account/linked-accounts/{segment}"),
                account_api(self._unlink_account),
            ),
        ]

    # Serving -----------------------------------------------------------------

    async def handle(self, request: Request, /) -> Response:
        """Answer one request to the tenant; any other path is a 404 problem."""
        url = parse_url(request.url)
        if url is None:
            return _problem(404, "Not found")
        pathname = url.pathname
        exact = self._routes.get(f"{request.method} {pathname}")
        if exact is not None:
            return await exact(request)
        for method, pattern, handler in self._patterns:
            if method != request.method:
                continue
            match = pattern.fullmatch(pathname)
            if match is None:
                continue
            params = [_decode_segment(group) for group in match.groups()]
            if any(param is None for param in params):
                break
            return await handler(request, cast("list[str]", params))
        return _problem(404, "Not found")

    def asgi(self) -> AsgiApp:
        """Serve the tenant as an ASGI app, on the origin passed as ``issuer``."""
        return AsgiApp(self.handle)

    # Seeding -----------------------------------------------------------------

    async def add_client(self, client: FakeTenantClient) -> None:
        """Register an application.

        Raises:
            ValueError: On a duplicate id, or a ``client_credentials``
                application without ``scopes``.

        """
        if "client_credentials" in client.grants and client.scopes is None:
            raise ValueError(_UNSTATED_ALLOWLIST)
        await self._client_service.add(client, client.secret or None)
        for uri in client.redirect_uris:
            parsed = parse_url(uri)
            if parsed is not None and parsed.origin != "null":
                self._redirect_origins.add(parsed.origin)

    async def add_user(self, user: FakeTenantUser) -> None:
        """Add a person.

        Raises:
            ValueError: On a duplicate id or username.

        """
        await self._user_service.add(user, _new_id())
        self._users[user.id] = user
        self._user_metadata[user.id] = dict(user.user_metadata)

    def add_organization(self, organization: FakeTenantOrganization) -> None:
        """Add an organization.

        Raises:
            ValueError: On a duplicate id.

        """
        if organization.id in self._organizations:
            raise ValueError(f'Organization "{organization.id}" already exists')
        now = self._clock.now()
        self._organizations[organization.id] = _Organization(
            id=organization.id,
            slug=organization.slug,
            name=organization.name if organization.name is not None else organization.slug,
            metadata={},
            created_at=now,
            updated_at=now,
        )

    def add_member(
        self,
        organization_id: str,
        user_id: str,
        membership: FakeTenantMembership | None = None,
    ) -> None:
        """Make a person a member, replacing earlier membership grants, pending ones included.

        Email-address invitations remain.

        Raises:
            LookupError: When the organization does not exist.

        """
        organization = self._organizations.get(organization_id)
        if organization is None:
            raise LookupError(f'Organization "{organization_id}" does not exist')
        membership = membership if membership is not None else FakeTenantMembership()
        organization.grants = [grant for grant in organization.grants if grant.user_id != user_id]
        roles = membership.roles or _DEFAULT_ROLES
        for role in dict.fromkeys(roles):
            self._new_grant(
                organization,
                user_id,
                role,
                invited_by_user_id=None,
                accepted_at=self._clock.now(),
                return_to=None,
            )
        organization.permissions[user_id] = membership.permissions

    def remove_member(self, organization_id: str, user_id: str) -> None:
        """End a membership, with the application roles it held there.

        The person's pending membership grants go too; email-address
        invitations remain. From then on introspection and ``/api/check``
        stop answering for that organization on credentials issued in it, and
        UserInfo drops its ``org_*`` claims; a JWT access token or ID token
        already minted keeps its claims until it expires.
        """
        organization = self._organizations.get(organization_id)
        if organization is None:
            return
        organization.grants = [grant for grant in organization.grants if grant.user_id != user_id]
        organization.permissions.pop(user_id, None)
        self._end_app_roles(organization_id, user_id)

    def define_organization_role(self, role: FakeTenantOrganizationRole) -> str:
        """Define a tenant-wide role beside the built-in tiers and return its id.

        Invitations may then offer it, ``member-roles`` lists it, and an
        organization's manager may grant it to a member. Defining a slug again
        changes its name and permissions and keeps its id.

        Raises:
            ValueError: On a built-in slug, an id another role holds, a new id
                for a slug already defined, or a permission
                :meth:`deregister_permission` removed.

        """
        if _is_built_in_role(role.slug):
            raise ValueError(f'"{role.slug}" is a built-in organization role')
        existing = self._defined_roles.get(role.slug)
        existing_id = existing.id if existing is not None else None
        if role.id is not None and existing_id is not None and role.id != existing_id:
            raise ValueError(f'Role "{role.slug}" already has the id "{existing_id}"')
        role_id = role.id if role.id is not None else existing_id or _new_id()
        holder = self._defined_role_by_id(role_id)
        if holder is not None and holder.slug != role.slug:
            raise ValueError(f'Role id "{role_id}" belongs to "{holder.slug}"')
        unregistered = next((key for key in role.permissions if not self._registered(key)), None)
        if unregistered is not None:
            raise ValueError(f'Permission "{unregistered}" is not registered')
        self._defined_roles[role.slug] = _DefinedRole(
            id=role_id,
            slug=role.slug,
            name=role.name if role.name is not None else role.slug,
            permissions=role.permissions,
        )
        return role_id

    def deregister_permission(self, key: str) -> None:
        """Remove a permission key from the tenant's registry, as an administrator deleting it does.

        Every role, person, membership and grant naming the key keeps it but
        confers it no more. The removal lasts for the fake's life.
        """
        self._deregistered_permissions.add(key)

    def register_resource_type(self, resource_type: str) -> None:
        """Register a resource type, so ``/api/check`` accepts it."""
        self._resource_types.add(resource_type)

    def grant(self, grant: FakeTenantGrant) -> None:
        """Add a resource grant, for ``/api/check`` and ``/api/resource-grants``."""
        role = grant.role if grant.role is not None else _role_slug_of(grant.permissions)
        role_id: str | None
        if _is_built_in_role(role):
            role_id = None
        else:
            defined = self._defined_roles.get(role)
            role_id = defined.id if defined is not None else self._resource_role_ids.get(role)
            if role_id is None:
                role_id = _new_id()
                self._resource_role_ids[role] = role_id
        self._grants.append(_ResourceGrant(id=_new_id(), grant=grant, role=role, role_id=role_id))

    def link_account(self, user_id: str, account: FakeTenantLinkedAccount) -> str:
        """Link an external account to a person, as the account API lists it, and return its id.

        Raises:
            LookupError: When the person does not exist.

        """
        if user_id not in self._users:
            raise LookupError(f'User "{user_id}" does not exist')
        linked = _LinkedAccount(
            id=_new_id(),
            user_id=user_id,
            provider=account.provider,
            display_name=(
                account.display_name if account.display_name is not None else account.provider
            ),
            email=account.email,
            created_at=self._clock.now(),
        )
        self._linked_accounts[linked.id] = linked
        return linked.id

    def sign_in_as(self, user_id: str | None, sign_in: FakeTenantSignIn | None = None) -> None:
        """Choose who the next authorization requests authenticate as, until called again.

        With nobody chosen, authorize answers ``access_denied``. Each
        authorization request is a sign-in that starts a new login session,
        which the account API lists, and sets a cookie naming it on the
        tenant's origin. A request that sends that cookie back continues the
        session instead while it is live and belongs to the person chosen.
        When a first-party application signs in again in a session it
        continues, the credentials the session issued before are revoked.
        """
        chosen = sign_in if sign_in is not None else FakeTenantSignIn()
        self._signed_in = (
            _ChosenSignIn(
                user_id=user_id,
                organization_id=chosen.organization_id,
                user_agent=chosen.user_agent,
                ip_address=chosen.ip_address,
            )
            if user_id
            else None
        )

    async def issue_access_token(self, request: FakeTenantTokenRequest) -> str:
        """Mint an access token without the browser flow, for testing an API directly.

        JWT or opaque as the client is registered. It belongs to no login session.

        Raises:
            LookupError: When the client or user does not exist.

        """
        client = await self._client_service.get(request.client_id)
        user = self._users.get(request.user_id)
        if client is None:
            raise LookupError(f'Client "{request.client_id}" does not exist')
        if user is None:
            raise LookupError(f'User "{request.user_id}" does not exist')
        scope = Scope(request.scope)
        organization_id = (
            request.organization_id
            if request.organization_id is not None
            else self._sole_organization_of(user.id)
        )

        async def issue() -> str:
            token = await generate_token(
                allow_refresh_token=False,
                clock=self._clock,
                token_policy=self._token_policy,
                token_generator=self._token_generator,
                request=GenerateTokenRequest(client=client, user=user, scope=scope),
            )
            await self._token_service.save(token)
            return token.access_token.expose()

        return await self._with_issuance(user.id, _Issuance(organization_id=organization_id), issue)

    # Standing ------------------------------------------------------------------

    def _accepted_roles(self, organization_id: str | None, user_id: str) -> list[str]:
        if not organization_id:
            return []
        organization = self._organizations.get(organization_id)
        if organization is None:
            return []
        return [
            grant.role
            for grant in organization.grants
            if grant.user_id == user_id and grant.accepted_at is not None
        ]

    def _is_member(self, organization_id: str | None, user_id: str) -> bool:
        return bool(self._accepted_roles(organization_id, user_id))

    def _holds_any(self, organization_id: str, user_id: str, roles: Iterable[str]) -> bool:
        wanted = set(roles)
        return any(role in wanted for role in self._accepted_roles(organization_id, user_id))

    def _defined_role_by_id(self, role_id: str) -> _DefinedRole | None:
        return next((role for role in self._defined_roles.values() if role.id == role_id), None)

    def _app_roles_held(self, organization_id: str, user_id: str) -> list[_AppRoleAssignment]:
        return [
            assignment
            for assignment in self._app_roles
            if assignment.organization_id == organization_id and assignment.user_id == user_id
        ]

    def _registered(self, key: str) -> bool:
        return key not in self._deregistered_permissions

    def _app_role_permissions(self, organization_id: str, user_id: str) -> list[str]:
        held: list[str] = []
        for assignment in self._app_roles_held(organization_id, user_id):
            role = self._defined_role_by_id(assignment.role_id)
            if role is not None:
                held.extend(role.permissions)
        return held

    def _permissions_in(self, user_id: str, organization_id: str | None = None) -> dict[str, None]:
        """The person's permissions, as an insertion-ordered set."""
        user = self._users.get(user_id)
        held: list[str] = list(user.permissions) if user is not None else []
        if organization_id is not None and self._is_member(organization_id, user_id):
            held.extend(self._organizations[organization_id].permissions.get(user_id, ()))
            held.extend(self._app_role_permissions(organization_id, user_id))
        return dict.fromkeys(key for key in held if self._registered(key))

    def _organization_claims(
        self, user_id: str, organization_id: str | None = None
    ) -> dict[str, object]:
        if not organization_id or not self._is_member(organization_id, user_id):
            return {}
        return {
            "org_id": organization_id,
            "org_slug": self._organizations[organization_id].slug,
            "org_roles": self._accepted_roles(organization_id, user_id),
        }

    def _authorization_claims(
        self, user_id: str, organization_id: str | None = None
    ) -> dict[str, object]:
        claims = self._organization_claims(user_id, organization_id)
        org_id = cast("str | None", claims.get("org_id"))
        return {"permissions": list(self._permissions_in(user_id, org_id)), **claims}

    def _record_credential(
        self, access_token: str, issuance: _Issuance, client: FakeTenantClient
    ) -> None:
        self._credentials[access_token] = _Credential(
            organization_id=issuance.organization_id,
            session_id=issuance.session_id,
            bound_session_id=None if client.type == "third-party" else issuance.session_id,
        )

    def _jwt_generator(
        self,
        client: FakeTenantClient,
        user: FakeTenantUser | None,
        organization_id: str | None,
    ) -> TokenGenerator[FakeTenantClient, FakeTenantUser]:
        def user_claims(*_args: object) -> Mapping[str, object]:
            assert user is not None
            return {
                "username": user.username,
                **self._authorization_claims(user.id, organization_id),
            }

        return cast(
            "TokenGenerator[FakeTenantClient, FakeTenantUser]",
            jwt_token_generator(
                signing_keys=self._signing_keys,
                issuer=self.issuer,
                clock=self._clock,
                audience=client.audience if client.audience is not None else client.id,
                user_claims=user_claims if user is not None else None,
            ),
        )

    def _user_claims(
        self, user: FakeTenantUser, _scope: Scope | None, _context: object, /
    ) -> Mapping[str, object]:
        signed_in = self._signed_in
        claims: dict[str, object] = {"preferred_username": user.username}
        if user.name is not None:
            claims["name"] = user.name
        if user.email is not None:
            claims["email"] = user.email
            if user.email:
                claims["email_verified"] = user.email_verified
        claims.update(
            self._organization_claims(
                user.id,
                signed_in.organization_id
                if signed_in is not None and signed_in.user_id == user.id
                else None,
            )
        )
        return claims

    def _can_introspect_token(
        self,
        client: FakeTenantClient,
        token: Token[FakeTenantClient, FakeTenantUser],
        _token_type: object,
    ) -> bool:
        return client.secret is not None and client.secret != "" and client.id == token.client.id

    def _introspection_claims(
        self, token: Token[FakeTenantClient, FakeTenantUser]
    ) -> Mapping[str, object]:
        if token.user is None:
            return {}
        credential = self._credentials.get(token.access_token.expose())
        return self._authorization_claims(
            token.user.id, credential.organization_id if credential is not None else None
        )

    async def _with_issuance(
        self, user_id: str | None, issuance: _Issuance, work: Callable[[], Awaitable[_T]]
    ) -> _T:
        if not user_id:
            return await work()
        lock = self._issuance_locks.get(user_id)
        if lock is None:
            lock = self._issuance_locks[user_id] = asyncio.Lock()
        waiters = self._issuance_waiters.get(user_id, 0) + 1
        self._issuance_waiters[user_id] = waiters
        try:
            async with lock:
                self._pending_issuance[user_id] = issuance
                try:
                    return await work()
                finally:
                    self._pending_issuance.pop(user_id, None)
        finally:
            # Drop the lock once nobody waits on it, as TypeScript drops its
            # queue entry, so a tenant shared across event loops never keeps
            # a lock bound to a loop that has gone.
            remaining = self._issuance_waiters[user_id] - 1
            if remaining:
                self._issuance_waiters[user_id] = remaining
            else:
                del self._issuance_waiters[user_id]
                del self._issuance_locks[user_id]

    async def _authenticated(
        self, request: Request, machine_refusal: Mapping[str, object] | None = None
    ) -> _Caller | Response:
        try:
            context = await self._server.resource_server.authenticate(request)
        except Exception as error:  # noqa: BLE001 - answered as the resource server would
            return self._server.resource_server.handle_auth_error(error)
        token = context.token
        if token.user is None:
            return _problem(403, _MACHINE_TOKEN_REFUSAL, machine_refusal)
        user = self._users.get(token.user.id, token.user)
        access_token = token.access_token.expose()
        credential = self._credentials.get(access_token)
        organization_id = credential.organization_id if credential is not None else None
        return _Caller(
            user=user,
            organization_id=organization_id if self._is_member(organization_id, user.id) else None,
            access_token=access_token,
        )

    def _resource_permissions(self, user_id: str, kind: str, resource_id: str) -> dict[str, None]:
        held = self._permissions_in(user_id)
        for entry in self._grants:
            grant = entry.grant
            if grant.resource.type != kind or grant.resource.id != resource_id:
                continue
            admits = (
                grant.subject.id == user_id
                if grant.subject.type == "user"
                else self._is_member(grant.subject.id, user_id)
            )
            if admits:
                held.update(
                    dict.fromkeys(key for key in grant.permissions if self._registered(key))
                )
        return held

    @staticmethod
    def _answer(asked: Iterable[str], held: Mapping[str, None]) -> dict[str, bool]:
        return {permission: permission in held for permission in asked}

    def _sole_organization_of(self, user_id: str) -> str | None:
        joined = [
            organization.id
            for organization in self._organizations.values()
            if self._is_member(organization.id, user_id)
        ]
        return joined[0] if len(joined) == 1 else None

    def _requested_organization(self, requested: str, user_id: str) -> str:
        organization = self._organizations.get(requested) or next(
            (o for o in self._organizations.values() if o.slug == requested), None
        )
        if organization is None or not self._is_member(organization.id, user_id):
            raise InvalidRequestError("organization is not available")
        return organization.id

    # Protocol routes ---------------------------------------------------------------

    async def _check(self, request: Request) -> Response:  # noqa: PLR0911 - one return per answer
        caller = await self._authenticated(request, _PERSON_ONLY)
        if isinstance(caller, Response):
            return caller
        body = _json_body(request)
        fields = cast("dict[str, object]", body) if isinstance(body, dict) else {}
        asked = _as_permissions(fields.get("permissions"))
        if asked is None:
            return _problem(400, "permissions is invalid")
        if "resource" not in fields:
            return _json_response(
                {
                    "subject": caller.user.id,
                    "resource": {"type": "organization", "id": caller.organization_id}
                    if caller.organization_id
                    else None,
                    "results": self._answer(
                        asked, self._permissions_in(caller.user.id, caller.organization_id)
                    ),
                }
            )
        resource = fields["resource"]
        resource_fields = cast("dict[str, object]", resource) if isinstance(resource, dict) else {}
        kind, resource_id = resource_fields.get("type"), resource_fields.get("id")
        if not isinstance(kind, str) or not isinstance(resource_id, str):
            return _problem(400, "resource is invalid")
        if kind == "organization":
            if resource_id not in self._organizations:
                return _problem(404, _ORGANIZATION_NOT_FOUND)
            return _json_response(
                {
                    "subject": caller.user.id,
                    "resource": {"type": "organization", "id": resource_id},
                    "results": self._answer(
                        asked, self._permissions_in(caller.user.id, resource_id)
                    ),
                }
            )
        if kind not in self._resource_types:
            return _problem(400, f'resource.type "{kind}" is not registered')
        return _json_response(
            {
                "subject": caller.user.id,
                "resource": {"type": kind, "id": resource_id},
                "results": self._answer(
                    asked, self._resource_permissions(caller.user.id, kind, resource_id)
                ),
            }
        )

    async def _check_batch(self, request: Request) -> Response:
        caller = await self._authenticated(request, _PERSON_ONLY)
        if isinstance(caller, Response):
            return caller
        body = _json_body(request)
        fields = cast("dict[str, object]", body) if isinstance(body, dict) else {}
        asked = _as_permissions(fields.get("permissions"))
        if asked is None:
            return _problem(400, "permissions is invalid")
        resource = fields.get("resource")
        resource_fields = cast("dict[str, object]", resource) if isinstance(resource, dict) else {}
        kind, ids = resource_fields.get("type"), resource_fields.get("ids")
        if (
            not isinstance(kind, str)
            or not isinstance(ids, list)
            or not 0 < len(cast("list[object]", ids)) <= _MAX_BATCH_IDS
            or not all(isinstance(entry, str) and entry for entry in cast("list[object]", ids))
        ):
            return _problem(400, "resource is invalid")
        if kind not in self._resource_types:
            return _problem(400, f'resource.type "{kind}" is not registered')
        return _json_response(
            {
                "subject": caller.user.id,
                "resource": {"type": kind},
                "results": {
                    resource_id: self._answer(
                        asked, self._resource_permissions(caller.user.id, kind, resource_id)
                    )
                    for resource_id in cast("list[str]", ids)
                },
            }
        )

    async def _memberships(self, request: Request) -> Response:
        caller = await self._authenticated(request, _PERSON_ONLY)
        if isinstance(caller, Response):
            return caller
        return _json_response(
            {
                "memberships": [
                    {
                        "org_id": organization.id,
                        "org_slug": organization.slug,
                        "name": organization.name,
                        "roles": self._accepted_roles(organization.id, caller.user.id),
                    }
                    for organization in self._organizations.values()
                    if self._is_member(organization.id, caller.user.id)
                ],
                "cursor": None,
            }
        )

    def _continued_session(self, request: Request, user_id: str) -> _LoginSession | None:
        secret = _cookie_value(request, _LOGIN_SESSION_COOKIE)
        if not secret:
            return None
        return next(
            (
                session
                for session in self._login_sessions.values()
                if session.secret == secret and session.user_id == user_id
            ),
            None,
        )

    def _start_session(self, chosen: _ChosenSignIn) -> _LoginSession:
        now = self._clock.now()
        session = _LoginSession(
            id=_new_id(),
            secret=_new_id(),
            user_id=chosen.user_id,
            created_at=now,
            last_active_at=now,
            ip_address=chosen.ip_address,
            user_agent=chosen.user_agent,
        )
        self._login_sessions[session.id] = session
        return session

    def _session_cookie(self, session: _LoginSession) -> str:
        parts = [f"{_LOGIN_SESSION_COOKIE}={session.secret}", "Path=/", "HttpOnly", "SameSite=Lax"]
        if self.issuer.startswith("https:"):
            parts.append("Secure")
        return "; ".join(parts)

    async def _authorize(self, request: Request) -> Response:
        chosen = self._signed_in
        requested = _first(_query(request), "organization")
        issued: list[_SignIn] = []
        started: list[_LoginSession] = []

        async def authenticate(
            _request: Request,
            _authentication: AuthorizeAuthenticationRequest[FakeTenantClient],
            /,
        ) -> AuthenticatedUser[FakeTenantUser] | None:
            user = self._users.get(chosen.user_id) if chosen is not None else None
            if chosen is None or user is None:
                return None
            organization_id = (
                self._requested_organization(requested, user.id)
                if requested
                else (
                    chosen.organization_id
                    if chosen.organization_id is not None
                    else self._sole_organization_of(user.id)
                )
            )
            continued = self._continued_session(request, user.id)
            if continued is not None:
                continued.last_active_at = self._clock.now()
                session = continued
            else:
                session = self._start_session(chosen)
                started.append(session)
            issued.append(
                _SignIn(user_id=user.id, organization_id=organization_id, session_id=session.id)
            )
            return AuthenticatedUser(user=user)

        response = await self._server.handle_authorize_request(request, authenticate)
        location = response.header("location")
        if location and issued:
            parsed = parse_url(location)
            code = _first(decode_form(parsed.search.removeprefix("?")), "code") if parsed else None
            if code:
                self._sign_in_of_code[code] = issued[-1]
        if not started:
            return response
        return Response(
            status=response.status,
            headers=(*response.headers, ("set-cookie", self._session_cookie(started[-1]))),
            body=response.body,
        )

    async def _is_live(self, access_token: str) -> bool:
        return await self._token_service.get_token(access_token) is not None

    async def _live_credentials(
        self, matches: Callable[[_Credential, str], bool]
    ) -> list[tuple[str, _Credential]]:
        live: list[tuple[str, _Credential]] = []
        for access_token, credential in list(self._credentials.items()):
            if matches(credential, access_token) and await self._is_live(access_token):
                live.append((access_token, credential))
        return live

    async def _revoke_bound_to(self, session_id: str, keep: str | None = None) -> None:
        for access_token, credential in list(self._credentials.items()):
            if credential.bound_session_id != session_id or access_token == keep:
                continue
            await self._token_service.revoke(access_token, TokenTypeHint.ACCESS_TOKEN)
            self._credentials.pop(access_token, None)

    async def _end_session(self, session_id: str) -> None:
        self._login_sessions.pop(session_id, None)
        await self._revoke_bound_to(session_id)

    async def _end_sessions_of_revoked(self, were_live: list[tuple[str, _Credential]]) -> None:
        for access_token, credential in were_live:
            if await self._is_live(access_token):
                continue
            self._credentials.pop(access_token, None)
            if credential.bound_session_id:
                await self._end_session(credential.bound_session_id)

    async def _token(self, request: Request) -> Response:
        form = _form_of(request)
        organization_id = _first(form, "organization_id") if form is not None else None
        grant_type = _first(form, "grant_type") if form is not None else None
        if organization_id and grant_type != "refresh_token":
            return Response(
                status=400,
                headers=(
                    ("content-type", "application/json"),
                    ("cache-control", "no-store"),
                    ("pragma", "no-cache"),
                ),
                body=_json.dumps(
                    {"error": "invalid_request", "error_description": _ORGANIZATION_ID_REFUSAL}
                ).encode("utf-8"),
            )
        code = _first(form, "code") if form is not None else None
        refresh_token = _first(form, "refresh_token") if form is not None else None
        sign_in = (
            self._sign_in_of_code.get(code)
            if code is not None
            else self._sign_in_of_refresh_token.get(refresh_token)
            if refresh_token is not None
            else None
        )

        async def exchange() -> Response:
            family = (
                await self._live_credentials(
                    lambda credential, _token: credential.sign_in is sign_in
                )
                if refresh_token is not None and sign_in is not None
                else []
            )
            response = await self._server.handle_token_request(request)
            if not response.ok:
                await self._end_sessions_of_revoked(family)
                return response
            if sign_in is not None:
                session = (
                    self._login_sessions.get(sign_in.session_id) if sign_in.session_id else None
                )
                if session is not None:
                    session.last_active_at = self._clock.now()
                issued = cast("dict[str, Any]", _json.loads(utf8_decode(response.body)))
                access_token = cast("str", issued["access_token"])
                issued_refresh = cast("str | None", issued.get("refresh_token"))
                credential = self._credentials.get(access_token)
                if credential is not None:
                    credential.sign_in = sign_in
                    credential.refresh_token = issued_refresh
                if issued_refresh:
                    self._sign_in_of_refresh_token[issued_refresh] = sign_in
                if code is not None and credential is not None and credential.bound_session_id:
                    await self._revoke_bound_to(credential.bound_session_id, access_token)
            return response

        return await self._with_issuance(
            sign_in.user_id if sign_in is not None else None,
            _Issuance(
                organization_id=sign_in.organization_id if sign_in is not None else None,
                session_id=sign_in.session_id if sign_in is not None else None,
            ),
            exchange,
        )

    async def _revocation(self, request: Request) -> Response:
        form = _form_of(request)
        value = _first(form, "token") if form is not None else None
        presented = (
            await self._live_credentials(
                lambda credential, access_token: value in (access_token, credential.refresh_token)
            )
            if value is not None
            else []
        )
        response = await self._server.handle_revocation_request(request)
        await self._end_sessions_of_revoked(presented)
        return response

    async def _userinfo(self, request: Request) -> Response:
        try:
            context = await self._server.resource_server.authenticate(request)
        except Exception as error:  # noqa: BLE001 - answered as the resource server would
            return self._server.resource_server.handle_auth_error(error)
        if context.token.user is None:
            return self._server.resource_server.handle_auth_error(
                AccessDeniedError("client credentials have no end user")
            )
        return await self._server.handle_userinfo_request(request)

    # Organization API ----------------------------------------------------------------

    @staticmethod
    def _organization_json(organization: _Organization) -> dict[str, object]:
        return {
            "id": organization.id,
            "name": organization.name,
            "slug": organization.slug,
            "metadata": organization.metadata,
            "createdAt": _iso(organization.created_at),
            "updatedAt": _iso(organization.updated_at),
            "deletedAt": None,
        }

    @staticmethod
    def _grant_json(grant: _MembershipGrant) -> dict[str, object]:
        return {
            "id": grant.id,
            "organizationId": grant.organization_id,
            "role": grant.role,
            "userId": grant.user_id,
            "invitedByUserId": grant.invited_by_user_id,
            "acceptedAt": _iso(grant.accepted_at),
            "returnTo": grant.return_to,
            "createdAt": _iso(grant.created_at),
            "updatedAt": _iso(grant.updated_at),
            "deletedAt": None,
        }

    @staticmethod
    def _invitation_json(invitation: _Invitation) -> dict[str, object]:
        return {
            "id": invitation.id,
            "organizationId": invitation.organization_id,
            "email": invitation.email,
            "role": invitation.role,
            "invitedByUserId": invitation.invited_by_user_id,
            "expiresAt": _iso(invitation.expires_at),
            "acceptedAt": _iso(invitation.accepted_at),
            "acceptedByUserId": invitation.accepted_by_user_id,
            "returnTo": invitation.return_to,
            "createdAt": _iso(invitation.created_at),
            "updatedAt": _iso(invitation.updated_at),
            "deletedAt": _iso(invitation.deleted_at),
        }

    def _role_vocabulary(self) -> list[dict[str, str]]:
        return [
            *({"slug": slug, "name": name} for slug, name in _BUILT_IN_ROLES),
            *(
                {"id": role.id, "slug": role.slug, "name": role.name}
                for role in self._defined_roles.values()
            ),
        ]

    def _role_name(self, slug: str) -> str:
        return next(
            (role["name"] for role in self._role_vocabulary() if role["slug"] == slug), slug
        )

    def _new_grant(
        self,
        organization: _Organization,
        user_id: str,
        role: str,
        *,
        invited_by_user_id: str | None,
        accepted_at: datetime | None,
        return_to: str | None,
    ) -> _MembershipGrant:
        now = self._clock.now()
        grant = _MembershipGrant(
            id=_new_id(),
            organization_id=organization.id,
            user_id=user_id,
            role=role,
            invited_by_user_id=invited_by_user_id,
            accepted_at=accepted_at,
            return_to=return_to,
            created_at=now,
            updated_at=now,
        )
        organization.grants.append(grant)
        return grant

    @staticmethod
    def _grant_of(organization: _Organization, user_id: str, role: str) -> _MembershipGrant | None:
        return next(
            (g for g in organization.grants if g.user_id == user_id and g.role == role), None
        )

    def _accept_grant(self, grant: _MembershipGrant) -> _MembershipGrant:
        now = self._clock.now()
        grant.accepted_at = now
        grant.updated_at = now
        grant.return_to = None
        return grant

    def _grant_accepted(
        self,
        organization: _Organization,
        user_id: str,
        role: str,
        invited_by_user_id: str | None,
    ) -> _MembershipGrant:
        existing = self._grant_of(organization, user_id, role)
        if existing is not None and existing.accepted_at is not None:
            return existing
        if existing is not None:
            return self._accept_grant(existing)
        return self._new_grant(
            organization,
            user_id,
            role,
            invited_by_user_id=invited_by_user_id,
            accepted_at=self._clock.now(),
            return_to=None,
        )

    def _readable_organization(
        self, caller: _Caller, organization_id: str
    ) -> _Organization | Response:
        organization = self._organizations.get(organization_id)
        if organization is not None and self._is_member(organization.id, caller.user.id):
            return organization
        return _problem(404, _ORGANIZATION_NOT_FOUND)

    def _managed_organization(
        self, caller: _Caller, organization_id: str
    ) -> _Organization | Response:
        organization = self._organizations.get(organization_id)
        if organization is not None and self._holds_any(
            organization.id, caller.user.id, _MANAGER_ROLES
        ):
            return organization
        return _problem(404, _ORGANIZATION_NOT_FOUND)

    def _owner_tier_refusal(
        self, organization: _Organization, caller: _Caller, role: str
    ) -> Response | None:
        if role == _OWNER and not self._holds_any(organization.id, caller.user.id, (_OWNER,)):
            return _problem(
                403, "Only an owner of this organization can offer or revoke its owner role."
            )
        return None

    def _resolve_return_to(self, value: str) -> str | None:
        if utf16_length(value) > _RETURN_TO_MAX_LENGTH or _CONTROL_CHARACTERS.search(value):
            return None
        if value.startswith("/"):
            path = safe_return_to(value, "")
            return None if path == "" else path
        url = parse_url(value)
        if (
            url is not None
            and url.protocol in ("https:", "http:")
            and url.origin in self._redirect_origins
        ):
            return url.href
        return None

    def _user_by_email(self, email: str) -> FakeTenantUser | None:
        return next(
            (
                user
                for user in self._users.values()
                if user.email is not None and _js_lower(user.email) == email
            ),
            None,
        )

    def _end_app_roles(self, organization_id: str, user_id: str | None = None) -> None:
        self._app_roles = [
            assignment
            for assignment in self._app_roles
            if not (
                assignment.organization_id == organization_id
                and (user_id is None or assignment.user_id == user_id)
            )
        ]

    def _end_membership_standing(self, organization: _Organization, user_id: str) -> None:
        self._end_app_roles(organization.id, user_id)
        organization.permissions.pop(user_id, None)
        organization.grants = [
            grant
            for grant in organization.grants
            if grant.user_id != user_id or grant.accepted_at is not None
        ]
        user = self._users.get(user_id)
        if user is None or not user.email:
            return
        email = _js_lower(user.email)
        now = self._clock.now()
        for invitation in self._invitations.values():
            if (
                invitation.organization_id == organization.id
                and invitation.email == email
                and invitation.accepted_at is None
                and invitation.deleted_at is None
            ):
                invitation.deleted_at = now
                invitation.updated_at = now

    def _organization_api(
        self, handler: Callable[[_Caller, Request, list[str]], Awaitable[Response]]
    ) -> Route:
        async def route(request: Request, params: list[str]) -> Response:
            caller = await self._authenticated(request)
            if isinstance(caller, Response):
                return _no_store(caller)
            return _no_store(await handler(caller, request, params))

        return route

    def _account_api(
        self, handler: Callable[[_Caller, Request, list[str]], Awaitable[Response]]
    ) -> Route:
        async def route(request: Request, params: list[str]) -> Response:
            caller = await self._authenticated(request, _PERSON_ONLY)
            if isinstance(caller, Response):
                return _no_store(caller)
            return _no_store(await handler(caller, request, params))

        return route

    async def _list_organizations(
        self, caller: _Caller, request: Request, _params: list[str]
    ) -> Response:
        rows = [
            self._organization_json(organization)
            for organization in self._organizations.values()
            if self._is_member(organization.id, caller.user.id)
        ]
        return _json_response(_page(rows, request))

    def _slug_taken(self, slug: object, other_than: str | None = None) -> bool:
        return any(o.slug == slug and o.id != other_than for o in self._organizations.values())

    async def _create_organization(
        self, caller: _Caller, request: Request, _params: list[str]
    ) -> Response:
        body = _json_body(request)
        if not isinstance(body, dict):
            return _problem(400, "Invalid organization")
        fields = cast("dict[str, object]", body)
        name_refusal = _name_problem(fields.get("name"))
        if name_refusal:
            return _invalid("name", name_refusal)
        slug_refusal = _slug_problem(fields.get("slug"))
        if slug_refusal:
            return _invalid("slug", slug_refusal)
        if "metadata" in fields:
            metadata_refusal = _metadata_problem(fields["metadata"])
            if metadata_refusal:
                return _invalid("metadata", metadata_refusal)
        slug = cast("str", fields["slug"])
        if self._slug_taken(slug):
            return _problem(
                409,
                "An organization with this slug already exists",
                {"constraint": "organizations_tenant_slug_unique"},
            )
        now = self._clock.now()
        organization = _Organization(
            id=_new_id(),
            slug=slug,
            name=cast("str", fields["name"]),
            metadata=cast("dict[str, Any]", fields.get("metadata", {})),
            created_at=now,
            updated_at=now,
        )
        self._organizations[organization.id] = organization
        self._grant_accepted(organization, caller.user.id, _OWNER, None)
        return _json_response(self._organization_json(organization), 201)

    async def _get_organization(
        self, caller: _Caller, _request: Request, params: list[str]
    ) -> Response:
        organization = self._readable_organization(caller, params[0])
        if isinstance(organization, Response):
            return organization
        return _json_response(self._organization_json(organization))

    async def _patch_organization(  # noqa: PLR0911 - one return per refusal
        self, caller: _Caller, request: Request, params: list[str]
    ) -> Response:
        organization = self._managed_organization(caller, params[0])
        if isinstance(organization, Response):
            return organization
        body = _json_body(request)
        if not isinstance(body, dict):
            return _problem(400, "Invalid organization")
        fields = cast("dict[str, object]", body)
        if "name" in fields:
            refusal = _name_problem(fields["name"])
            if refusal:
                return _invalid("name", refusal)
        if "slug" in fields:
            refusal = _slug_problem(fields["slug"])
            if refusal:
                return _invalid("slug", refusal)
            if self._slug_taken(fields["slug"], organization.id):
                return _problem(
                    409,
                    "An organization with this slug already exists",
                    {"constraint": "organizations_tenant_slug_unique"},
                )
        if "metadata" in fields:
            refusal = _metadata_problem(fields["metadata"])
            if refusal:
                return _invalid("metadata", refusal)
        if "name" in fields:
            organization.name = cast("str", fields["name"])
        if "slug" in fields:
            organization.slug = cast("str", fields["slug"])
        if "metadata" in fields:
            organization.metadata = cast("dict[str, Any]", fields["metadata"])
        organization.updated_at = self._clock.now()
        return _json_response(self._organization_json(organization))

    async def _delete_organization(
        self, caller: _Caller, _request: Request, params: list[str]
    ) -> Response:
        organization = self._managed_organization(caller, params[0])
        if isinstance(organization, Response):
            return organization
        if not self._holds_any(organization.id, caller.user.id, (_OWNER,)):
            return _problem(403, "Only an owner of this organization can delete it.")
        held = [
            entry.grant
            for entry in self._grants
            if entry.grant.subject.type == "organization"
            and entry.grant.subject.id == organization.id
        ]
        if held:
            named = ", ".join(f"{grant.resource.type} {grant.resource.id}" for grant in held[:3])
            return _problem(
                409,
                f"This organization still holds a role on {named}. "
                "Revoke what it holds before deleting it.",
            )
        del self._organizations[organization.id]
        self._end_app_roles(organization.id)
        return _no_content()

    async def _list_members(self, caller: _Caller, request: Request, params: list[str]) -> Response:
        organization = self._readable_organization(caller, params[0])
        if isinstance(organization, Response):
            return organization
        rows: list[dict[str, Any]] = []
        for grant in organization.grants:
            if grant.accepted_at is None:
                continue
            row = self._grant_json(grant)
            del row["returnTo"]
            holder = self._users.get(grant.user_id)
            row["name"] = (
                (holder.name if holder.name is not None else holder.username)
                if holder is not None
                else "Unknown user"
            )
            row["email"] = holder.email if holder is not None else None
            rows.append(row)
        return _json_response(_page(rows, request))

    async def _list_member_roles(
        self, caller: _Caller, request: Request, params: list[str]
    ) -> Response:
        organization = self._managed_organization(caller, params[0])
        if isinstance(organization, Response):
            return organization
        query = _query(request)
        if not any(key == "permission" for key, _ in query):
            return _json_response(self._role_vocabulary())
        keys = [value for key, value in query if key == "permission"]
        if len(keys) > _MAX_REGISTERED_PERMISSIONS:
            return _invalid(
                "permission",
                f"Name at most {_MAX_REGISTERED_PERMISSIONS} permission keys, "
                "as many as a tenant may register",
            )
        if "" in keys:
            return _invalid("permission", "Name a permission key in every permission parameter")
        named = {key for key in keys if self._registered(key)}
        matching = {
            role.id
            for role in self._defined_roles.values()
            if any(key in named for key in role.permissions)
        }
        return _json_response(
            [role for role in self._role_vocabulary() if "id" not in role or role["id"] in matching]
        )

    async def _revoke_membership(
        self, caller: _Caller, _request: Request, params: list[str]
    ) -> Response:
        organization_id, user_id, role = params
        organization = self._managed_organization(caller, organization_id)
        if isinstance(organization, Response):
            return organization
        refusal = self._owner_tier_refusal(organization, caller, role)
        if refusal is not None:
            return refusal
        grant = self._grant_of(organization, user_id, role)
        if (
            role == _OWNER
            and grant is not None
            and grant.accepted_at is not None
            and sum(1 for g in organization.grants if g.role == _OWNER and g.accepted_at) <= 1
        ):
            return _problem(
                409,
                "This is the organization's last owner — make someone else an owner "
                "before revoking this membership.",
            )
        if grant is None:
            return _problem(404, "Organization membership not found")
        organization.grants.remove(grant)
        if grant.accepted_at is not None and not self._is_member(organization.id, user_id):
            self._end_membership_standing(organization, user_id)
        return _no_content()

    def _held_role_json(self, role: _DefinedRole) -> dict[str, object]:
        return {
            "id": role.id,
            "builtInRole": None,
            "organizationId": None,
            "slug": role.slug,
            "name": role.name,
            "permissions": [key for key in role.permissions if self._registered(key)],
        }

    async def _list_member_app_roles(
        self, caller: _Caller, _request: Request, params: list[str]
    ) -> Response:
        organization_id, user_id = params
        organization = self._managed_organization(caller, organization_id)
        if isinstance(organization, Response):
            return organization
        if not self._is_member(organization.id, user_id):
            return _problem(404, _MEMBER_NOT_FOUND)
        rows: list[dict[str, object]] = []
        for assignment in self._app_roles_held(organization.id, user_id):
            role = self._defined_role_by_id(assignment.role_id)
            if role is not None:
                rows.append(self._held_role_json(role))
        rows.sort(key=lambda row: _locale_key(cast("str", row["name"])))
        return _json_response(rows)

    async def _grant_member_app_role(
        self, caller: _Caller, request: Request, params: list[str]
    ) -> Response:
        organization_id, user_id = params
        organization = self._managed_organization(caller, organization_id)
        if isinstance(organization, Response):
            return organization
        body = _json_body(request)
        role_id = cast("dict[str, object]", body).get("roleId") if isinstance(body, dict) else None
        if not isinstance(role_id, str) or not role_id:
            return _invalid("roleId", "A role id is required")
        if not self._is_member(organization.id, user_id):
            return _problem(404, _MEMBER_NOT_FOUND)
        role = self._defined_role_by_id(role_id)
        if role is None:
            return _problem(404, "organization role not found")
        held = next(
            (a for a in self._app_roles_held(organization.id, user_id) if a.role_id == role.id),
            None,
        )
        assignment = held or _AppRoleAssignment(
            id=_new_id(), organization_id=organization.id, user_id=user_id, role_id=role.id
        )
        if held is None:
            self._app_roles.append(assignment)
        return _json_response(
            {
                "id": assignment.id,
                "subjectId": user_id,
                "subjectRole": None,
                "roleId": role.id,
                "builtInRole": None,
                "scopeType": "organization",
                "scopeId": organization.id,
                "created": held is None,
            },
            201,
        )

    async def _revoke_member_app_role(
        self, caller: _Caller, _request: Request, params: list[str]
    ) -> Response:
        organization_id, user_id, role_id = params
        organization = self._managed_organization(caller, organization_id)
        if isinstance(organization, Response):
            return organization
        if role_id in _BUILT_IN_APP_ROLES:
            who = "Only an owner" if role_id == _OWNER else "Only an admin or owner"
            return _problem(403, f"{who} can grant or revoke {role_id} access.")
        held = next(
            (a for a in self._app_roles_held(organization.id, user_id) if a.role_id == role_id),
            None,
        )
        if held is None:
            return _problem(404, "role assignment not found")
        self._app_roles.remove(held)
        return _no_content()

    async def _invite(  # noqa: PLR0911 - one return per refusal
        self, caller: _Caller, request: Request, params: list[str]
    ) -> Response:
        organization = self._managed_organization(caller, params[0])
        if isinstance(organization, Response):
            return organization
        body = _json_body(request)
        if not isinstance(body, dict):
            return _problem(400, "Invalid invitation")
        fields = cast("dict[str, object]", body)
        raw_email = fields.get("email")
        if not isinstance(raw_email, str) or not _EMAIL.fullmatch(raw_email):
            return _invalid("email", "Enter a valid email address")
        slug_refusal = _slug_problem(fields.get("role"))
        if slug_refusal:
            return _invalid("role", slug_refusal)
        raw_return_to = fields.get("return_to")
        if "return_to" in fields and (not isinstance(raw_return_to, str) or not raw_return_to):
            return _invalid("return_to", "return_to must be a non-empty string")
        email = _js_lower(raw_email)
        role = cast("str", fields["role"])
        refusal = self._owner_tier_refusal(organization, caller, role)
        if refusal is not None:
            return refusal
        return_to = (
            self._resolve_return_to(raw_return_to) if isinstance(raw_return_to, str) else None
        )
        if isinstance(raw_return_to, str) and not return_to:
            return _invalid(
                "return_to",
                "return_to must be a path on this tenant's host or an absolute URL on the "
                "origin of a redirect URI registered on one of its live applications",
            )
        offered = any(
            invitation.organization_id == organization.id
            and invitation.email == email
            and invitation.role == role
            and invitation.accepted_at is None
            and invitation.deleted_at is None
            for invitation in self._invitations.values()
        )
        if offered:
            return _problem(
                409,
                f"{email} was already invited to the {role} role. "
                "Withdraw that invitation before sending another.",
            )
        undefined_role = (
            None
            if any(entry["slug"] == role for entry in self._role_vocabulary())
            else _invalid("role", f'The role "{role}" is not defined')
        )
        subject = self._user_by_email(email)
        if subject is not None:
            if self._grant_of(organization, subject.id, role) is not None:
                return _problem(
                    409,
                    f"That person already holds the {role} role.",
                    {"constraint": "organization_memberships_unique"},
                )
            if undefined_role is not None:
                return undefined_role
            membership = self._new_grant(
                organization,
                subject.id,
                role,
                invited_by_user_id=caller.user.id,
                accepted_at=None,
                return_to=return_to,
            )
            return _json_response(
                {"status": "membership", "membership": self._grant_json(membership)}, 201
            )
        if undefined_role is not None:
            return undefined_role
        now = self._clock.now()
        invitation = _Invitation(
            id=_new_id(),
            organization_id=organization.id,
            email=email,
            role=role,
            invited_by_user_id=caller.user.id,
            expires_at=now + _INVITATION_LIFETIME,
            accepted_at=None,
            accepted_by_user_id=None,
            return_to=return_to,
            created_at=now,
            updated_at=now,
            deleted_at=None,
        )
        self._invitations[invitation.id] = invitation
        return _json_response(
            {"status": "invitation", "invitation": self._invitation_json(invitation)}, 201
        )

    async def _list_invitations(
        self, caller: _Caller, request: Request, params: list[str]
    ) -> Response:
        organization = self._managed_organization(caller, params[0])
        if isinstance(organization, Response):
            return organization
        status = _first(_query(request), "status") or ""
        if status not in ("", "outstanding", "unaccepted"):
            return _invalid("status", "status must be outstanding or unaccepted")
        now = self._clock.now()
        rows = [
            self._invitation_json(invitation)
            for invitation in self._invitations.values()
            if invitation.organization_id == organization.id
            and invitation.deleted_at is None
            and (status == "" or invitation.accepted_at is None)
            and (status != "outstanding" or invitation.expires_at > now)
        ]
        return _json_response(_page(rows, request))

    async def _withdraw_invitation(
        self, caller: _Caller, _request: Request, params: list[str]
    ) -> Response:
        organization_id, invitation_id = params
        organization = self._managed_organization(caller, organization_id)
        if isinstance(organization, Response):
            return organization
        invitation = self._invitations.get(invitation_id)
        if (
            invitation is None
            or invitation.organization_id != organization.id
            or invitation.accepted_at is not None
            or invitation.deleted_at is not None
        ):
            return _problem(404, "Organization invitation not found")
        invitation.deleted_at = self._clock.now()
        invitation.updated_at = invitation.deleted_at
        return _no_content()

    def _pending_grants_of(self, user_id: str) -> list[_MembershipGrant]:
        return [
            grant
            for organization in self._organizations.values()
            for grant in organization.grants
            if grant.user_id == user_id and grant.accepted_at is None
        ]

    async def _list_offers(
        self, caller: _Caller, _request: Request, _params: list[str]
    ) -> Response:
        email = caller.user.email
        unverified_email = email if email and not caller.user.email_verified else None
        address = _js_lower(email) if email else None
        now = self._clock.now()
        invited = (
            [
                invitation
                for invitation in self._invitations.values()
                if invitation.email == address
                and invitation.accepted_at is None
                and invitation.deleted_at is None
                and invitation.expires_at > now
            ]
            if address and not unverified_email
            else []
        )
        offers: list[dict[str, object]] = []
        candidates: list[_MembershipGrant | _Invitation] = [
            *self._pending_grants_of(caller.user.id),
            *invited,
        ]
        for offer in candidates:
            organization = self._organizations.get(offer.organization_id)
            if organization is not None:
                offers.append(
                    {
                        "id": offer.id,
                        "organizationName": organization.name,
                        "roleName": self._role_name(offer.role),
                    }
                )
        return _json_response({"offers": offers, "unverifiedEmail": unverified_email})

    async def _accept_offer(
        self, caller: _Caller, _request: Request, params: list[str]
    ) -> Response:
        offer_id = params[0]
        invitation = self._invitations.get(offer_id)
        if (
            invitation is not None
            and invitation.accepted_at is None
            and invitation.deleted_at is None
        ):
            email = _js_lower(caller.user.email) if caller.user.email else None
            if not email or not caller.user.email_verified or email != invitation.email:
                return _json_response({"status": "wrong-account"})
            if invitation.expires_at <= self._clock.now():
                return _json_response({"status": "expired"})
            organization = self._organizations.get(invitation.organization_id)
            if organization is None:
                return _json_response({"status": "invalid"})
            invitation.accepted_at = self._clock.now()
            invitation.accepted_by_user_id = caller.user.id
            invitation.updated_at = invitation.accepted_at
            membership = self._grant_accepted(
                organization, caller.user.id, invitation.role, invitation.invited_by_user_id
            )
            return _json_response(
                {"status": "accepted", "membership": self._grant_json(membership)}
            )
        offered = next(
            (grant for grant in self._pending_grants_of(caller.user.id) if grant.id == offer_id),
            None,
        )
        if offered is None:
            return _json_response({"status": "invalid"})
        return _json_response(
            {"status": "accepted", "membership": self._grant_json(self._accept_grant(offered))}
        )

    # Account API -----------------------------------------------------------------------

    async def _read_account(
        self, caller: _Caller, _request: Request, _params: list[str]
    ) -> Response:
        return _json_response({"userMetadata": self._user_metadata.get(caller.user.id, {})})

    async def _patch_account(
        self, caller: _Caller, request: Request, _params: list[str]
    ) -> Response:
        body = _json_body(request)
        if not isinstance(body, dict) or list(cast("dict[str, object]", body)) != ["userMetadata"]:
            return _problem(400, "Only userMetadata may be written here")
        incoming = cast("dict[str, object]", body)["userMetadata"]
        refusal = _metadata_problem(incoming)
        if refusal:
            return _invalid("userMetadata", refusal)
        merged = dict(self._user_metadata.get(caller.user.id, {}))
        for key, value in cast("dict[str, object]", incoming).items():
            if value is None:
                merged.pop(key, None)
            else:
                merged[key] = value
        refusal = _metadata_problem(merged)
        if refusal:
            return _invalid("userMetadata", refusal)
        self._user_metadata[caller.user.id] = merged
        return _json_response({"userMetadata": merged})

    def _current_session_of(self, caller: _Caller) -> str | None:
        credential = self._credentials.get(caller.access_token)
        session_id = credential.session_id if credential is not None else None
        return session_id if session_id and session_id in self._login_sessions else None

    async def _list_sessions(
        self, caller: _Caller, _request: Request, _params: list[str]
    ) -> Response:
        current = self._current_session_of(caller)
        sessions = sorted(
            (s for s in self._login_sessions.values() if s.user_id == caller.user.id),
            key=lambda s: (s.id != current, -s.last_active_at.timestamp()),
        )
        return _json_response(
            {
                "sessions": [
                    {
                        "id": session.id,
                        "createdAt": _iso(session.created_at),
                        "lastActiveAt": _iso(session.last_active_at),
                        "ipAddress": session.ip_address,
                        "userAgent": session.user_agent,
                        "current": session.id == current,
                    }
                    for session in sessions
                ]
            }
        )

    async def _revoke_session(
        self, caller: _Caller, request: Request, params: list[str]
    ) -> Response:
        session_id = params[0]
        if not _is_empty_body(request):
            return _problem(400, "The request body must be empty")
        if session_id == self._current_session_of(caller):
            return _problem(
                409,
                "This is your current session — use sign out instead.",
                {"reason": "current_session"},
            )
        session = self._login_sessions.get(session_id)
        if session is None or session.user_id != caller.user.id:
            return _problem(404, "Session not found.")
        await self._end_session(session_id)
        return _no_content()

    async def _revoke_other_sessions(
        self, caller: _Caller, request: Request, _params: list[str]
    ) -> Response:
        if not _is_empty_body(request):
            return _problem(400, "The request body must be empty")
        current = self._current_session_of(caller)
        if not current:
            return _problem(409, "Session not found.", {"reason": "current_session_required"})
        others = [
            session
            for session in self._login_sessions.values()
            if session.user_id == caller.user.id and session.id != current
        ]
        for session in others:
            await self._end_session(session.id)
        return _json_response({"revoked": len(others)})

    def _linked_accounts_of(self, user_id: str) -> list[_LinkedAccount]:
        return [account for account in self._linked_accounts.values() if account.user_id == user_id]

    async def _list_linked_accounts(
        self, caller: _Caller, _request: Request, _params: list[str]
    ) -> Response:
        return _json_response(
            {
                "identities": [
                    {
                        "id": account.id,
                        "provider": account.provider,
                        "displayName": account.display_name,
                        "email": account.email,
                        "createdAt": _iso(account.created_at),
                    }
                    for account in self._linked_accounts_of(caller.user.id)
                ],
                "hasPassword": caller.user.has_password,
                "connectable": [],
            }
        )

    async def _unlink_account(
        self, caller: _Caller, request: Request, params: list[str]
    ) -> Response:
        if not _is_empty_body(request):
            return _problem(400, "Only an empty request body is accepted")
        account = self._linked_accounts.get(params[0])
        if account is None or account.user_id != caller.user.id:
            return _problem(404, "Connected account not found.")
        others_remain = len(self._linked_accounts_of(caller.user.id)) > 1
        if not others_remain and not caller.user.has_password:
            return _problem(
                409,
                "This is your only way to sign in. Set a password or connect another provider "
                "before disconnecting it.",
                {"reason": "last_method"},
            )
        del self._linked_accounts[account.id]
        return _no_content()

    # Machine API ----------------------------------------------------------------------

    async def _machine_caller(
        self, request: Request
    ) -> tuple[FakeTenantClient, tuple[str, ...]] | Response:
        try:
            context = await self._server.resource_server.authenticate(request)
        except Exception as error:  # noqa: BLE001 - answered as the resource server would
            return self._server.resource_server.handle_auth_error(error)
        token = context.token
        if token.user is not None:
            return _problem(403, _USER_TOKEN_REFUSAL, {"reason": "user_token"})
        return token.client, tuple(token.scope) if token.scope else ()

    def _resource_grant_json(self, entry: _ResourceGrant) -> dict[str, object]:
        subject = entry.grant.subject
        holder = self._users.get(subject.id) if subject.type == "user" else None
        organization = (
            self._organizations.get(subject.id) if subject.type == "organization" else None
        )
        if holder is not None:
            subject_name: str | None = holder.name if holder.name is not None else holder.username
        else:
            subject_name = organization.name if organization is not None else None
        return {
            "id": entry.id,
            "subjectType": subject.type,
            "subjectId": subject.id,
            "subjectRole": None,
            "subjectName": subject_name,
            "subjectActive": holder is not None or organization is not None,
            "roleId": entry.role_id,
            "builtInRole": entry.role if _is_built_in_role(entry.role) else None,
            "roleSlug": entry.role,
            "roleName": self._role_name(entry.role),
        }

    async def _list_resource_grants(self, request: Request) -> Response:
        caller = await self._machine_caller(request)
        if isinstance(caller, Response):
            return _no_store(caller)
        client, scopes = caller
        if (
            _ORGANIZATIONS_READ not in scopes
            or _RESOURCE_GRANTS_READ not in client.machine_permissions
        ):
            return _no_store(_problem(404, "Not found"))
        params = _query(request)
        kind, resource_id = _first(params, "type"), _first(params, "id")
        if (
            not kind
            or utf16_length(kind) > _RESOURCE_TYPE_MAX_LENGTH
            or not resource_id
            or utf16_length(resource_id) > _RESOURCE_ID_MAX_LENGTH
            or _ASCII_CONTROL_CHARACTERS.search(resource_id)
        ):
            return _no_store(
                _invalid("resource", "Pass the resource as `type` and `id` query parameters.")
            )
        if kind not in self._resource_types:
            return _no_store(
                _invalid("type", f'No resource type "{kind}" is registered for this tenant.')
            )
        rows = [
            self._resource_grant_json(entry)
            for entry in self._grants
            if entry.grant.resource.type == kind and entry.grant.resource.id == resource_id
        ]
        rows.sort(key=lambda row: _locale_key(cast("str", row["roleName"])))
        return _no_store(
            _json_response({"resource": {"type": kind, "id": resource_id}, "grants": rows})
        )


class _FakeTenantTransport:
    """An :class:`~udibo.oauth2.transport.HttpTransport` that answers from a fake tenant."""

    __slots__ = ("_tenant",)

    def __init__(self, tenant: FakeTenant) -> None:
        self._tenant = tenant

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        """Answer ``request`` in process.

        Raises:
            RequestRefusedError: For a request to another origin than the tenant's.
            TransportTimeoutError: When the tenant runs past ``limits.timeout``.
            ResponseTooLargeError: When the response passes ``limits.max_response_bytes``.

        """
        url = parse_url(request.url)
        if url is None or url.origin != self._tenant.issuer:
            raise RequestRefusedError(
                f"{request.url!r} is not on the fake tenant's origin {self._tenant.issuer}"
            )
        try:
            response = await asyncio.wait_for(self._tenant.handle(request), limits.timeout)
        except TimeoutError as error:
            raise TransportTimeoutError(f"{request.method} {request.url} timed out") from error
        if len(response.body) > limits.max_response_bytes:
            raise ResponseTooLargeError(limits.max_response_bytes)
        return response


async def create_fake_tenant(*, issuer: str, clock: Clock = SYSTEM_CLOCK) -> FakeTenant:
    """Create a :class:`FakeTenant` answering as ``issuer``'s origin.

    >>> import asyncio
    >>> from udibo.oauth2.testing import FakeTenantUser
    >>> async def main() -> str:
    ...     tenant = await create_fake_tenant(issuer="http://tenant.test")
    ...     await tenant.add_user(FakeTenantUser(id="user-1", username="ada"))
    ...     tenant.sign_in_as("user-1")
    ...     return tenant.issuer
    >>> asyncio.run(main())
    'http://tenant.test'

    Raises:
        ValueError: When ``issuer`` is not an absolute URL.

    """
    return FakeTenant(issuer=issuer, clock=clock)


def _js_lower(value: str) -> str:
    """``String.prototype.toLowerCase``: Python's ``lower`` without its special cases."""
    return "".join("i̇" if char == "İ" else char.lower() for char in value)
