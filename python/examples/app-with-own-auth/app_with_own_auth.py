"""One process that is its own identity provider.

It runs an authorization server, a sign-in page, a backend-for-frontend (BFF)
and protected API routes:

- ``/oauth2/*``: the authorization server (authorize, token, revoke,
  introspect, userinfo, jwks, end_session), with discovery under
  ``/.well-known/``.
- ``/login``: the sign-in page, over ``IdentityService.sign_in``.
- ``/auth/*``: the BFF, which signs the browser in through ``/oauth2/authorize``.
- ``/api/me``, ``/api/write``, ``/api/admin``: routes with their own scope
  requirements. They accept the BFF session or a bearer token.

Run it from ``python/`` with ``uv run python examples/app-with-own-auth/app_with_own_auth.py``.
"""

import asyncio
import html
import ipaddress
import os
import secrets
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import quote, urlsplit

from fastapi import Depends, FastAPI, Form
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.requests import Request as StarletteRequest
from starlette.routing import Route
from starlette.types import ASGIApp
from users import Account, Users

from udibo.oauth2 import Client, User
from udibo.oauth2.bff import (
    Bff,
    BffCookieOptions,
    MemoryAuthRequestStorageFactory,
    MemorySessionStore,
)
from udibo.oauth2.client import DirectClient
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.http import Request
from udibo.oauth2.http import Response as OAuth2Response
from udibo.oauth2.identity import (
    DefaultRateLimiter,
    IdentityError,
    IdentityErrorCode,
    IdentityService,
    MemoryRateLimitStore,
    Pbkdf2PasswordHasher,
)
from udibo.oauth2.models import AuthenticationContext
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret
from udibo.oauth2.server import (
    AcceptScope,
    AuthenticatedContext,
    AuthenticatedUser,
    AuthenticationOutcome,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    AuthorizeAuthenticationRequest,
    ClientCredentialsGrant,
    EndSessionContext,
    EndSessionResult,
    GrantScope,
    LocalAuthServerTransport,
    RefreshTokenGrant,
    RejectScope,
    ResourceServer,
    ResourceServerServices,
    ScopeDecision,
    StaticSigningKeyProvider,
    TokenPolicy,
    default_token_policy,
    generate_signing_key,
    opaque_token_generator,
    satisfies_authentication_request,
)
from udibo.oauth2.testing import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryTokenStore,
)

__all__ = ["App", "create_app"]

SCOPES = ("openid", "profile", "offline_access", "read", "write", "admin")
IDP_COOKIE = "idp_session"
SESSION_MAX_AGE = timedelta(days=14)
FRESH_FOR = timedelta(minutes=1)
"""How long a sign-in counts as fresh for ``prompt=login`` and ``max_age=0``.

It counts only for the authorize URL it was made for.
"""


class ScopeCap:
    """Keeps ``admin`` for admin users: no other user, and no machine client, gets it.

    Every grant that issues a new scope asks the token policy, so no page can
    issue more by forgetting to check. A refresh keeps or narrows the scope
    its token was issued with, so taking ``admin`` from a user also means
    revoking their tokens.
    """

    def __init__(self, base: TokenPolicy[Client, User]) -> None:
        self._base = base

    async def accepted_scope(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> ScopeDecision:
        if not scope or "admin" not in scope or (isinstance(user, Account) and user.admin):
            return await self._base.accepted_scope(client, user, scope)
        narrowed = scope.difference(("admin",))
        if not narrowed:
            # Asking for `admin` alone is refused rather than granted nothing.
            return RejectScope()
        # The base policy still decides on what is left.
        decision = await self._base.accepted_scope(client, user, narrowed)
        return GrantScope(narrowed) if isinstance(decision, AcceptScope) else decision

    async def access_token_expires_at(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> datetime | None:
        return await self._base.access_token_expires_at(client, user, scope)

    async def refresh_token_expires_at(
        self, client: Client, user: User, scope: Scope | None, /
    ) -> datetime | None:
        return await self._base.refresh_token_expires_at(client, user, scope)

    async def refresh_token_family_expires_at(
        self, client: Client, user: User | None, family_created_at: datetime, scope: Scope | None, /
    ) -> datetime | None:
        return await self._base.refresh_token_family_expires_at(
            client, user, family_created_at, scope
        )


@dataclass(frozen=True, slots=True)
class IdpSession:
    """The identity provider's own sign-in, separate from the BFF session.

    ``signed_in_for`` is the authorize URL the sign-in was made for. It keeps
    the user's id, not the user: each authorization reads the user again, so
    a deleted or demoted user is not served from a stale copy.
    """

    user_id: str
    at: datetime
    signed_in_for: str


@dataclass(slots=True)
class Sessions:
    """The identity provider's sessions, by the random id in ``IDP_COOKIE``."""

    rows: dict[str, IdpSession] = field(default_factory=dict[str, IdpSession])

    def get(self, cookies: Mapping[str, str]) -> IdpSession | None:
        session_id = cookies.get(IDP_COOKIE)
        return self.rows.get(session_id) if session_id else None

    def start(self, session: IdpSession) -> str:
        session_id = secrets.token_urlsafe(32)
        self.rows[session_id] = session
        return session_id

    def end(self, cookies: Mapping[str, str]) -> None:
        if session_id := cookies.get(IDP_COOKIE):
            self.rows.pop(session_id, None)


def is_loopback_http(url: str) -> bool:
    """Whether ``url`` is plain HTTP on a literal loopback address."""
    parts = urlsplit(url)
    try:
        return parts.scheme == "http" and ipaddress.ip_address(parts.hostname or "").is_loopback
    except ValueError:
        return False


def return_to(raw: str | None) -> str | None:
    """Accept only an authorize URL on this origin, so the sign-in page redirects nowhere else."""
    if not raw or raw.startswith(("//", "/\\")) or "\\" in raw:
        return None
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc or parts.path != "/oauth2/authorize":
        return None
    return raw


def _cookies(request: Request) -> Mapping[str, str]:
    # Under ASGI the request carries its scope, so Starlette parses the cookies.
    return StarletteRequest(request.extensions["asgi.scope"]).cookies


LOGIN_PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Sign in</title>
<h1>Sign in</h1>
{error}
<form method="post" action="/login">
  <input type="hidden" name="return_to" value="{return_to}">
  <label>Username <input name="username" autocomplete="username" required></label>
  <label>Password
    <input type="password" name="password" autocomplete="current-password" required>
  </label>
  <button>Sign in</button>
</form>
</html>
"""

HOME_PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>App with own auth</title>
<h1>App with own auth</h1>
<p id="who">Checking your session...</p>
<p><a href="/auth/login">Sign in</a></p>
<form method="post" action="/auth/logout"><button>Sign out</button></form>
<p>
  <button data-path="/api/me">GET /api/me</button>
  <button data-path="/api/write">GET /api/write</button>
  <button data-path="/api/admin">GET /api/admin</button>
</p>
<pre id="out"></pre>
<script>
  const call = (path) => fetch(path, { headers: { "X-CSRF": "1" } })
    .then(async (r) => r.status + " " + await r.text());
  call("/auth/session").then((text) => { document.getElementById("who").textContent = text; });
  for (const button of document.querySelectorAll("[data-path]")) {
    button.addEventListener("click", async () => {
      document.getElementById("out").textContent = await call(button.dataset.path);
    });
  }
</script>
</html>
"""


@dataclass(frozen=True, slots=True)
class App:
    """The ASGI app, and the parts the tests reach into."""

    asgi: ASGIApp
    users: Users
    sessions: Sessions


async def create_app(origin: str, *, web_app_secret: Secret, worker_secret: Secret) -> App:
    """Build the whole process for ``origin``, its public origin and issuer.

    ``web_app_secret`` and ``worker_secret`` are the client secrets of the
    BFF and of a machine client.

    Raises:
        ValueError: When ``origin`` is not a scheme and host.

    """
    parts = urlsplit(origin)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.path:
        raise ValueError("origin must be a scheme and host, with no path")
    local = is_loopback_http(origin)
    if parts.scheme == "http" and not local:
        raise ValueError("origin must be https unless it is a literal loopback address")
    secure = origin.startswith("https://")

    hasher = Pbkdf2PasswordHasher()
    users = await Users.seeded(
        hasher,
        {
            Account(id="user-admin", username="admin", admin=True): "password",
            Account(id="user-user", username="user"): "password",
        },
    )
    identity = IdentityService(
        users=users,
        passwords=hasher,
        rate_limiter=DefaultRateLimiter(store=MemoryRateLimitStore()),
    )
    sessions = Sessions()

    # In-memory services for one process. Production with several instances
    # keeps clients, codes, tokens and both kinds of session in a database.
    clients = MemoryClientService[Client, User](user_service=users)
    await clients.add(
        Client(
            id="web-app",
            grants=("authorization_code", "refresh_token"),
            redirect_uris=(f"{origin}/auth/callback",),
            post_logout_redirect_uris=(f"{origin}/",),
        ),
        web_app_secret.expose(),
    )
    await clients.add(Client(id="worker", grants=("client_credentials",)), worker_secret.expose())
    codes = MemoryAuthorizationCodeService[Client, User](client_service=clients, user_service=users)
    tokens = MemoryTokenStore[Client, User](
        client_service=clients, user_service=users, authorization_code_service=codes
    )

    async def authenticate(
        request: Request, authentication: AuthorizeAuthenticationRequest[Client], /
    ) -> AuthenticatedUser[User] | OAuth2Response:
        # The path and query alone, so the target does not depend on the
        # scheme and Host a proxy in front of the app passes on.
        url = urlsplit(request.url)
        target = f"{url.path}?{url.query}" if url.query else url.path
        session = sessions.get(_cookies(request))
        user = None if session is None else await users.get(session.user_id)
        if session is not None and user is not None:
            now = datetime.now(UTC)
            context = AuthenticationContext(auth_time=int(session.at.timestamp()))
            age = now - session.at
            fresh = timedelta(0) <= age <= FRESH_FOR and session.signed_in_for == target
            outcome = AuthenticationOutcome(authentication_context=context, reauthenticated=fresh)
            if satisfies_authentication_request(authentication, outcome, now):
                # This app's own BFF is first party, so the request is
                # authorized without a consent page. The token policy still
                # caps the scope.
                return AuthenticatedUser(
                    user=user,
                    authorized_scope=authentication.requested_scope,
                    authentication_context=context,
                    reauthenticated=fresh,
                )
        location = f"/login?return_to={quote(target, safe='')}"
        return OAuth2Response(status=303, headers=(("location", location),))

    def clear_idp_cookie() -> str:
        flags = "; Secure" if secure else ""
        return f"{IDP_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{flags}"

    def end_session(context: EndSessionContext[Client], /) -> EndSessionResult:
        # End the session only for a request that proves who it is for: an
        # ID token hint this server signed, naming the signed-in user. A bare
        # link from another site cannot sign the user out.
        cookies = _cookies(context.request)
        session = sessions.get(cookies)
        if session is None or context.subject != session.user_id:
            return EndSessionResult(refused=True)
        sessions.end(cookies)
        return EndSessionResult(headers=(("set-cookie", clear_idp_cookie()),))

    def user_claims(
        user: User, scope: Scope | None, _context: AuthenticationContext | None, /
    ) -> Mapping[str, object]:
        if scope and "profile" in scope and user.username:
            return {"preferred_username": user.username}
        return {}

    server = AuthorizationServer[Client, User](
        issuer=origin,
        authorization_endpoint=f"{origin}/oauth2/authorize",
        token_endpoint=f"{origin}/oauth2/token",
        revocation_endpoint=f"{origin}/oauth2/revoke",
        introspection_endpoint=f"{origin}/oauth2/introspect",
        jwks_endpoint=f"{origin}/oauth2/jwks",
        userinfo_endpoint=f"{origin}/oauth2/userinfo",
        end_session_endpoint=f"{origin}/oauth2/end_session",
        scopes_supported=SCOPES,
        # Production loads its signing keys from storage and rotates them;
        # see `udibo-oauth2 oidc keygen` and `oidc rotate`.
        signing_keys=StaticSigningKeyProvider([generate_signing_key("ES256")]),
        user_claims=user_claims,
        end_session=end_session,
        services=AuthorizationServerServices(
            client_service=clients,
            token_service=tokens,
            # A refresh-token family lasts at most 30 days, refreshes included.
            token_policy=ScopeCap(
                default_token_policy(
                    refresh_token_max_lifetime=timedelta(seconds=30 * 24 * 60 * 60)
                )
            ),
            token_generator=opaque_token_generator(),
            authorization_code_service=codes,
        ),
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(),
            refresh_token=RefreshTokenGrant(),
            client_credentials=ClientCredentialsGrant(),
        ),
    )
    issuer_app = server.asgi_app(authenticate_user=authenticate)

    # The BFF's client reaches the token endpoint in process, with no socket.
    direct = DirectClient(
        issuer=origin,
        client_id="web-app",
        client_secret=web_app_secret,
        redirect_uri=f"{origin}/auth/callback",
        allow_insecure_endpoints=local,
        transport=LocalAuthServerTransport(server),
    )
    resource_server = ResourceServer[Client, User](
        services=ResourceServerServices(token_service=tokens)
    )
    bff = Bff(
        client=direct,
        session_store=MemorySessionStore(),
        auth_request_storage=MemoryAuthRequestStorageFactory(),
        scope=" ".join(SCOPES),
        # Signing out also ends the identity provider's own session.
        rp_initiated_logout=True,
        # Browsers keep a cookie without Secure only for plain HTTP, which is
        # allowed on a loopback origin alone.
        cookie=BffCookieOptions(secure=secure),
        resource_server=resource_server,
    )

    api = FastAPI()
    install_error_handler(api)

    def describe(route: str, auth: AuthenticatedContext[Client, User]) -> dict[str, str | None]:
        return {
            "route": route,
            "client": auth.client.id,
            "user": auth.user.username if auth.user else None,
            "scope": str(auth.scope) if auth.scope else "",
        }

    @api.get("/me")
    async def me(
        auth: Annotated[AuthenticatedContext[Client, User], Depends(protect(resource_server))],
    ) -> dict[str, str | None]:  # pyright: ignore[reportUnusedFunction]
        return describe("/api/me", auth)

    @api.get("/write")
    async def write(
        auth: Annotated[
            AuthenticatedContext[Client, User], Depends(protect(resource_server, "write"))
        ],
    ) -> dict[str, str | None]:  # pyright: ignore[reportUnusedFunction]
        return describe("/api/write", auth)

    @api.get("/admin")
    async def admin_only(
        auth: Annotated[
            AuthenticatedContext[Client, User], Depends(protect(resource_server, "admin"))
        ],
    ) -> dict[str, str | None]:  # pyright: ignore[reportUnusedFunction]
        return describe("/api/admin", auth)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None]:
        yield
        await direct.aclose()

    site = FastAPI(lifespan=lifespan)

    def login_page(status: int, target: str, problem: str = "") -> HTMLResponse:
        error = f'<p role="alert">{html.escape(problem)}</p>' if problem else ""
        body = LOGIN_PAGE.format(error=error, return_to=html.escape(target, quote=True))
        return HTMLResponse(
            body,
            status_code=status,
            headers={
                "cache-control": "no-store",
                "content-security-policy": (
                    "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
                ),
            },
        )

    @site.get("/", response_class=HTMLResponse)
    async def home() -> str:  # pyright: ignore[reportUnusedFunction]
        return HOME_PAGE

    @site.get("/login")
    async def login_form(request: StarletteRequest) -> Response:  # pyright: ignore[reportUnusedFunction]
        target = return_to(request.query_params.get("return_to"))
        if target is None:
            return RedirectResponse("/auth/login", status_code=303)
        return login_page(200, target)

    @site.post("/login")
    async def login(  # pyright: ignore[reportUnusedFunction]
        request: StarletteRequest,
        username: Annotated[str, Form()],
        password: Annotated[str, Form()],
        return_to_field: Annotated[str, Form(alias="return_to")],
    ) -> Response:
        # The session cookie is SameSite=Lax, and a cross-site form post is
        # refused here, so another site cannot sign a browser in as someone else.
        if request.headers.getlist("origin") != [origin]:
            return PlainTextResponse("forbidden origin", status_code=403)
        target = return_to(return_to_field)
        if target is None:
            return PlainTextResponse("invalid return_to", status_code=400)
        try:
            account = await identity.sign_in(identifier=username, password=password)
        except IdentityError as error:
            if error.code == IdentityErrorCode.RATE_LIMITED:
                return login_page(429, target, "Too many attempts. Try again later.")
            return PlainTextResponse("sign-in unavailable", status_code=503)
        if account is None:
            return login_page(401, target, "Wrong username or password.")
        sessions.end(request.cookies)
        session_id = sessions.start(IdpSession(account.id, datetime.now(UTC), target))
        response = RedirectResponse(target, status_code=303)
        response.set_cookie(
            IDP_COOKIE,
            session_id,
            max_age=int(SESSION_MAX_AGE.total_seconds()),
            path="/",
            httponly=True,
            secure=secure,
            samesite="lax",
        )
        return response

    site.mount("/oauth2", issuer_app)
    site.router.routes.append(Route("/.well-known/{rest:path}", issuer_app))
    site.mount("/api", bff.protect(api))
    return App(asgi=bff.asgi(site), users=users, sessions=sessions)


def _secret_from_env(env: Mapping[str, str], name: str, fallback: str) -> Secret:
    value = env.get(name, fallback)
    if not value:
        raise ValueError(f"{name} must be a non-empty secret")
    return Secret(value)


async def _main(env: Mapping[str, str]) -> None:
    import uvicorn

    origin = env.get("ORIGIN", "http://127.0.0.1:8001").rstrip("/")
    app = await create_app(
        origin,
        web_app_secret=_secret_from_env(env, "WEB_APP_SECRET", "web-app-secret"),
        worker_secret=_secret_from_env(env, "WORKER_SECRET", "worker-secret"),
    )
    parts = urlsplit(origin)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    config: Any = uvicorn.Config(app.asgi, host=parts.hostname or "127.0.0.1", port=port)
    await uvicorn.Server(config).serve()


if __name__ == "__main__":
    asyncio.run(_main(os.environ))
