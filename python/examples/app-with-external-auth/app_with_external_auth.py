"""One process with a page, a backend-for-frontend (BFF) and protected API routes.

Users sign in at an outside identity provider:

- ``/auth/login``, ``/auth/callback``, ``/auth/logout``, ``/auth/session``: the BFF.
- ``/api/me``, ``/api/write``, ``/api/admin``: routes this process checks,
  each with its own scope requirement, using the session's access token.
- ``/remote-api/...``: forwarded to a separate API with the session's token.

The browser holds only an HttpOnly session cookie, never a token. Run it from
``python/`` with ``uv run python examples/app-with-external-auth/app_with_external_auth.py``.
"""

import ipaddress
import os
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI
from fastapi.responses import HTMLResponse
from starlette.types import ASGIApp

from udibo.oauth2 import Client, User
from udibo.oauth2.bff import (
    Bff,
    BffCookieOptions,
    MemoryAuthRequestStorageFactory,
    MemorySessionStore,
)
from udibo.oauth2.client import DirectClient
from udibo.oauth2.errors import InvalidTokenError
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.models import IntrospectionResponse, Token
from udibo.oauth2.secret import Secret
from udibo.oauth2.server import (
    AuthenticatedContext,
    IntrospectionTokenReader,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.transport import AiohttpTransport, HttpTransport

__all__ = ["Config", "create_app"]

SCOPE = "openid profile email offline_access read write admin"


@dataclass(frozen=True, slots=True, kw_only=True)
class Config:
    """Settings read from the environment; every variable is optional."""

    origin: str = "http://127.0.0.1:3000"
    """This app's public origin. Plain HTTP is for a loopback address only."""
    auth_server_url: str = "http://127.0.0.1:9000"
    client_id: str = "web-app"
    client_secret: Secret = Secret("web-app-secret")  # noqa: RUF009 - immutable
    remote_api_url: str = "http://127.0.0.1:8002/api"
    """Where ``/remote-api/`` forwards to; empty turns the proxy off."""

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Config":
        """Read the variables the README lists from ``env``.

        Raises:
            ValueError: For a value that is not usable.

        """
        origin = env.get("ORIGIN", "http://127.0.0.1:3000").rstrip("/")
        issuer = env.get("AUTH_SERVER_URL", "http://127.0.0.1:9000").rstrip("/")
        for name, value in (("ORIGIN", origin), ("AUTH_SERVER_URL", issuer)):
            parts = urlsplit(value)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError(f"{name} must be an absolute URL")
        if urlsplit(origin).path:
            raise ValueError("ORIGIN must be a scheme and host, with no path")
        remote_api = env.get("REMOTE_API_URL", "http://127.0.0.1:8002/api").rstrip("/")
        # Plain HTTP would carry the session cookie, the client secret or the
        # session's access token in the clear: allow it on loopback alone.
        for name, value in (
            ("ORIGIN", origin),
            ("AUTH_SERVER_URL", issuer),
            ("REMOTE_API_URL", remote_api),
        ):
            if value and not value.startswith("https://") and not is_loopback_http(value):
                raise ValueError(f"{name} must be https unless it is a loopback address")
        secret = env.get("CLIENT_SECRET", "web-app-secret")
        if not secret:
            raise ValueError("CLIENT_SECRET must be a non-empty secret")
        return cls(
            origin=origin,
            auth_server_url=issuer,
            client_id=env.get("CLIENT_ID", "web-app"),
            client_secret=Secret(secret),
            remote_api_url=remote_api,
        )


def is_loopback_http(url: str) -> bool:
    """Whether ``url`` is plain HTTP on a literal loopback address."""
    parts = urlsplit(url)
    try:
        return parts.scheme == "http" and ipaddress.ip_address(parts.hostname or "").is_loopback
    except ValueError:
        return False


class _IntrospectAtIssuer:
    """Introspects at the endpoint the identity provider's discovery document names."""

    def __init__(self, client: DirectClient, secret: Secret, transport: HttpTransport) -> None:
        self._client = client
        self._secret = secret
        self._transport = transport
        self._reader: IntrospectionTokenReader[Client, User] | None = None

    async def get_token(self, access_token: str, /) -> Token[Client, User] | None:
        if self._reader is None:
            endpoint = (await self._client.discover()).get("introspection_endpoint")
            if not isinstance(endpoint, str):
                raise TypeError("the identity provider names no introspection endpoint")
            self._reader = IntrospectionTokenReader(
                introspection_endpoint=endpoint,
                client_id=self._client.client_id,
                client_secret=self._secret,
                get_client=self._client_of,
                get_user=_user_of,
                transport=self._transport,
            )
        return await self._reader.get_token(access_token)

    def _client_of(self, answer: IntrospectionResponse) -> Client:
        # Only tokens issued to this app count; the BFF never holds others.
        if answer.get("client_id") != self._client.client_id:
            raise InvalidTokenError("the token was issued to another client")
        return Client(id=self._client.client_id)


def _user_of(answer: IntrospectionResponse) -> User | None:
    # Map the provider's subject to your own user records here.
    # A client credentials token names the client, or nobody, as its subject.
    subject = answer.get("sub")
    return User(id=subject) if subject and subject != answer.get("client_id") else None


HOME_PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>App with external auth</title>
<h1>App with external auth</h1>
<p id="who">Checking your session...</p>
<p><a href="/auth/login">Sign in</a></p>
<form method="post" action="/auth/logout"><button>Sign out</button></form>
<p>
  <button data-path="/api/me">GET /api/me</button>
  <button data-path="/api/write">GET /api/write</button>
  <button data-path="/api/admin">GET /api/admin</button>
  <button data-path="/remote-api/write">GET /remote-api/write</button>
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


def create_app(
    config: Config,
    *,
    transport: HttpTransport | None = None,
    remote_api_transport: HttpTransport | None = None,
) -> ASGIApp:
    """Build the app.

    ``transport`` reaches the identity provider and ``remote_api_transport``
    the remote API; tests pass in-memory ones.
    """
    local = is_loopback_http(config.origin)
    owned: list[AiohttpTransport] = []
    if transport is None:
        # The default transport refuses private addresses; the development
        # identity provider listens on loopback, so allow that one case.
        owned.append(
            AiohttpTransport(allow_private_network=is_loopback_http(config.auth_server_url))
        )
        transport = owned[-1]
    client = DirectClient(
        issuer=config.auth_server_url,
        client_id=config.client_id,
        client_secret=config.client_secret,
        redirect_uri=f"{config.origin}/auth/callback",
        allow_insecure_endpoints=is_loopback_http(config.auth_server_url),
        transport=transport,
    )
    resource_server = ResourceServer[Client, User](
        services=ResourceServerServices(
            token_service=_IntrospectAtIssuer(client, config.client_secret, transport)
        ),
    )
    bff = Bff(
        client=client,
        # Production with several instances needs a shared SessionStore, and
        # shared storage for sign-ins in flight.
        session_store=MemorySessionStore(),
        auth_request_storage=MemoryAuthRequestStorageFactory(),
        scope=SCOPE,
        # Browsers keep a cookie without Secure only for plain HTTP, which is
        # allowed on a loopback origin alone.
        cookie=BffCookieOptions(secure=not local),
        resource_server=resource_server,
    )

    api = FastAPI()
    install_error_handler(api)

    def describe(route: str, auth: AuthenticatedContext[Client, User]) -> dict[str, str | None]:
        return {
            "route": route,
            "user": auth.user.id if auth.user else None,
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

    proxy = None
    if config.remote_api_url:
        if remote_api_transport is None:
            owned.append(
                AiohttpTransport(allow_private_network=is_loopback_http(config.remote_api_url))
            )
            remote_api_transport = owned[-1]
        proxy = bff.proxy(
            config.remote_api_url, strip_prefix="/remote-api", transport=remote_api_transport
        )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None]:
        yield
        if proxy is not None:
            await proxy.aclose()
        await client.aclose()
        for each in owned:
            await each.aclose()

    site = FastAPI(lifespan=lifespan)

    @site.get("/", response_class=HTMLResponse)
    async def home() -> str:  # pyright: ignore[reportUnusedFunction]
        return HOME_PAGE

    site.mount("/api", bff.protect(api))
    if proxy is not None:
        site.mount("/remote-api", proxy)
    return bff.asgi(site)


if __name__ == "__main__":
    import uvicorn

    settings = Config.from_env(os.environ)
    origin = urlsplit(settings.origin)
    port = origin.port or (443 if origin.scheme == "https" else 80)
    uvicorn.run(create_app(settings), host=origin.hostname or "127.0.0.1", port=port)
