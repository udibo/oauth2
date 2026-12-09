"""A standalone API whose routes are gated by access tokens an outside identity provider issues.

Tokens are checked by introspection (RFC 7662), and each route shows a
different scope requirement:

- ``GET /api/public``: no token required.
- ``GET /api/private``: any valid token.
- ``GET /api/write``: the token must carry ``write``.
- ``GET /api/admin``: the token must carry ``admin``.

Run it from ``python/`` with ``uv run python examples/api-service/api_service.py``.
"""

import ipaddress
import os
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI

from udibo.oauth2 import Client, User
from udibo.oauth2.fastapi import install_error_handler, protect
from udibo.oauth2.models import IntrospectionResponse
from udibo.oauth2.secret import Secret
from udibo.oauth2.server import (
    AuthenticatedContext,
    IntrospectionTokenReader,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.transport import AiohttpTransport, HttpTransport

__all__ = ["Config", "create_app"]


@dataclass(frozen=True, slots=True, kw_only=True)
class Config:
    """Settings read from the environment; every variable is optional."""

    host: str = "127.0.0.1"
    port: int = 8002
    auth_server_url: str = "http://127.0.0.1:9000"
    client_id: str = "api-service"
    client_secret: Secret = Secret("api-service-secret")  # noqa: RUF009 - immutable

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Config":
        """Read ``PORT``, ``HOST``, ``AUTH_SERVER_URL``, ``CLIENT_ID`` and ``CLIENT_SECRET``.

        Raises:
            ValueError: For a value that is not usable.

        """
        port = env.get("PORT", "8002")
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError("PORT must be a port number")
        host = env.get("HOST", "127.0.0.1")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("HOST must be an IP address") from None
        issuer = env.get("AUTH_SERVER_URL", "http://127.0.0.1:9000").rstrip("/")
        parts = urlsplit(issuer)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("AUTH_SERVER_URL must be an absolute URL")
        # The client secret and every bearer token go to the introspection
        # endpoint, so plain HTTP is allowed on a loopback address alone.
        if parts.scheme == "http" and not _is_loopback(issuer):
            raise ValueError("AUTH_SERVER_URL must be https unless it is a loopback address")
        secret = env.get("CLIENT_SECRET", "api-service-secret")
        if not secret:
            raise ValueError("CLIENT_SECRET must be a non-empty secret")
        return cls(
            host=host,
            port=int(port),
            auth_server_url=issuer,
            client_id=env.get("CLIENT_ID", "api-service"),
            client_secret=Secret(secret),
        )


def _client_of(answer: IntrospectionResponse) -> Client:
    client_id = answer.get("client_id")
    if not client_id:
        raise ValueError("the introspection answer names no client")
    return Client(id=client_id)


def _user_of(answer: IntrospectionResponse) -> User | None:
    # A client credentials token has no user; the identity provider then
    # names the client as the subject, or no subject at all.
    subject = answer.get("sub")
    return User(id=subject) if subject and subject != answer.get("client_id") else None


def _is_loopback(url: str) -> bool:
    try:
        return ipaddress.ip_address(urlsplit(url).hostname or "").is_loopback
    except ValueError:
        return False


def create_app(config: Config, *, transport: HttpTransport | None = None) -> FastAPI:
    """Build the API. ``transport`` reaches the identity provider; tests pass an in-memory one."""
    owned: AiohttpTransport | None = None
    if transport is None:
        # The default transport refuses private addresses. The development
        # identity provider listens on loopback, so allow that one case.
        owned = AiohttpTransport(allow_private_network=_is_loopback(config.auth_server_url))
        transport = owned

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None]:
        yield
        if owned is not None:
            await owned.aclose()

    tokens = IntrospectionTokenReader[Client, User](
        introspection_endpoint=f"{config.auth_server_url}/introspect",
        client_id=config.client_id,
        client_secret=config.client_secret,
        get_client=_client_of,
        get_user=_user_of,
        transport=transport,
    )
    resource_server = ResourceServer[Client, User](
        services=ResourceServerServices(token_service=tokens), realm="api-service"
    )

    app = FastAPI(title="api-service", lifespan=lifespan)
    install_error_handler(app)

    def describe(auth: AuthenticatedContext[Client, User]) -> dict[str, str | None]:
        return {
            "client": auth.client.id,
            "user": auth.user.id if auth.user else None,
            "scope": str(auth.scope) if auth.scope else "",
        }

    @app.get("/api/public")
    async def public() -> dict[str, str]:  # pyright: ignore[reportUnusedFunction]
        return {"message": "anyone can read this"}

    @app.get("/api/private")
    async def private(
        auth: Annotated[AuthenticatedContext[Client, User], Depends(protect(resource_server))],
    ) -> dict[str, str | None]:  # pyright: ignore[reportUnusedFunction]
        return describe(auth)

    @app.get("/api/write")
    async def write(
        auth: Annotated[
            AuthenticatedContext[Client, User], Depends(protect(resource_server, "write"))
        ],
    ) -> dict[str, str | None]:  # pyright: ignore[reportUnusedFunction]
        return describe(auth)

    @app.get("/api/admin")
    async def admin_only(
        auth: Annotated[
            AuthenticatedContext[Client, User], Depends(protect(resource_server, "admin"))
        ],
    ) -> dict[str, str | None]:  # pyright: ignore[reportUnusedFunction]
        return describe(auth)

    return app


if __name__ == "__main__":
    import uvicorn

    settings = Config.from_env(os.environ)
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port)
