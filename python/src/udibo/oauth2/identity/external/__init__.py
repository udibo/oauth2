"""External-provider (social) sign-in: "Sign in with Google, GitHub or any OIDC provider".

A storage-free flow turns a provider sign-in into a verified, normalized
:class:`ExternalProfile`. The package stores nothing: the only state is the
:class:`ExternalAuthTransient` the application keeps in a sealed cookie or
the session between :meth:`ExternalAuthFlow.start` and
:meth:`ExternalAuthFlow.finish`, and what the application does with the
profile (create a user, link an account, refuse) is up to it. Key identities
by ``(provider, subject)`` in your own storage.

- :class:`ExternalAuthFlow`: the two-step redirect with state, PKCE, nonce
  and transient expiry built in.
- :func:`microsoft_provider`: work, school and personal Microsoft accounts.
- :func:`oidc_provider`: any OpenID Connect provider, through discovery.
- :func:`oauth2_provider`: a plain OAuth 2.0 provider with fixed endpoints.
- :func:`google_provider`, :func:`github_provider`, :func:`discord_provider`
  and :func:`apple_provider`: presets.
- :class:`ExternalProvider`: the protocol to implement for another provider.
- :class:`ExternalConnector`: what the connector functions return; close it with ``aclose``.
- :class:`ExternalAuthError`: every failure, with a message that names the
  provider, what failed and the likely fix.

Example:
    .. code-block:: python

        from udibo.oauth2.identity.external import (
            ExternalAuthFlow,
            google_provider,
            restore_external_auth_transient,
            stored_external_auth_transient,
        )

        google = ExternalAuthFlow(provider=google_provider(client_id=..., client_secret=...))

        # Route 1: send the user to Google.
        started = await google.start(redirect_uri=redirect_uri)
        # Seal stored_external_auth_transient(started.transient) into a cookie and
        # redirect to started.url.

        # Route 2: the callback.
        profile = await google.finish(
            params=str(request.url),
            transient=restore_external_auth_transient(stored_from_cookie),
        )
        # Find or create the user for (profile.provider, profile.subject).

Each connector holds an HTTP transport: close it with ``aclose()`` (or use it
as an async context manager) unless you passed ``transport``.

"""

from __future__ import annotations

from udibo.oauth2.identity.external._shared import AzpPolicy
from udibo.oauth2.identity.external.apple import apple_provider
from udibo.oauth2.identity.external.apple_client_secret import (
    APPLE_AUDIENCE,
    APPLE_CLIENT_SECRET_MAX_TTL,
    DEFAULT_APPLE_CLIENT_SECRET_TTL,
    AppleClientSecretFactory,
    create_apple_client_secret_factory,
    generate_apple_client_secret,
)
from udibo.oauth2.identity.external.discord import discord_provider
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.identity.external.flow import (
    DEFAULT_MAX_TRANSIENT_AGE,
    ExternalAuthFlow,
    ExternalAuthStartResult,
)
from udibo.oauth2.identity.external.github import github_provider
from udibo.oauth2.identity.external.google import google_provider
from udibo.oauth2.identity.external.microsoft import microsoft_provider
from udibo.oauth2.identity.external.oauth2 import (
    OAuth2ProfileMapper,
    OAuth2ProfileMapping,
    OAuth2TokenResult,
    oauth2_provider,
)
from udibo.oauth2.identity.external.oidc import oidc_provider
from udibo.oauth2.identity.external.provider import (
    ExternalAuthorizationUrlInput,
    ExternalAuthTransient,
    ExternalConnector,
    ExternalProfile,
    ExternalProfileInput,
    ExternalProvider,
    StoredExternalAuthTransient,
    restore_external_auth_transient,
    stored_external_auth_transient,
)

__all__ = [
    "APPLE_AUDIENCE",
    "APPLE_CLIENT_SECRET_MAX_TTL",
    "DEFAULT_APPLE_CLIENT_SECRET_TTL",
    "DEFAULT_MAX_TRANSIENT_AGE",
    "AppleClientSecretFactory",
    "AzpPolicy",
    "ExternalAuthError",
    "ExternalAuthErrorCode",
    "ExternalAuthFlow",
    "ExternalAuthStartResult",
    "ExternalAuthTransient",
    "ExternalAuthorizationUrlInput",
    "ExternalConnector",
    "ExternalProfile",
    "ExternalProfileInput",
    "ExternalProvider",
    "OAuth2ProfileMapper",
    "OAuth2ProfileMapping",
    "OAuth2TokenResult",
    "StoredExternalAuthTransient",
    "apple_provider",
    "create_apple_client_secret_factory",
    "discord_provider",
    "generate_apple_client_secret",
    "github_provider",
    "google_provider",
    "microsoft_provider",
    "oauth2_provider",
    "oidc_provider",
    "restore_external_auth_transient",
    "stored_external_auth_transient",
]
