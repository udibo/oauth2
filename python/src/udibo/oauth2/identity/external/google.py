"""The Google connector: the OpenID Connect connector pinned to Google's issuer."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta

from udibo.oauth2.client.discovery_cache import DiscoveryCache
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.defaults import DEFAULT_ID_TOKEN_CLOCK_TOLERANCE
from udibo.oauth2.identity.external._shared import AzpPolicy
from udibo.oauth2.identity.external.oidc import oidc_provider
from udibo.oauth2.identity.external.provider import ExternalConnector
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import HttpTransport

__all__ = ["google_provider"]


def google_provider(
    *,
    client_id: str,
    client_secret: str | Secret,
    scopes: Sequence[str] = ("openid", "email", "profile"),
    azp: AzpPolicy = AzpPolicy.CONDITIONAL,
    clock_tolerance: timedelta = DEFAULT_ID_TOKEN_CLOCK_TOLERANCE,
    transport: HttpTransport | None = None,
    discovery_cache: DiscoveryCache | None = None,
    clock: Clock = SYSTEM_CLOCK,
) -> ExternalConnector:
    """Create a Google connector with id ``"google"`` and issuer ``https://accounts.google.com``.

    ``email_verified`` is ``True`` only when Google asserts it, and claims
    such as ``hd`` (the Workspace domain) stay on :attr:`ExternalProfile.raw`.

    Args:
        client_id: The OAuth client id ("Web application") from the Google
            Cloud console.
        client_secret: The matching client secret.
        scopes: The scopes requested by default.
        azp: How the id_token's ``azp`` is checked. Google's cross-client
            identity, where a token minted for another client of the same
            project names that client in ``azp``, is the case for ``IGNORE``.
        clock_tolerance: The leeway on the id_token's ``exp``, ``nbf`` and
            ``iat``; 120 seconds by default.
        transport: Sends the connector's requests; a default one when ``None``.
        discovery_cache: Shares Google's discovery document with other
            connectors given the same cache (a
            :class:`~udibo.oauth2.client.MemoryDiscoveryCache`).
        clock: The time source for id_token expiry and the discovery cache.

    """
    return oidc_provider(
        id="google",
        display_name="Google",
        issuer="https://accounts.google.com",
        client_id=client_id,
        client_secret=client_secret,
        scopes=scopes,
        azp=azp,
        clock_tolerance=clock_tolerance,
        transport=transport,
        discovery_cache=discovery_cache,
        clock=clock,
    )
