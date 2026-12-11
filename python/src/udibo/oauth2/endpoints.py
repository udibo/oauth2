"""The authorization server's endpoints (``spec/endpoints.yaml``)."""

from __future__ import annotations

import enum
from collections.abc import Mapping
from typing import Final, NamedTuple

__all__ = ["ENDPOINTS", "Endpoint", "EndpointSpec"]


class Endpoint(enum.StrEnum):
    """An endpoint key, as ``spec/endpoints.yaml`` names it."""

    AUTHORIZATION = "authorization"
    TOKEN = "token"
    REVOCATION = "revocation"
    INTROSPECTION = "introspection"
    DEVICE_AUTHORIZATION = "deviceAuthorization"
    JWKS = "jwks"
    USERINFO = "userinfo"
    END_SESSION = "endSession"
    METADATA = "metadata"
    OIDC_METADATA = "oidcMetadata"


class EndpointSpec(NamedTuple):
    """An endpoint's default path, its methods, and the metadata field advertising it."""

    path: str
    """The endpoint's default path."""
    methods: tuple[str, ...]
    """The HTTP methods it answers."""
    metadata_field: str | None
    """The server metadata field advertising its URL, or ``None`` when none does."""


ENDPOINTS: Final[Mapping[Endpoint, EndpointSpec]] = {
    Endpoint.AUTHORIZATION: EndpointSpec("/authorize", ("GET", "POST"), "authorization_endpoint"),
    Endpoint.TOKEN: EndpointSpec("/token", ("POST",), "token_endpoint"),
    Endpoint.REVOCATION: EndpointSpec("/revoke", ("POST",), "revocation_endpoint"),
    Endpoint.INTROSPECTION: EndpointSpec("/introspect", ("POST",), "introspection_endpoint"),
    Endpoint.DEVICE_AUTHORIZATION: EndpointSpec(
        "/device_authorization", ("POST",), "device_authorization_endpoint"
    ),
    Endpoint.JWKS: EndpointSpec("/jwks", ("GET",), "jwks_uri"),
    Endpoint.USERINFO: EndpointSpec("/userinfo", ("GET", "POST"), "userinfo_endpoint"),
    Endpoint.END_SESSION: EndpointSpec("/end_session", ("GET", "POST"), "end_session_endpoint"),
    Endpoint.METADATA: EndpointSpec("/.well-known/oauth-authorization-server", ("GET",), None),
    Endpoint.OIDC_METADATA: EndpointSpec("/.well-known/openid-configuration", ("GET",), None),
}
"""Every endpoint, in ``spec/endpoints.yaml`` order."""
