"""Discovery caches shared across external connectors."""

from __future__ import annotations

import pytest

from udibo.oauth2.client import MemoryDiscoveryCache
from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    microsoft_provider,
    oidc_provider,
)
from udibo.oauth2.models import AuthorizationServerMetadata

from ._external import RouteTransport, json_response

_AUTHORITY = "https://login.microsoftonline.com/common/v2.0"
_CALLBACK = "https://app.test/cb"


async def test_template_is_private_to_microsoft() -> None:
    doc = {
        "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
        "authorization_endpoint": "https://login.microsoftonline.com/a",
        "token_endpoint": "https://login.microsoftonline.com/t",
        "jwks_uri": "https://login.microsoftonline.com/k",
    }
    transport = RouteTransport(fallback=lambda _: json_response(doc))
    cache = MemoryDiscoveryCache()
    for _ in range(2):
        async with microsoft_provider(
            audience="common",
            client_id="web",
            client_secret="secret",
            transport=transport,
            discovery_cache=cache,
        ) as connector:
            await ExternalAuthFlow(provider=connector).start(redirect_uri=_CALLBACK)
    assert len(transport.requests) == 1
    for shared in (cache, MemoryDiscoveryCache()):
        before = len(transport.requests)
        async with oidc_provider(
            issuer=_AUTHORITY, client_id="web", transport=transport, discovery_cache=shared
        ) as generic:
            with pytest.raises(ExternalAuthError) as caught:
                await ExternalAuthFlow(provider=generic).start(redirect_uri=_CALLBACK)
            assert caught.value.code == ExternalAuthErrorCode.CONFIGURATION
            assert len(transport.requests) > before


async def test_revalidates_cached_issuer() -> None:
    async def poisoned() -> AuthorizationServerMetadata:
        return {
            "issuer": "https://evil.example",
            "authorization_endpoint": "https://evil.example/a",
            "token_endpoint": "https://evil.example/t",
            "jwks_uri": "https://evil.example/k",
        }

    cache = MemoryDiscoveryCache()
    await cache.resolve(f"{_AUTHORITY}#microsoft", poisoned)
    transport = RouteTransport()
    async with microsoft_provider(
        audience="common",
        client_id="web",
        client_secret="secret",
        transport=transport,
        discovery_cache=cache,
    ) as connector:
        with pytest.raises(ExternalAuthError) as caught:
            await ExternalAuthFlow(provider=connector).start(redirect_uri=_CALLBACK)
        assert caught.value.code == ExternalAuthErrorCode.CONFIGURATION
        assert not transport.requests
