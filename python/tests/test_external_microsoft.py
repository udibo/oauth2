"""Discovery caches shared across external connectors."""

from __future__ import annotations

import pytest

from udibo.oauth2.client import MemoryDiscoveryCache
from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalProfileInput,
    microsoft_provider,
    oidc_provider,
)
from udibo.oauth2.models import AuthorizationServerMetadata
from udibo.oauth2.secret import Secret

from ._external import (
    RouteTransport,
    json_response,
    now_seconds,
    respond,
    sign_test_id_token,
    test_jwks,
    text_response,
)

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


async def test_cached_key_keeps_its_own_directory_across_callbacks() -> None:
    """Reusing a connector must not lose the verifying key's issuer on cache hits."""
    work = "72f988bf-86f1-41af-91ab-2d7cd011db47"
    personal = "9188040d-6c67-4c5b-b112-36a304b66dad"
    base = "https://login.microsoftonline.com"
    keys = test_jwks()
    keys["keys"][0]["issuer"] = f"{base}/{work}/v2.0"
    doc = {
        "issuer": f"{base}/{{tenantid}}/v2.0",
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "jwks_uri": f"{base}/keys",
    }
    transport = RouteTransport(
        routes={
            f"{_AUTHORITY}/.well-known/openid-configuration": respond(json_response(doc)),
            f"{base}/keys": respond(json_response(keys)),
        }
    )
    async with microsoft_provider(
        audience="common", client_id="web", client_secret="secret", transport=transport
    ) as connector:
        for tid in (work, personal):
            issuer = f"{base}/{tid}/v2.0"
            token = sign_test_id_token(
                {
                    "iss": issuer,
                    "tid": tid,
                    "oid": work,
                    "sub": "pairwise",
                    "aud": "web",
                    "exp": now_seconds() + 300,
                    "iat": now_seconds(),
                    "nonce": tid,
                    "name": "",
                    "given_name": "",
                    "family_name": "",
                }
            )
            transport.routes[f"{base}/token"] = respond(
                json_response({"id_token": token, "access_token": "access", "token_type": "Bearer"})
            )
            attempt = ExternalProfileInput(
                code=Secret("code"),
                redirect_uri=_CALLBACK,
                nonce=tid,
                iss=issuer,
                code_verifier=Secret("verifier"),
            )
            if tid == work:
                profile = await connector.fetch_profile(attempt)
                assert profile.name is profile.given_name is profile.family_name is None
                assert profile.raw["name"] == ""
            else:
                with pytest.raises(ExternalAuthError) as caught:
                    await connector.fetch_profile(attempt)
                assert caught.value.code == ExternalAuthErrorCode.PROVIDER_ERROR
        assert sum(request.url == f"{base}/keys" for request in transport.requests) == 1


async def test_discovery_failure_preserves_the_python_cause() -> None:
    transport = RouteTransport(fallback=respond(text_response("<html>", 200)))
    async with microsoft_provider(
        audience="common", client_id="web", client_secret="secret", transport=transport
    ) as connector:
        with pytest.raises(ExternalAuthError) as caught:
            await ExternalAuthFlow(provider=connector).start(redirect_uri=_CALLBACK)
        assert caught.value.code == ExternalAuthErrorCode.CONFIGURATION
        assert isinstance(caught.value.__cause__, ExternalAuthError)


def test_refuses_a_non_string_audience_at_construction() -> None:
    with pytest.raises(ExternalAuthError) as caught:
        microsoft_provider(audience=None, client_id="web", client_secret="secret")  # type: ignore[arg-type]
    assert caught.value.code == ExternalAuthErrorCode.CONFIGURATION


@pytest.mark.parametrize("authority", ["organizations", "72f988bf-86f1-41af-91ab-2d7cd011db47"])
async def test_directory_policy_on_shared_discovery_entries(authority: str) -> None:
    base = "https://login.microsoftonline.com"
    url = f"{base}/{authority}/v2.0"
    personal = "9188040d-6c67-4c5b-b112-36a304b66dad"
    template = f"{base}/{{tenantid}}/v2.0"
    cache = MemoryDiscoveryCache()

    async def load() -> AuthorizationServerMetadata:
        return {
            "issuer": template if authority == "organizations" else url,
            "authorization_endpoint": f"{base}/a",
            "token_endpoint": f"{base}/t",
            "jwks_uri": f"{base}/k",
        }

    await cache.resolve(f"{url}#microsoft", load)
    keys = test_jwks()
    keys["keys"][0]["issuer"] = template
    token = sign_test_id_token(
        {
            "iss": f"{base}/{personal}/v2.0",
            "tid": personal,
            "oid": personal,
            "sub": "pairwise",
            "aud": "web",
            "exp": now_seconds() + 300,
            "iat": now_seconds(),
            "nonce": "test",
        }
    )
    transport = RouteTransport(
        routes={
            f"{base}/t": respond(
                json_response({"id_token": token, "access_token": "access", "token_type": "Bearer"})
            ),
            f"{base}/k": respond(json_response(keys)),
        }
    )
    async with microsoft_provider(
        audience=authority,
        client_id="web",
        client_secret="secret",
        transport=transport,
        discovery_cache=cache,
    ) as connector:
        for callback in (f"{base}/{personal}/v2.0", None):
            with pytest.raises(ExternalAuthError) as caught:
                await connector.fetch_profile(
                    ExternalProfileInput(
                        code=Secret("code"), redirect_uri=_CALLBACK, nonce="test", iss=callback
                    )
                )
            assert caught.value.code == (
                ExternalAuthErrorCode.INVALID_CALLBACK
                if callback
                else ExternalAuthErrorCode.PROVIDER_ERROR
            )
            assert caught.value.__cause__ is None
        assert [request.url for request in transport.requests] == [f"{base}/t", f"{base}/k"]


async def test_failed_discovery_load_does_not_poison_retries() -> None:
    transport = RouteTransport(fallback=respond(text_response("down", 503)))
    async with microsoft_provider(
        audience="common", client_id="web", client_secret="secret", transport=transport
    ) as connector:
        flow = ExternalAuthFlow(provider=connector)
        with pytest.raises(ExternalAuthError):
            await flow.start(redirect_uri=_CALLBACK)
        doc = {
            "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
            "authorization_endpoint": "https://example.com/a",
            "token_endpoint": "https://example.com/t",
        }
        transport.fallback = respond(json_response(doc))
        with pytest.raises(ExternalAuthError):
            await flow.start(redirect_uri=_CALLBACK)
        transport.fallback = respond(json_response({**doc, "jwks_uri": "https://example.com/k"}))
        await flow.start(redirect_uri=_CALLBACK)
        assert len(transport.requests) == 3
