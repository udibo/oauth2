"""Microsoft identity platform v2 sign-in."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import timedelta
from typing import cast

from ada_url import URLSearchParams

from udibo.oauth2.client.discovery_cache import DiscoveryCache, MemoryDiscoveryCache
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.defaults import DEFAULT_ID_TOKEN_CLOCK_TOLERANCE
from udibo.oauth2.http import Request
from udibo.oauth2.identity.external._id_token_keys import ProviderKeySet, assert_access_token_hash
from udibo.oauth2.identity.external._shared import (
    ClosingConnector,
    OwnedTransport,
    as_text,
    assert_id_token_claims,
    authorization_params,
    id_token_clock_tolerance,
    is_provider_url,
    json_object,
    parse_provider_json,
    send_to_provider,
    with_query,
)
from udibo.oauth2.identity.external._token_exchange import run_token_exchange
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.identity.external.provider import (
    ExternalAuthorizationUrlInput,
    ExternalConnector,
    ExternalProfile,
    ExternalProfileInput,
)
from udibo.oauth2.models import AuthorizationServerMetadata
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import HttpTransport

__all__ = ["microsoft_provider"]

_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_HOST = "https://login.microsoftonline.com"
_TEMPLATE = _HOST + "/{tenantid}/v2.0"
_PERSONAL = "9188040d-6c67-4c5b-b112-36a304b66dad"


def _issuer(tid: str) -> str:
    return f"{_HOST}/{tid}/v2.0"


def _configuration(message: str) -> ExternalAuthError:
    return ExternalAuthError("microsoft", ExternalAuthErrorCode.CONFIGURATION, message)


def _audience(value: object) -> str:
    if not isinstance(value, str) or (
        value not in ("common", "organizations") and not _GUID.fullmatch(value)
    ):
        raise _configuration("Use common, organizations or a directory GUID for audience.")
    return value.lower()


def _guid(claims: dict[str, object], name: str) -> str:
    value = claims.get(name)
    if not isinstance(value, str) or not _GUID.fullmatch(value):
        raise ExternalAuthError(
            "microsoft",
            ExternalAuthErrorCode.PROVIDER_ERROR,
            f"ID token requires a GUID {name} claim.",
        )
    return value


def _endpoint(doc: AuthorizationServerMetadata, name: str) -> str:
    value = doc.get(name)
    if not isinstance(value, str) or not is_provider_url(value):
        raise _configuration(f"Invalid Microsoft discovery {name}.")
    return value


class _MicrosoftProvider(ClosingConnector):
    id = "microsoft"
    display_name = "Microsoft"
    uses_nonce = True
    uses_pkce = True

    def __init__(
        self,
        *,
        audience: str,
        client_id: str,
        client_secret: str | Secret,
        scopes: Sequence[str],
        clock_tolerance: timedelta,
        transport: HttpTransport | None,
        discovery_cache: DiscoveryCache | None,
        clock: Clock,
    ) -> None:
        self._audience = _audience(audience)
        self._authority = _issuer(self._audience)
        self._leeway = id_token_clock_tolerance(self.id, clock_tolerance)
        self.default_scopes = tuple(scopes)
        self._client_id = client_id
        self._secret = client_secret if isinstance(client_secret, Secret) else Secret(client_secret)
        self._clock = clock
        self._transport = OwnedTransport(transport)
        self._cache = (
            discovery_cache if discovery_cache is not None else MemoryDiscoveryCache(clock=clock)
        )
        self._keys = ProviderKeySet(
            provider=self.id,
            label=self.display_name,
            jwks_uri=self._jwks_uri,
            transport=self._transport.get,
            clock=clock,
            require_kid=True,
        )

    def _allows(self, tid: str) -> bool:
        if self._audience == "common":
            return True
        if self._audience == "organizations":
            return tid.lower() != _PERSONAL
        return tid.lower() == self._audience

    def _validate(self, doc: AuthorizationServerMetadata) -> None:
        expected = self._authority if _GUID.fullmatch(self._audience) else _TEMPLATE
        if doc.get("issuer") != expected:
            raise _configuration("Unexpected Microsoft discovery issuer.")
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            _endpoint(doc, name)

    async def _load(self) -> AuthorizationServerMetadata:
        request = Request(
            method="GET",
            url=f"{self._authority}/.well-known/openid-configuration",
            headers=(("accept", "application/json"),),
        )
        try:
            response = await send_to_provider(
                self._transport.get(), request, provider=self.id, source="Microsoft discovery"
            )
            data = (
                json_object(
                    parse_provider_json(response, provider=self.id, source="Microsoft discovery")
                )
                if response.ok
                else None
            )
        except ExternalAuthError as error:
            raise _configuration("Could not read the Microsoft discovery document.") from error
        if data is None:
            raise _configuration("Invalid Microsoft discovery document.")
        doc = cast("AuthorizationServerMetadata", data)
        self._validate(doc)
        return doc

    async def _discover(self) -> AuthorizationServerMetadata:
        # No ordinary issuer can include a fragment.
        entry = await self._cache.resolve(f"{self._authority}#microsoft", self._load)
        self._validate(entry.metadata)
        return entry.metadata

    async def _jwks_uri(self) -> str:
        return _endpoint(await self._discover(), "jwks_uri")

    async def build_authorization_url(self, request: ExternalAuthorizationUrlInput, /) -> str:
        """Send the browser to the configured audience with PKCE and a nonce."""
        doc = await self._discover()
        return with_query(
            _endpoint(doc, "authorization_endpoint"),
            authorization_params(
                request, client_id=self._client_id, scope=" ".join(request.scopes)
            ),
        )

    def _check_callback(self, iss: str | None, *, required: bool) -> None:
        if iss is None and not required:
            return
        if iss is not None:
            tid = iss.removeprefix(f"{_HOST}/").removesuffix("/v2.0")
            if _GUID.fullmatch(tid) and self._allows(tid) and iss == _issuer(tid):
                return
        raise ExternalAuthError(
            self.id,
            ExternalAuthErrorCode.INVALID_CALLBACK,
            "Missing or disallowed callback issuer.",
        )

    async def fetch_profile(self, callback: ExternalProfileInput, /) -> ExternalProfile:
        """Bind the signed tenant to discovery, the verifying key and the callback."""
        doc = await self._discover()
        self._check_callback(
            callback.iss, required=doc.get("authorization_response_iss_parameter_supported") is True
        )
        body = URLSearchParams("")
        body.set("grant_type", "authorization_code")
        body.set("code", callback.code.expose())
        body.set("redirect_uri", callback.redirect_uri)
        body.set("client_id", self._client_id)
        body.set("client_secret", self._secret.expose())
        if callback.code_verifier is not None:
            body.set("code_verifier", callback.code_verifier.expose())
        result = await run_token_exchange(
            transport=self._transport.get(),
            provider=self.id,
            display_name=self.display_name,
            endpoint=_endpoint(doc, "token_endpoint"),
            body=body,
            required_field="id_token",
            http_error_hint="Check client credentials and redirect URI.",
            token_error_hint=lambda code: (
                "Microsoft rejected the code."
                if code == "invalid_grant"
                else "Check client credentials and the openid scope."
            ),
        )
        verified = await self._keys.verify(result.value.expose())
        claims = verified.claims
        tid = _guid(claims, "tid")
        issuer = _issuer(tid)
        assert_id_token_claims(
            provider=self.id,
            claims=claims,
            issuer=issuer,
            client_id=self._client_id,
            expected_nonce=callback.nonce,
            now=self._clock.now(),
            leeway_seconds=self._leeway,
        )
        if verified.key.get("issuer") not in (_TEMPLATE, issuer):
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                "The signing key is not published for the token issuer.",
            )
        if not self._allows(tid):
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                "The configured audience does not allow this directory.",
            )
        if callback.iss is not None and callback.iss != issuer:
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.INVALID_CALLBACK,
                "Callback and ID token issuers differ.",
            )
        assert_access_token_hash(self.id, claims, result.raw)
        oid = _guid(claims, "oid")
        return ExternalProfile(
            provider=self.id,
            subject=f"{tid}:{oid}".lower(),
            email=as_text(claims.get("email")) or None,
            email_verified=False,
            name=as_text(claims.get("name")) or None,
            given_name=as_text(claims.get("given_name")) or None,
            family_name=as_text(claims.get("family_name")) or None,
            raw=claims,
        )


def microsoft_provider(
    *,
    audience: str,
    client_id: str,
    client_secret: str | Secret,
    scopes: Sequence[str] = ("openid", "email", "profile"),
    clock_tolerance: timedelta = DEFAULT_ID_TOKEN_CLOCK_TOLERANCE,
    transport: HttpTransport | None = None,
    discovery_cache: DiscoveryCache | None = None,
    clock: Clock = SYSTEM_CLOCK,
) -> ExternalConnector:
    """Create a Microsoft connector for common, organizations or one directory GUID.

    The subject is the lowercase directory and object ID pair. Email is
    unverified even when the ID token carries a true xms_edov claim.
    UserInfo is never requested.

    Raises:
        ExternalAuthError: For an invalid audience or clock tolerance.

    """
    return _MicrosoftProvider(
        audience=audience,
        client_id=client_id,
        client_secret=client_secret,
        scopes=scopes,
        clock_tolerance=clock_tolerance,
        transport=transport,
        discovery_cache=discovery_cache,
        clock=clock,
    )
