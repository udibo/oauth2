"""The generic OpenID Connect connector: discovery, PKCE and nonce, claims merged with UserInfo."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import timedelta
from typing import Final, Literal

from udibo.oauth2._url import parse_url
from udibo.oauth2.basic_auth import encode_basic_auth
from udibo.oauth2.client._id_token import id_tokens_verified_by_caller
from udibo.oauth2.client.direct_client import DirectClient
from udibo.oauth2.client.discovery_cache import DiscoveryCache
from udibo.oauth2.client.storage import AuthRequestRecord, MemoryAuthRequestStorage
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.defaults import DEFAULT_ID_TOKEN_CLOCK_TOLERANCE
from udibo.oauth2.errors import ErrorCode, OAuth2Error
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external._id_token_keys import ProviderKeySet, assert_access_token_hash
from udibo.oauth2.identity.external._shared import (
    AzpPolicy,
    ClosingConnector,
    OwnedTransport,
    SentCredentials,
    as_text,
    assert_authorization_response_issuer,
    assert_client_auth_method,
    assert_id_token_claims,
    authorization_params,
    bearer_get,
    describe_error,
    id_token_clock_tolerance,
    is_provider_url,
    json_object,
    parse_provider_json,
    send_to_provider,
    strip_trailing_slash,
    with_query,
)
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.identity.external.provider import (
    ExternalAuthorizationUrlInput,
    ExternalConnector,
    ExternalProfile,
    ExternalProfileInput,
)
from udibo.oauth2.models import AuthorizationServerMetadata
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import HttpLimits, HttpTransport, RequestRefusedError

__all__ = ["oidc_provider"]

_CONFIGURATION: Final = ExternalAuthErrorCode.CONFIGURATION


def _assert_secure(provider: str, url_text: str) -> None:
    url = parse_url(url_text)
    if url is None:
        raise ExternalAuthError(
            provider, _CONFIGURATION, f'issuer "{url_text}" is not a valid absolute URL.'
        )
    if not is_provider_url(url_text):
        raise ExternalAuthError(
            provider,
            _CONFIGURATION,
            f'issuer "{url_text}" must use https, without user information or a fragment — '
            "this connector trusts the id_token because it arrives directly from the token "
            "endpoint over TLS, so a non-TLS issuer removes that guarantee. Only localhost, "
            "127.0.0.1 and [::1] may use http, for development.",
        )


class _SecureTransport:
    """Sends only to https (or loopback http) URLs and refuses every redirect."""

    __slots__ = ("_inner", "_provider")

    def __init__(self, inner: OwnedTransport, provider: str) -> None:
        self._inner = inner
        self._provider = provider

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        _assert_secure(self._provider, request.url)
        response = await self._inner.get().send(request, limits)
        if 300 <= response.status < 400:
            raise RequestRefusedError(
                f"the provider answered with a redirect (HTTP {response.status}), which this "
                "connector refuses to follow"
            )
        return response


def _token_exchange_hint(error: BaseException) -> str:
    code = error.code if isinstance(error, OAuth2Error) else None
    if code == ErrorCode.INVALID_CLIENT:
        return (
            "The provider rejected the client credentials — check client_id and client_secret "
            "against the provider's app registration."
        )
    if code == ErrorCode.INVALID_GRANT:
        return (
            "The provider rejected the code — most often the redirect_uri does not exactly match "
            "the URI registered with the provider, or the code expired or was already used."
        )
    return (
        "Check the provider's app registration (client credentials and redirect URI) if this "
        "persists."
    )


# The id_token's verified protocol claims stay authoritative over UserInfo.
_ID_TOKEN_CLAIMS: Final = frozenset(
    {
        "iss",
        "aud",
        "azp",
        "exp",
        "iat",
        "nbf",
        "nonce",
        "sub",
        "at_hash",
        "auth_time",
        "acr",
        "amr",
        "sid",
        "events",
        "c_hash",
        "s_hash",
        "jti",
        "cnf",
        "sub_jwk",
    }
)
# Member names UserInfo may not add to the profile's raw claims.
_PROTOTYPE_KEYS: Final = frozenset({"__proto__", "constructor", "prototype"})


def _merge_user_info(
    claims: dict[str, object], user_info: dict[str, object] | None
) -> dict[str, object]:
    """Merge UserInfo over the id_token's claims, ``email`` and ``email_verified`` as a pair."""
    if user_info is None:
        return claims
    merged = {
        **claims,
        **{
            key: value
            for key, value in user_info.items()
            if key not in _ID_TOKEN_CLAIMS
            and key not in _PROTOTYPE_KEYS
            and key not in ("email", "email_verified")
        },
    }
    email = user_info.get("email")
    if isinstance(email, str) and email:
        if "email_verified" in user_info:
            merged["email_verified"] = user_info["email_verified"]
        elif email != claims.get("email"):
            merged.pop("email_verified", None)
        merged["email"] = email
    return merged


def _profile_from_claims(provider: str, claims: dict[str, object]) -> ExternalProfile:
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.PROVIDER_ERROR,
            'id_token is missing the required "sub" claim.',
        )
    return ExternalProfile(
        provider=provider,
        subject=subject,
        email=as_text(claims.get("email")),
        email_verified=claims.get("email_verified") is True,
        name=as_text(claims.get("name")),
        given_name=as_text(claims.get("given_name")),
        family_name=as_text(claims.get("family_name")),
        picture=as_text(claims.get("picture")),
        raw=claims,
    )


class _OidcProvider(ClosingConnector):
    __slots__ = (
        "_azp",
        "_client",
        "_client_id",
        "_client_secret",
        "_clock",
        "_issuer",
        "_keys",
        "_leeway",
        "_sender",
        "_transport",
        "default_scopes",
        "display_name",
        "id",
    )

    @property
    def uses_pkce(self) -> bool:
        """Whether the flow sends a PKCE challenge."""
        return True

    @property
    def uses_nonce(self) -> bool:
        """Whether the flow sends a nonce."""
        return True

    def __init__(
        self,
        *,
        id: str,  # noqa: A002 - the connector's public attribute
        display_name: str,
        issuer: str,
        client_id: str,
        client_secret: str | Secret | None,
        token_endpoint_auth_method: Literal["client_secret_basic", "client_secret_post"] | None,
        scopes: Sequence[str],
        azp: AzpPolicy,
        clock_tolerance: timedelta,
        transport: HttpTransport | None,
        discovery_cache: DiscoveryCache | None,
        clock: Clock,
    ) -> None:
        _assert_secure(id, issuer)
        self._leeway = id_token_clock_tolerance(id, clock_tolerance)
        self.id = id
        self.display_name = display_name
        self.default_scopes = tuple(scopes)
        self._issuer = issuer
        self._client_id = client_id
        self._client_secret = Secret.of(client_secret) if client_secret else None
        if token_endpoint_auth_method is not None:
            assert_client_auth_method(
                id, token_endpoint_auth_method, has_secret=self._client_secret is not None
            )
        try:
            self._azp = AzpPolicy(azp)
        except ValueError:
            raise ExternalAuthError(
                id,
                ExternalAuthErrorCode.CONFIGURATION,
                f"azp must be an AzpPolicy (conditional or ignore), not {azp!r}.",
            ) from None
        self._clock = clock
        self._transport = OwnedTransport(transport)
        self._sender = _SecureTransport(self._transport, id)
        with id_tokens_verified_by_caller():
            self._client = DirectClient(
                client_id=client_id,
                client_secret=client_secret,
                token_endpoint_auth_method=token_endpoint_auth_method,
                issuer=issuer,
                transport=self._sender,
                discovery_cache=discovery_cache,
                clock=clock,
            )
        self._keys = ProviderKeySet(
            provider=id,
            label=f'issuer "{issuer}"',
            jwks_uri=self._jwks_uri,
            transport=lambda: self._sender,
            clock=clock,
        )

    async def _jwks_uri(self) -> str:
        meta = await self._discover()
        jwks_uri = meta.get("jwks_uri")
        if not isinstance(jwks_uri, str):
            raise ExternalAuthError(
                self.id,
                _CONFIGURATION,
                f'issuer "{self._issuer}" metadata does not advertise a jwks_uri, so its '
                "id_token signatures cannot be verified.",
            )
        return jwks_uri

    async def _discover(self) -> AuthorizationServerMetadata:
        try:
            meta = await self._client.discover()
        except Exception as error:
            raise ExternalAuthError(
                self.id,
                _CONFIGURATION,
                f'OIDC discovery failed for issuer "{self._issuer}" ({describe_error(error)}). '
                "Check that the issuer URL is correct and serves "
                f'"{strip_trailing_slash(self._issuer)}/.well-known/openid-configuration".',
            ) from error
        if strip_trailing_slash(meta["issuer"]) != strip_trailing_slash(self._issuer):
            raise ExternalAuthError(
                self.id,
                _CONFIGURATION,
                f'discovery document "issuer" is "{meta["issuer"]}" but the configured issuer '
                f'is "{self._issuer}" — OpenID Connect Discovery §4.3 / RFC 8414 §3.3 require '
                "them to be identical. The configured issuer likely points at a proxy or the "
                "wrong tenant.",
            )
        for key in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
            endpoint = meta.get(key)
            if isinstance(endpoint, str):
                _assert_secure(self.id, endpoint)
        return meta

    async def build_authorization_url(self, request: ExternalAuthorizationUrlInput, /) -> str:
        """Return the discovered authorization endpoint with this attempt's parameters."""
        meta = await self._discover()
        endpoint = meta.get("authorization_endpoint")
        if not endpoint:
            raise ExternalAuthError(
                self.id,
                _CONFIGURATION,
                f'issuer "{self._issuer}" metadata does not advertise an authorization_endpoint '
                "— it cannot drive a browser sign-in.",
            )
        return with_query(
            endpoint,
            authorization_params(
                request, client_id=self._client_id, scope=" ".join(request.scopes)
            ),
        )

    async def _exchange(self, callback: ExternalProfileInput) -> dict[str, object]:
        key = str(uuid.uuid4())
        storage = MemoryAuthRequestStorage(clock=self._clock)
        await storage.set(
            key,
            AuthRequestRecord(
                code_verifier=callback.code_verifier or Secret(""), created_at=self._clock.now()
            ),
        )
        try:
            result = await self._client.exchange_authorization_code(
                callback.code.expose(),
                key,
                redirect_uri=callback.redirect_uri,
                auth_request_storage=storage,
            )
        except Exception as error:
            described = describe_error(error, self._sent_credentials(callback))
            failure = ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                f"token exchange failed ({described}). {_token_exchange_hint(error)}",
            )
            if described == describe_error(error):
                raise failure from error
        else:
            return dict(result.raw)
        # Raised outside the handler: the caught error quotes the provider's answer as it came.
        raise failure

    def _sent_credentials(self, callback: ExternalProfileInput) -> SentCredentials:
        secret = self._client_secret
        verifier = callback.code_verifier
        return SentCredentials(
            callback.code.expose(),
            verifier.expose() if verifier is not None else None,
            authorization=None
            if secret is None
            else encode_basic_auth(self._client_id, secret.expose()),
        )

    async def _id_token_claims(
        self, response: dict[str, object], issuer: str, nonce: str | None
    ) -> dict[str, object]:
        id_token = response.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                'token response contained no id_token. Ensure the "openid" scope is requested '
                f'and that issuer "{self._issuer}" is an OpenID Connect provider (for plain '
                "OAuth2 providers, use oauth2_provider or implement ExternalProvider).",
            )
        claims = (await self._keys.verify(id_token)).claims
        assert_id_token_claims(
            provider=self.id,
            claims=claims,
            issuer=issuer,
            client_id=self._client_id,
            expected_nonce=nonce,
            azp=self._azp,
            now=self._clock.now(),
            leeway_seconds=self._leeway,
        )
        assert_access_token_hash(self.id, claims, response)
        return claims

    async def _user_info(
        self, meta: AuthorizationServerMetadata, access_token: object, subject: object
    ) -> dict[str, object] | None:
        endpoint = meta.get("userinfo_endpoint")
        if not endpoint or not isinstance(access_token, str):
            return None
        try:
            response = await send_to_provider(
                self._sender,
                bearer_get(
                    endpoint,
                    access_token,
                    accept="application/json",
                    provider=self.id,
                    source="the UserInfo endpoint",
                ),
                provider=self.id,
                source="the UserInfo endpoint",
            )
            if not response.ok:
                return None
            info = json_object(
                parse_provider_json(response, provider=self.id, source="the UserInfo endpoint")
            )
        except ExternalAuthError:
            return None
        if info is None:
            return None
        if info.get("sub", ABSENT) != subject:
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                "the UserInfo response's \"sub\" does not match the id_token's — the provider "
                "described another user (OpenID Connect Core §5.3.2).",
            )
        return info

    async def fetch_profile(self, callback: ExternalProfileInput, /) -> ExternalProfile:
        """Check ``iss``, redeem the code, check the id_token and merge UserInfo."""
        meta = await self._discover()
        assert_authorization_response_issuer(
            provider=self.id,
            iss=callback.iss,
            issuer=meta["issuer"],
            required=meta.get("authorization_response_iss_parameter_supported") is True,
        )
        response = await self._exchange(callback)
        claims = await self._id_token_claims(response, meta["issuer"], callback.nonce)
        user_info = await self._user_info(meta, response.get("access_token"), claims.get("sub"))
        return _profile_from_claims(self.id, _merge_user_info(claims, user_info))


def oidc_provider(
    *,
    issuer: str,
    client_id: str,
    client_secret: str | Secret | None = None,
    token_endpoint_auth_method: Literal["client_secret_basic", "client_secret_post"] | None = None,
    id: str = "oidc",  # noqa: A002 - the TypeScript option name
    display_name: str = "OpenID Connect",
    scopes: Sequence[str] = ("openid", "email", "profile"),
    azp: AzpPolicy = AzpPolicy.CONDITIONAL,
    clock_tolerance: timedelta = DEFAULT_ID_TOKEN_CLOCK_TOLERANCE,
    transport: HttpTransport | None = None,
    discovery_cache: DiscoveryCache | None = None,
    clock: Clock = SYSTEM_CLOCK,
) -> ExternalConnector:
    """Create a connector for any OpenID Connect provider.

    Endpoints come from discovery (``/.well-known/oauth-authorization-server``,
    then ``/.well-known/openid-configuration``), and the exchange runs through
    :class:`~udibo.oauth2.client.DirectClient` with PKCE always on. The profile
    is the id_token's claims merged with the UserInfo response when the
    provider has a ``userinfo_endpoint``. UserInfo values win, except over the
    id_token's protocol claims (``iss``, ``sub``, ``aud``, ``nonce``, the
    times, the hashes, ``jti``, ``cnf`` and the rest of ``external-userinfo-merge``
    in ``spec/identity.yaml``); members named ``__proto__``, ``constructor``
    or ``prototype`` are dropped. ``email`` and ``email_verified`` come from
    one source as a pair: a different address from UserInfo is verified only
    when UserInfo says ``email_verified: true``; when UserInfo repeats the
    id_token's address, its own ``email_verified`` wins if it has one and the
    id_token's flag stands otherwise; a missing or empty UserInfo address
    leaves the id_token's pair. A UserInfo
    response for another ``sub`` (OpenID Connect Core 1.0 section 5.3.2)
    refuses the sign-in; an unreachable or failing UserInfo endpoint leaves
    the id_token claims alone.

    Before the code is redeemed, a callback ``iss`` (RFC 9207) other than the
    discovered issuer is refused, and so is a missing one when the provider
    advertises ``authorization_response_iss_parameter_supported``.

    The id_token's signature is verified against the provider's JWKS (the
    discovered ``jwks_uri``, cached for an hour; an unknown ``kid`` refetches
    it at most once every 30 seconds). Only ES256 and RS256 are accepted, an
    unsecured token is refused, and a JWKS that cannot be fetched refuses the
    sign-in. Then ``iss``, ``aud``, ``azp`` (unless ``azp`` is ``IGNORE``),
    ``exp``, ``nbf``, ``iat`` and ``nonce`` are checked (OpenID Connect Core
    1.0 section 3.1.3.7) with ``clock_tolerance`` on the times, and
    ``at_hash``, when present, must match the access token (section 3.1.3.8).
    ``acr`` and ``auth_time`` are not checked.

    The connector holds an HTTP transport: close it with ``aclose()`` or use
    it as an async context manager when ``transport`` is not given.

    Args:
        issuer: The issuer URL; https, or http for ``localhost``,
            ``127.0.0.1`` or ``[::1]`` only, as every discovered endpoint must be.
        client_id: The client id registered with the provider.
        client_secret: The secret of a confidential client; omit for a public
            client.
        token_endpoint_auth_method: How ``client_secret`` reaches the token
            endpoint: ``client_secret_basic`` (HTTP Basic, the default) or
            ``client_secret_post``, for a provider that refuses HTTP Basic;
            needs ``client_secret``.
        id: The provider id in profiles and error messages.
        display_name: The name for buttons and logs.
        scopes: The scopes requested by default.
        azp: How the id_token's ``azp`` is checked; see :class:`AzpPolicy`.
        clock_tolerance: The leeway on the id_token's ``exp``, ``nbf`` and
            ``iat``; 120 seconds by default.
        transport: Sends the connector's requests; a default one when ``None``.
        discovery_cache: Shares the discovery document with other connectors
            given the same cache (a
            :class:`~udibo.oauth2.client.MemoryDiscoveryCache`); supply one
            when the connector is rebuilt per request.
        clock: The time source for id_token expiry and the discovery cache.

    Raises:
        ExternalAuthError: ``CONFIGURATION`` when ``issuer`` is not an
            absolute https URL, ``clock_tolerance`` is negative, or
            ``token_endpoint_auth_method`` is another value or is given
            without ``client_secret``.

    """
    return _OidcProvider(
        id=id,
        display_name=display_name,
        issuer=issuer,
        client_id=client_id,
        client_secret=client_secret,
        token_endpoint_auth_method=token_endpoint_auth_method,
        scopes=scopes,
        azp=azp,
        clock_tolerance=clock_tolerance,
        transport=transport,
        discovery_cache=discovery_cache,
        clock=clock,
    )
