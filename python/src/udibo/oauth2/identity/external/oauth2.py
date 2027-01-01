"""The generic plain OAuth 2.0 connector: fixed endpoints and a profile mapper.

For a provider that speaks OAuth 2.0 but publishes no OpenID Connect
discovery document and issues no id_token, where :func:`oidc_provider` does
not apply.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Literal

from ada_url import URLSearchParams

from udibo.oauth2._url import parse_url
from udibo.oauth2.basic_auth import encode_basic_auth
from udibo.oauth2.identity.external._shared import (
    ClosingConnector,
    OwnedTransport,
    SentCredentials,
    assert_authorization_response_issuer,
    assert_client_auth_method,
    authorization_params,
    bearer_get,
    error_body_suffix,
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
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import HttpTransport

__all__ = ["OAuth2ProfileMapper", "OAuth2ProfileMapping", "OAuth2TokenResult", "oauth2_provider"]


@dataclass(frozen=True, slots=True, kw_only=True)
class OAuth2TokenResult:
    """The token endpoint's answer, for a profile mapper.

    Attributes:
        access_token: The bearer access token.
        raw: The token endpoint's whole JSON object, for provider fields.

    """

    access_token: Secret
    raw: Mapping[str, object] = field(repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class OAuth2ProfileMapping:
    """The normalized fields an :data:`OAuth2ProfileMapper` returns.

    Attributes:
        subject: The provider's stable id for the user; required, non-empty.
        email_verified: ``True`` only when the provider positively asserted
            the email is verified.
        email: The user's email, when shared.
        name: The display name, when shared.
        given_name: The given name, when shared.
        family_name: The family name, when shared.
        picture: An avatar URL, when shared.

    """

    subject: str
    email_verified: bool = False
    email: str | None = None
    name: str | None = None
    given_name: str | None = None
    family_name: str | None = None
    picture: str | None = None


OAuth2ProfileMapper = Callable[[Mapping[str, object], OAuth2TokenResult], OAuth2ProfileMapping]
"""Map ``(profile, tokens)`` to the normalized fields.

``profile`` is the UserInfo JSON object, or the token response when the
connector has no UserInfo endpoint. Raise :class:`ExternalAuthError`
``PROVIDER_ERROR`` when a required field is missing.
"""


_RESERVED_AUTHORIZATION_PARAMS: Final = (
    "client_secret",
    "code_verifier",
    "access_token",
    "code_challenge",
    "code_challenge_method",
    "nonce",
)


def _check_configuration(
    provider: str,
    *,
    endpoints: Sequence[tuple[str, str | None]],
    authorization_endpoint: str,
    authorization_params: Mapping[str, str],
) -> None:
    for name, value in endpoints:
        if value is not None and not is_provider_url(value):
            raise ExternalAuthError(
                provider,
                ExternalAuthErrorCode.CONFIGURATION,
                f"{name} must be an https URL without user information or a fragment, so the "
                "client secret and tokens never travel in cleartext. Only localhost, 127.0.0.1 "
                "and [::1] may use http, for development.",
            )
    url = parse_url(authorization_endpoint)
    endpoint_query = URLSearchParams(url.search if url is not None else "")
    for name in _RESERVED_AUTHORIZATION_PARAMS:
        if endpoint_query.has(name) or name in authorization_params:
            raise ExternalAuthError(
                provider,
                ExternalAuthErrorCode.CONFIGURATION,
                f'authorization parameters must not set "{name}": it is a credential or a '
                "binding the connector owns.",
            )


def _token_error_hint(error: str | None) -> str:
    if error in ("invalid_client", "unauthorized_client"):
        return (
            "The provider rejected the client credentials — check client_id and client_secret "
            "against the app registration."
        )
    if error == "invalid_grant":
        return (
            "The provider rejected the code — it expired, was already used, or the redirect URI "
            "does not match the registered one. Ask the user to start again."
        )
    if error == "invalid_scope":
        return (
            "The provider rejected the requested scopes — check the connector's scopes against "
            "what the app registration allows."
        )
    return "The code may have expired or already been used — ask the user to start again."


class _OAuth2Provider(ClosingConnector):
    __slots__ = (
        "_authorization_endpoint",
        "_authorization_params",
        "_client_id",
        "_client_secret",
        "_client_secret_basic",
        "_iss_required",
        "_issuer",
        "_map_profile",
        "_scope_separator",
        "_token_endpoint",
        "_transport",
        "_user_info_endpoint",
        "default_scopes",
        "display_name",
        "id",
        "uses_pkce",
    )

    @property
    def uses_nonce(self) -> bool:
        """Whether the flow sends a nonce."""
        return False

    def __init__(
        self,
        *,
        id: str,  # noqa: A002 - the connector's public attribute
        display_name: str,
        authorization_endpoint: str,
        token_endpoint: str,
        user_info_endpoint: str | None,
        client_id: str,
        client_secret: str | Secret,
        token_endpoint_auth_method: Literal["client_secret_basic", "client_secret_post"],
        map_profile: OAuth2ProfileMapper,
        default_scopes: Sequence[str],
        scope_separator: str,
        uses_pkce: bool,
        authorization_params: Mapping[str, str],
        issuer: str | None,
        authorization_response_iss_parameter_supported: bool,
        transport: HttpTransport | None,
    ) -> None:
        _check_configuration(
            id,
            endpoints=(
                ("authorization_endpoint", authorization_endpoint),
                ("token_endpoint", token_endpoint),
                ("user_info_endpoint", user_info_endpoint),
                ("issuer", issuer),
            ),
            authorization_endpoint=authorization_endpoint,
            authorization_params=authorization_params,
        )
        if authorization_response_iss_parameter_supported and issuer is None:
            raise ExternalAuthError(
                id,
                ExternalAuthErrorCode.CONFIGURATION,
                "authorization_response_iss_parameter_supported needs an issuer to compare the "
                'callback\'s "iss" with — set the provider\'s issuer identifier as "issuer".',
            )
        assert_client_auth_method(id, token_endpoint_auth_method, has_secret=True)
        self.id = id
        self.display_name = display_name
        self.default_scopes = tuple(default_scopes)
        self.uses_pkce = uses_pkce is True
        self._authorization_endpoint = authorization_endpoint
        self._token_endpoint = token_endpoint
        self._user_info_endpoint = user_info_endpoint
        self._client_id = client_id
        self._client_secret = Secret.of(client_secret)
        self._client_secret_basic = token_endpoint_auth_method == "client_secret_basic"
        self._map_profile = map_profile
        self._scope_separator = scope_separator
        self._authorization_params = dict(authorization_params)
        self._issuer = issuer
        self._iss_required = authorization_response_iss_parameter_supported is True
        self._transport = OwnedTransport(transport)

    async def build_authorization_url(self, request: ExternalAuthorizationUrlInput, /) -> str:
        """Return the authorization endpoint with the fixed and per-attempt parameters."""
        params = list(self._authorization_params.items())
        params += authorization_params(
            request,
            client_id=self._client_id,
            scope=self._scope_separator.join(request.scopes),
        )
        return with_query(self._authorization_endpoint, params)

    async def _exchange(self, callback: ExternalProfileInput) -> OAuth2TokenResult:
        body = URLSearchParams("")
        body.set("grant_type", "authorization_code")
        body.set("code", callback.code.expose())
        body.set("redirect_uri", callback.redirect_uri)
        authorization = None
        if self._client_secret_basic:
            authorization = encode_basic_auth(self._client_id, self._client_secret.expose())
        else:
            body.set("client_id", self._client_id)
            body.set("client_secret", self._client_secret.expose())
        if callback.code_verifier:
            body.set("code_verifier", callback.code_verifier.expose())
        result = await run_token_exchange(
            transport=self._transport.get(),
            provider=self.id,
            display_name=self.display_name,
            endpoint=self._token_endpoint,
            body=body,
            authorization=authorization,
            required_field="access_token",
            http_error_hint=(
                "Check that client_id/client_secret and the redirect URI match the "
                f"{self.display_name} app registration, then try again."
            ),
            token_error_hint=_token_error_hint,
        )
        return OAuth2TokenResult(access_token=result.value, raw=result.raw)

    async def _user_info(self, endpoint: str, access_token: Secret) -> dict[str, object]:
        source = f"the {self.display_name} profile endpoint"
        sent = SentCredentials(access_token.expose(), self._client_secret.expose())
        response = await send_to_provider(
            self._transport.get(),
            bearer_get(
                endpoint,
                access_token.expose(),
                accept="application/json",
                provider=self.id,
                source=source,
            ),
            provider=self.id,
            source=source,
            sent=sent,
        )
        if not response.ok:
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                f"profile endpoint responded with HTTP {response.status}"
                f"{error_body_suffix(response, sent)}. The access token was issued but lacks "
                "profile access — ensure the identity scope is requested.",
            )
        profile = json_object(parse_provider_json(response, provider=self.id, source=source))
        if profile is None:
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                f"{source} returned JSON that is not an object.",
            )
        return profile

    async def fetch_profile(self, callback: ExternalProfileInput, /) -> ExternalProfile:
        """Check ``iss`` when configured, redeem the code and map the profile."""
        if self._issuer is not None:
            assert_authorization_response_issuer(
                provider=self.id,
                iss=callback.iss,
                issuer=self._issuer,
                required=self._iss_required,
            )
        elif callback.iss is not None:
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.INVALID_CALLBACK,
                'the callback carries an "iss" (RFC 9207) but no issuer is configured to check '
                'it against — set the provider\'s issuer identifier as "issuer".',
            )
        tokens = await self._exchange(callback)
        profile = (
            await self._user_info(self._user_info_endpoint, tokens.access_token)
            if self._user_info_endpoint
            else dict(tokens.raw)
        )
        mapped = self._map_profile(profile, tokens)
        subject = mapped.subject
        if not isinstance(subject, str) or not subject:  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                f"the {self.display_name} profile is missing a stable subject id.",
            )
        return ExternalProfile(
            provider=self.id,
            subject=subject,
            email=mapped.email,
            email_verified=mapped.email_verified is True,
            name=mapped.name,
            given_name=mapped.given_name,
            family_name=mapped.family_name,
            picture=mapped.picture,
            # Without a UserInfo endpoint the profile is the token
            # response, which holds the access token: keep it off raw.
            raw=profile if self._user_info_endpoint else {},
        )


def oauth2_provider(
    *,
    id: str,  # noqa: A002 - the TypeScript option name
    display_name: str,
    authorization_endpoint: str,
    token_endpoint: str,
    client_id: str,
    client_secret: str | Secret,
    map_profile: OAuth2ProfileMapper,
    default_scopes: Sequence[str],
    token_endpoint_auth_method: Literal[
        "client_secret_basic", "client_secret_post"
    ] = "client_secret_post",  # noqa: S107 - a method name, not a secret
    user_info_endpoint: str | None = None,
    scopes: Sequence[str] | None = None,
    scope_separator: str = " ",
    uses_pkce: bool = False,
    authorization_params: Mapping[str, str] | None = None,
    issuer: str | None = None,
    authorization_response_iss_parameter_supported: bool = False,
    transport: HttpTransport | None = None,
) -> ExternalConnector:
    """Create a connector for a plain OAuth 2.0 provider from its endpoints and a profile mapper.

    The exchange posts ``authorization_code`` to ``token_endpoint`` with the
    client credentials in the body unless ``token_endpoint_auth_method``
    says otherwise. The profile is
    read from ``user_info_endpoint`` with the bearer token when set, else
    taken from the token response, and handed to ``map_profile``. With
    ``issuer`` set, the callback's ``iss`` (RFC 9207) is checked before the
    exchange; without it, a callback carrying ``iss`` is refused. Without
    ``user_info_endpoint`` the profile's ``raw`` is empty, so the token
    response never reaches it. Close the connector with ``aclose()`` when ``transport`` is not
    given.

    Args:
        id: The provider id in profiles and error messages.
        display_name: The name for buttons and logs, such as ``"Discord"``.
        authorization_endpoint: Where the browser is sent.
        token_endpoint: Where the code is redeemed.
        client_id: The client id registered with the provider.
        client_secret: The matching secret, sent as
            ``token_endpoint_auth_method`` says.
        map_profile: Turns the raw profile into normalized fields.
        default_scopes: The scopes requested when the caller passes none.
        token_endpoint_auth_method: ``client_secret_post`` (the default)
            sends the client credentials in the body; ``client_secret_basic``
            sends them in an HTTP Basic header alone, for a provider that
            reads them only there.
        user_info_endpoint: The profile endpoint, read with the bearer token;
            omit when the token response carries the profile.
        scopes: Replaces ``default_scopes`` when given.
        scope_separator: Joins scopes in the authorization URL.
        uses_pkce: Whether to send an S256 PKCE challenge.
        authorization_params: Fixed extra query parameters (an
            ``audience``, a tenant hint). The protocol parameters are written
            after them, so a key here cannot replace ``state`` or drop PKCE.
        issuer: The provider's issuer identifier, for the RFC 9207 check.
        authorization_response_iss_parameter_supported: Refuse a callback
            without ``iss``; needs ``issuer``.
        transport: Sends the connector's requests; a default one when ``None``.

    Raises:
        ExternalAuthError: ``CONFIGURATION`` when an endpoint or ``issuer``
            is not an https URL (plain http only on ``localhost``,
            ``127.0.0.1`` or ``[::1]``) or carries user information or a
            fragment, when ``authorization_params`` or the authorization
            endpoint's query sets ``client_secret``, ``code_verifier``,
            ``access_token``, ``code_challenge``, ``code_challenge_method``
            or ``nonce``, when ``token_endpoint_auth_method`` is another
            value, or when
            ``authorization_response_iss_parameter_supported`` is set without
            ``issuer``.

    """
    return _OAuth2Provider(
        id=id,
        display_name=display_name,
        authorization_endpoint=authorization_endpoint,
        token_endpoint=token_endpoint,
        user_info_endpoint=user_info_endpoint,
        client_id=client_id,
        client_secret=client_secret,
        token_endpoint_auth_method=token_endpoint_auth_method,
        map_profile=map_profile,
        default_scopes=default_scopes if scopes is None else scopes,
        scope_separator=scope_separator,
        uses_pkce=uses_pkce,
        authorization_params=authorization_params or {},
        issuer=issuer,
        authorization_response_iss_parameter_supported=authorization_response_iss_parameter_supported,
        transport=transport,
    )
