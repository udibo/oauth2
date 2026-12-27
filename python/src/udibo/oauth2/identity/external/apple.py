"""The Sign in with Apple connector: form_post callback, client-secret JWT, verified id_token."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import Final

from ada_url import URLSearchParams

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.defaults import DEFAULT_ID_TOKEN_CLOCK_TOLERANCE
from udibo.oauth2.identity.external._id_token_keys import ProviderKeySet
from udibo.oauth2.identity.external._shared import (
    ClosingConnector,
    OwnedTransport,
    assert_authorization_response_issuer,
    assert_id_token_claims,
    id_token_clock_tolerance,
    with_query,
)
from udibo.oauth2.identity.external._token_exchange import run_token_exchange
from udibo.oauth2.identity.external.apple_client_secret import (
    DEFAULT_APPLE_CLIENT_SECRET_TTL,
    AppleClientSecretFactory,
    create_apple_client_secret_factory,
)
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.identity.external.provider import (
    ExternalAuthorizationUrlInput,
    ExternalConnector,
    ExternalProfile,
    ExternalProfileInput,
)
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import HttpTransport

__all__ = ["apple_provider"]

_ISSUER: Final = "https://appleid.apple.com"
_AUTHORIZE_URL: Final = "https://appleid.apple.com/auth/authorize"
_TOKEN_URL: Final = "https://appleid.apple.com/auth/token"
_JWKS_URL: Final = "https://appleid.apple.com/auth/keys"
_SIGNATURE_NOT_VERIFIED: Final = (
    "Apple id_token signature did not verify against Apple's JWKS — the token is forged, "
    "corrupted, or signed by an unpublished key."
)
_PROVIDER_ERROR: Final = ExternalAuthErrorCode.PROVIDER_ERROR


def _token_error_hint(error: str | None) -> str:
    if error is None:
        return 'Ensure the sign-in requested the "openid" flow scopes.'
    if error == "invalid_client":
        return (
            "The client-secret JWT is wrong — check the team id, key id, and Services ID "
            "(client id)."
        )
    if error == "invalid_grant":
        return (
            "Apple rejected the code — it expired, was already used, or the redirect URI does "
            "not match the Services ID configuration. Ask the user to start again."
        )
    return "See Apple's \"Generate and validate tokens\" documentation for the error's meaning."


async def _jwks_uri() -> str:
    return _JWKS_URL


def _profile(claims: dict[str, object]) -> ExternalProfile:
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise ExternalAuthError(
            "apple", _PROVIDER_ERROR, 'Apple id_token is missing the required "sub" claim.'
        )
    email = claims.get("email")
    verified = claims.get("email_verified")
    return ExternalProfile(
        provider="apple",
        subject=subject,
        email=email if isinstance(email, str) else None,
        email_verified=verified is True or verified == "true",
        raw=claims,
    )


class _AppleProvider(ClosingConnector):
    __slots__ = (
        "_client_id",
        "_client_secret",
        "_clock",
        "_keys",
        "_leeway",
        "_transport",
        "default_scopes",
    )

    @property
    def id(self) -> str:
        """The provider id."""
        return "apple"

    @property
    def display_name(self) -> str:
        """The provider's display name."""
        return "Apple"

    @property
    def uses_pkce(self) -> bool:
        """Whether the flow sends a PKCE challenge."""
        return False

    @property
    def uses_nonce(self) -> bool:
        """Whether the flow sends a nonce."""
        return True

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: AppleClientSecretFactory,
        scopes: Sequence[str],
        clock_tolerance: timedelta,
        transport: HttpTransport | None,
        clock: Clock,
    ) -> None:
        self._leeway = id_token_clock_tolerance("apple", clock_tolerance)
        self.default_scopes = tuple(scopes)
        self._client_id = client_id
        self._client_secret = client_secret
        self._clock = clock
        self._transport = OwnedTransport(transport)
        self._keys = ProviderKeySet(
            provider="apple",
            label="Apple",
            jwks_uri=_jwks_uri,
            transport=self._transport.get,
            clock=clock,
            algorithms=("RS256",),
            require_kid=True,
        )

    async def build_authorization_url(self, request: ExternalAuthorizationUrlInput, /) -> str:
        """Return Apple's authorization URL; ``response_mode=form_post`` when scopes are asked."""
        params = [
            ("response_type", "code"),
            ("client_id", self._client_id),
            ("redirect_uri", request.redirect_uri),
            ("scope", " ".join(request.scopes)),
            ("state", request.state),
        ]
        if request.nonce:
            params.append(("nonce", request.nonce))
        if request.scopes:
            params.append(("response_mode", "form_post"))
        return with_query(_AUTHORIZE_URL, params)

    async def _exchange(self, callback: ExternalProfileInput) -> Secret:
        secret = await self._client_secret()
        body = URLSearchParams("")
        body.set("grant_type", "authorization_code")
        body.set("code", callback.code.expose())
        body.set("redirect_uri", callback.redirect_uri)
        body.set("client_id", self._client_id)
        body.set("client_secret", secret)
        result = await run_token_exchange(
            transport=self._transport.get(),
            provider=self.id,
            display_name=self.display_name,
            endpoint=_TOKEN_URL,
            body=body,
            required_field="id_token",
            http_error_hint=(
                'An "invalid_client" here means the client-secret JWT is wrong — check the team '
                "id, key id, and Services ID (client id)."
            ),
            token_error_hint=_token_error_hint,
        )
        return result.value

    async def _verify(self, id_token: str, nonce: str | None) -> dict[str, object]:
        claims = (await self._keys.verify(id_token)).claims
        assert_id_token_claims(
            provider=self.id,
            claims=claims,
            issuer=_ISSUER,
            client_id=self._client_id,
            expected_nonce=nonce,
            now=self._clock.now(),
            leeway_seconds=self._leeway,
        )
        return claims

    async def fetch_profile(self, callback: ExternalProfileInput, /) -> ExternalProfile:
        """Check ``iss``, redeem the code, verify the id_token's signature and claims."""
        assert_authorization_response_issuer(
            provider=self.id, iss=callback.iss, issuer=_ISSUER, required=False
        )
        id_token = await self._exchange(callback)
        return _profile(await self._verify(id_token.expose(), callback.nonce))


def apple_provider(
    *,
    client_id: str,
    team_id: str,
    key_id: str,
    private_key: str | Secret,
    scopes: Sequence[str] = ("name", "email"),
    expires_in: timedelta = DEFAULT_APPLE_CLIENT_SECRET_TTL,
    client_secret: AppleClientSecretFactory | None = None,
    clock_tolerance: timedelta = DEFAULT_ID_TOKEN_CLOCK_TOLERANCE,
    transport: HttpTransport | None = None,
    clock: Clock = SYSTEM_CLOCK,
) -> ExternalConnector:
    """Create a Sign in with Apple connector with id ``"apple"``.

    The authorization URL asks for ``response_mode=form_post`` whenever a
    scope is requested (Apple requires it for ``name`` and ``email``), so the
    callback is a POST: pass its form body to :meth:`ExternalAuthFlow.finish`.
    The code is redeemed with the client-secret JWT from
    ``client_secret`` (by default cached and re-signed an hour before it
    expires), and the id_token's RS256 signature is verified against Apple's
    published keys before its ``iss``, ``aud``, ``azp``, ``exp`` and ``nonce``
    are checked. A callback ``iss`` (RFC 9207) other than
    ``https://appleid.apple.com`` is refused; Apple does not advertise the
    parameter, so a callback without one is accepted. ``email_verified`` is
    ``True`` when Apple's claim is ``true`` or ``"true"``; private-relay
    addresses come back as they are, and ``is_private_email`` stays on
    :attr:`ExternalProfile.raw`.

    Args:
        client_id: The Services ID configured for Sign in with Apple on the web.
        team_id: The Apple Team ID the client secret is signed for.
        key_id: The Key ID of the ``.p8`` key.
        private_key: The ``.p8`` key's PKCS#8 PEM.
        scopes: The scopes requested by default.
        expires_in: The client secret's lifetime; see
            :func:`generate_apple_client_secret`.
        clock_tolerance: The leeway on the id_token's ``exp``, ``nbf`` and
            ``iat``; 120 seconds by default.
        client_secret: Replaces the client-secret source (``team_id``,
            ``key_id`` and ``private_key`` are then unused), such as a stub in
            tests or a key held elsewhere; the key material is then unused.
        transport: Sends the connector's requests; a default one when ``None``.
        clock: The time source for the client secret, the key-set cache and
            id_token expiry.

    """
    factory = client_secret or create_apple_client_secret_factory(
        team_id=team_id,
        key_id=key_id,
        client_id=client_id,
        private_key=private_key,
        expires_in=expires_in,
        clock=clock,
    )
    return _AppleProvider(
        client_id=client_id,
        client_secret=factory,
        scopes=scopes,
        clock_tolerance=clock_tolerance,
        transport=transport,
        clock=clock,
    )
