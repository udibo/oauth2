"""The model types the library reads: clients, users, tokens, codes and device authorizations.

Models are frozen, slotted dataclasses. :class:`Client` and :class:`User`
hold only the fields the library reads; an application subclasses them with
its own fields (keyword-only, like the base)::

    from dataclasses import dataclass
    from udibo import oauth2

    @dataclass(frozen=True, slots=True, kw_only=True)
    class AppUser(oauth2.User):
        email: str

Every time is a timezone-aware :class:`~datetime.datetime`. Wire objects
(token responses, introspection responses, metadata) are typed dicts, since
they are JSON objects that may carry extension members.
"""

from __future__ import annotations

import enum
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Generic, Literal, NotRequired, Required, TypedDict, cast

from typing_extensions import TypeVar

from udibo.oauth2._crypto.jose import SigningAlgorithm
from udibo.oauth2._duration import check_duration
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret

__all__ = [
    "AccessTokenFormat",
    "ActorClaim",
    "AuthenticationContext",
    "AuthenticationRequest",
    "AuthorizationCode",
    "AuthorizationServerMetadata",
    "AuthorizeParameters",
    "Client",
    "ClientCredentials",
    "ClientT",
    "DeviceAuthorization",
    "DeviceAuthorizationResponse",
    "IntrospectionResponse",
    "RefreshToken",
    "Token",
    "TokenConfirmation",
    "TokenResponse",
    "User",
    "UserT",
]


class AccessTokenFormat(enum.StrEnum):
    """How a client's access tokens are issued: signed JWTs or opaque strings."""

    JWT = "jwt"
    OPAQUE = "opaque"


def _strings(name: str, value: object) -> tuple[str, ...]:
    if isinstance(value, str | bytes) or not isinstance(value, Iterable):
        raise TypeError(f"Client.{name} must be a tuple of strings, not {type(value).__name__}")
    items = tuple(cast("Iterable[object]", value))
    for item in items:
        if not isinstance(item, str):
            raise TypeError(f"Client.{name} must hold only strings")
    return cast("tuple[str, ...]", items)


@dataclass(frozen=True, slots=True, kw_only=True)
class Client:
    """An OAuth 2.0 client: the fields the library reads.

    Subclass it with the application's own fields (name, secret hash,
    confidentiality, lifetimes).

    Attributes:
        id: The unique client identifier.
        grants: The grant types the client may use. A request for any other
            grant type is refused; an empty tuple allows none.
        redirect_uris: The redirect URIs the authorization code flow accepts,
            matched by :func:`udibo.oauth2.server.match_redirect_uri`
            (literals, loopback ports and registrable-domain patterns). An
            authorization request may omit ``redirect_uri`` only when this
            holds exactly one literal. Empty authorizes none.
        post_logout_redirect_uris: Where RP-initiated logout may send the
            browser, by exact string match only.
        dpop_bound_access_tokens: Whether every token request must carry a
            DPoP proof, so the client never receives a bearer token.
        id_token_signed_response_alg: The algorithm the client's ID tokens
            are signed with; ``None`` uses the provider's default key.
        access_token_signed_response_alg: The algorithm the client's JWT
            access tokens are signed with; ``None`` uses the default key.
        access_token_format: Whether the JWT token generator issues signed
            ``at+jwt`` access tokens or opaque ones.

    """

    id: str
    grants: tuple[GrantType | str, ...] = ()
    redirect_uris: tuple[str, ...] = ()
    post_logout_redirect_uris: tuple[str, ...] = ()
    dpop_bound_access_tokens: bool = False
    id_token_signed_response_alg: SigningAlgorithm | None = None
    access_token_signed_response_alg: SigningAlgorithm | None = None
    access_token_format: AccessTokenFormat = AccessTokenFormat.JWT

    def __post_init__(self) -> None:
        # A bare string would make every membership test a substring test.
        for name in ("grants", "redirect_uris", "post_logout_redirect_uris"):
            object.__setattr__(self, name, _strings(name, getattr(self, name)))


@dataclass(frozen=True, slots=True, kw_only=True)
class User:
    """The user a token is issued for: the fields the library reads.

    ``id`` is the ``sub`` every token, ID token and introspection response
    states, so it must be stable, unique, non-empty and never reassigned. A
    token without a user states its client's id as ``sub``, so a user id must
    never equal a client id. ``username`` is the login name introspection
    states as ``username``.
    """

    id: str
    """Stable, unique, non-empty user identifier, stated as the ``sub`` claim."""
    username: str | None = None
    """The login name introspection states as ``username``, when the user has one."""


ClientT = TypeVar("ClientT", bound=Client, default=Client)
"""The application's client type."""

UserT = TypeVar("UserT", bound=User, default=User)
"""The application's user type."""

# Frozen models only read their client and user, so a model of an
# application's subclasses is also a model of the bases.
_ClientT_co = TypeVar("_ClientT_co", bound=Client, covariant=True, default=Client)
_UserT_co = TypeVar("_UserT_co", bound=User, covariant=True, default=User)


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class ClientCredentials:
    """The client credentials a request presented."""

    client_id: str
    """Client identifier presented by the request."""
    client_secret: Secret | None = None
    """Client secret, present only for confidential clients."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthenticationContext:
    """When and how the user authenticated: the ``auth_time``, ``acr`` and ``amr`` claims.

    Immutable once issued: tokens inherit it from their code or refresh
    ancestor, and a store must persist and restore it as saved.
    """

    auth_time: int | None = None
    """Verified authentication time in Unix seconds, not token issuance time."""
    acr: str | None = None
    """Achieved authentication context, never the requested preference."""
    amr: tuple[str, ...] | None = None
    """Truthful authentication methods; omitted when the complete set is unknown."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ActorClaim:
    """The RFC 8693 ``act`` claim: who acts, and the actor it acted through.

    ``sub``, ``client_id`` and ``act`` are the whole claim; a store must
    return them as saved.
    """

    sub: str
    """The actor's subject: a user's subject, or a client id for a client."""
    client_id: str
    """The client the actor's credential was issued to."""
    act: ActorClaim | None = None
    """The actor this one acted through, when the subject token was delegated."""


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenConfirmation:
    """The RFC 7800 ``cnf`` claim of a DPoP-bound token: the proof key's RFC 7638 thumbprint."""

    jkt: str
    """The base64url SHA-256 JWK thumbprint of the proof key."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthenticationRequest:
    """What an authorization request asks of the user's authentication.

    The OIDC ``prompt``, ``max_age`` and ``acr_values``, and the resource and
    actor the request is for.
    """

    prompt: tuple[str, ...] = ()
    """Requested ``prompt`` values, each one the server supports; empty when absent."""
    max_age: int | None = None
    """Requested ``max_age`` in seconds, when present."""
    acr_values: tuple[str, ...] = ()
    """Requested ``acr_values`` in preference order; empty when absent."""
    resource: str | None = None
    """The syntactically valid ``resource`` (RFC 8707) the client asked for, exactly as spelled. It
    is not yet accepted by ``accepted_resource``, which runs after consent; do not record consent
    for it as granted until a code is actually issued. Set only when the authorization code grant
    enables ``resource_indicators`` and the request names a resource. Show it on the consent
    screen, and key any remembered consent (the ``authorized_scope`` that ``authenticate_user``
    returns) by it where access differs between resources.
    """
    actor: ActorClaim | None = None
    """The RFC 8693 actor ``authenticate_user`` returned: someone signed in as the user. Set only on
    the consent handler's call. A consent given here is the actor's, not the user's, so never
    remember it as the user's ``authorized_scope``.
    """


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class Token(Generic[_ClientT_co, _UserT_co]):
    """An access token, as the token services and the resource server see it.

    Attributes:
        access_token: The access token value.
        access_token_expires_at: When the access token expires.
        client: The client the token was issued to.
        user: The user it was issued for; ``None`` for a machine token.
        resource: The exact RFC 8707 resource the token is bound to. A store
            persists and restores it; it is never derived from a later request.
        scope: The scope granted.
        claims: The verified claims the token carried, when the reader had them.
        code: The authorization code the token was issued for, for replay detection.
        code_verifier_hash: The lowercase hex SHA-256 of the PKCE verifier that
            redeemed ``code``; a store persists it with the code.
        nonce: The OIDC nonce carried from the code to the ID token; not persisted.
        authentication_context: Inherited from the code or refresh ancestor;
            persisted and restored, never rebuilt from the current session.
        actor: The party acting for the subject (token exchange); persisted.
        exchanged_from: The lowercase hex SHA-256 of the access token this one
            was exchanged from; revoking that token revokes this one.
        confirmation: The DPoP key the token is bound to; a store that drops it
            turns a sender-constrained token into a bearer token.

    """

    access_token: Secret
    client: _ClientT_co
    access_token_expires_at: datetime | None = None
    user: _UserT_co | None = None
    resource: str | None = None
    scope: Scope | None = None
    claims: Mapping[str, object] | None = None
    code: Secret | None = None
    code_verifier_hash: str | None = None
    nonce: str | None = None
    authentication_context: AuthenticationContext | None = None
    actor: ActorClaim | None = None
    exchanged_from: str | None = None
    confirmation: TokenConfirmation | None = None


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class RefreshToken(Token[_ClientT_co, _UserT_co]):
    """A token with a refresh token.

    ``access_token`` may be empty on a record a store returns from
    ``get_refresh_token`` or ``get_revoked_refresh_token``: the server never
    reads it there, so a store that keeps only digests need not recover it.

    Attributes:
        refresh_token: The refresh token value.
        refresh_scope: Grant retained across rotation. When absent use the access scope.
        refresh_token_expires_at: When the refresh token expires.
        family_id: The rotation family, inherited by every rotation, so replay
            of a rotated-out member can revoke the whole family.
        family_created_at: When the family was first issued; it anchors the
            absolute lifetime cap, so a store must persist and restore it.
        rotated_at: When the refresh grant rotated this token out.

    """

    refresh_token: Secret
    refresh_scope: Scope | None = None
    refresh_token_expires_at: datetime | None = None
    family_id: str | None = None
    family_created_at: datetime | None = None
    rotated_at: datetime | None = None


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class AuthorizationCode(Generic[_ClientT_co, _UserT_co]):
    """An issued authorization code and what it authorizes."""

    code: Secret
    """The authorization code string."""
    expires_at: datetime
    """When the code expires."""
    client: _ClientT_co
    """The client that requested authorization."""
    user: _UserT_co
    """The user who authorized the request."""
    scope: Scope | None = None
    """The scope that was authorized."""
    redirect_uri: str | None = None
    """The redirect URI used in the authorization request."""
    challenge: str | None = None
    """PKCE code challenge."""
    challenge_method: str | None = None
    """PKCE challenge method (S256 or plain)."""
    nonce: str | None = None
    """OIDC nonce from the authorization request, echoed into the id_token."""
    authentication_context: AuthenticationContext | None = None
    """Verified event captured at issuance; code stores must persist and restore it."""
    resource: str | None = None
    """Exact resource URI (RFC 8707) the authorization request named and the resource policy
    accepted, set only by an authorization code grant with ``resource_indicators`` enabled. Code
    stores used with that option must persist it and restore it unchanged from ``get``: the grant
    refuses to issue a code whose stored record loses it, and the tokens issued from the code are
    bound to it. Absent for a code issued without a resource.
    """
    actor: ActorClaim | None = None
    """The RFC 8693 actor acting for ``user``, set when ``authenticate_user`` returned one, such as
    a support person signed in as the user. Code stores must persist it and restore it unchanged
    from ``get``: the grant refuses to issue a code whose stored record loses it. The access
    token issued from the code names the actor in ``act``, and no refresh token is issued, so the
    session cannot outlive the code's access token.
    """
    dpop_jkt: str | None = None
    """RFC 9449 section 10 key thumbprint. Code stores must preserve it unchanged."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizeParameters:
    """The authorization request's parameters, as the authorize endpoint read them."""

    acr_values: str | None = None
    """Raw space-delimited ACR preferences; ``authenticate_user`` receives them validated."""
    max_age: str | None = None
    """Raw maximum authentication age in seconds; the authorize endpoint validates and enforces it.
    """
    prompt: str | None = None
    """Raw prompt values; the authorize endpoint validates them and enforces ``none``, ``login`` and
    ``consent``.
    """
    response_type: str | None = None
    """Must be "code" for authorization code flow."""
    client_id: str | None = None
    """Client identifier issued to the client."""
    redirect_uri: str | None = None
    """URI to redirect to after authorization."""
    state: str | None = None
    """Opaque state value for CSRF protection."""
    scope: str | None = None
    """Space-delimited list of requested scopes."""
    challenge: str | None = None
    """PKCE code challenge (RFC 7636)."""
    challenge_method: str | None = None
    """PKCE code challenge method ("S256" or "plain")."""
    nonce: str | None = None
    """OIDC nonce (echoed into the id_token when ``openid`` is granted)."""


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class DeviceAuthorization(Generic[_ClientT_co, _UserT_co]):
    """A device authorization (RFC 8628) and its decision so far.

    A record looked up by user code has an empty ``device_code``, and one
    looked up by device code an empty ``user_code``: stores keep digests.
    """

    device_code: Secret
    """The device verification code."""
    user_code: Secret
    """The user verification code (displayed to the user)."""
    expires_at: datetime
    """When the codes expire."""
    client: _ClientT_co
    """The client that initiated the request."""
    interval: timedelta
    """The minimum polling interval as a whole-second duration."""
    scope: Scope | None = None
    """The scope requested by the client."""
    authorized: bool = False
    """Whether the user has authorized the request."""
    user: _UserT_co | None = None
    """The user who authorized the request (set after authorization)."""
    denied: bool = False
    """Whether the request was denied."""
    last_polled: datetime | None = None
    """The last time the client polled for this code."""

    def __post_init__(self) -> None:
        """Reject an interval without an explicit duration."""
        check_duration("interval", self.interval)


class TokenResponse(TypedDict):
    """The token endpoint's JSON response (RFC 6749 section 5.1)."""

    token_type: Literal["Bearer", "DPoP"]
    """``DPoP`` for a token bound to a DPoP proof key (RFC 9449 §5), otherwise ``Bearer``."""
    access_token: str
    """The access token issued by the authorization server."""
    issued_token_type: NotRequired[str]
    """The type of the issued token, present on token exchange responses (RFC 8693 §2.2.1)."""
    expires_in: NotRequired[int]
    """Token lifetime in seconds."""
    refresh_token: NotRequired[str]
    """Refresh token for obtaining new access tokens."""
    scope: NotRequired[str]
    """Space-delimited list of granted scopes."""
    id_token: NotRequired[str]
    """OIDC ID Token, present when the ``openid`` scope was granted to a user."""


class _ActorClaimJson(TypedDict):
    sub: str
    client_id: str
    act: NotRequired[_ActorClaimJson]


class _ConfirmationJson(TypedDict):
    jkt: str


class IntrospectionResponse(TypedDict, total=False):
    """An RFC 7662 introspection response's registered members.

    A server may add extension members; read those from the response mapping.
    """

    active: Required[bool]
    """Whether the token is currently active."""
    act: _ActorClaimJson
    """The actor chain of a token issued by token exchange (RFC 8693 §4.1)."""
    cnf: _ConfirmationJson
    """The key a DPoP-bound token is bound to (RFC 9449 §6.2)."""
    scope: str
    """Space-delimited list of scopes associated with the token."""
    client_id: str
    """Client identifier for the OAuth2 client that requested the token."""
    username: str
    """Human-readable identifier for the resource owner."""
    token_type: str
    """Type of the token (e.g., "Bearer")."""
    exp: int
    """Token expiration time (Unix timestamp)."""
    iat: int
    """Token issue time (Unix timestamp)."""
    nbf: int
    """Token not-before time (Unix timestamp)."""
    sub: str
    """Subject identifier — the resource owner. Absent for a machine token issued without a user
    (client credentials): its ``client_id`` identifies the caller, and the missing ``sub`` marks
    that no resource owner is behind the token.
    """
    aud: str | list[str]
    """Audience(s) the token is intended for."""
    iss: str
    """Issuer of the token."""
    jti: str
    """Unique token identifier."""


class AuthorizationServerMetadata(TypedDict, total=False):
    """RFC 8414 authorization server metadata (``issuer`` is always present)."""

    issuer: Required[str]
    """Authorization server's issuer identifier (URL)."""
    authorization_endpoint: str
    """URL of the authorization endpoint."""
    token_endpoint: str
    """URL of the token endpoint."""
    token_endpoint_auth_methods_supported: list[str]
    """Supported client authentication methods at the token endpoint."""
    introspection_endpoint: str
    """URL of the token introspection endpoint (RFC 7662). Named ``introspection_endpoint`` per the
    RFC 8414 / IANA metadata registry.
    """
    revocation_endpoint: str
    """URL of the token revocation endpoint (RFC 7009)."""
    device_authorization_endpoint: str
    """URL of the device authorization endpoint (RFC 8628)."""
    userinfo_endpoint: str
    """URL of the OIDC userinfo endpoint (OpenID Connect Discovery)."""
    end_session_endpoint: str
    """URL of the OIDC RP-initiated logout (end-session) endpoint."""
    code_challenge_methods_supported: list[str]
    """Supported PKCE code challenge methods."""
    scopes_supported: list[str]
    """Scopes supported by the authorization server."""
    claims_supported: list[str]
    """Claim names the server can supply values for (OIDC Discovery §3)."""
    response_types_supported: list[str]
    """Supported response types."""
    authorization_response_iss_parameter_supported: bool
    """Whether every authorization response carries the ``iss`` parameter (RFC 9207 §3). A client
    that sees ``True`` refuses a response without one.
    """
    request_parameter_supported: bool
    """Whether the authorization endpoint accepts a ``request`` object (OIDC Discovery §3). This
    server advertises ``False`` and refuses one with ``request_not_supported``.
    """
    request_uri_parameter_supported: bool
    """Whether the authorization endpoint accepts ``request_uri`` (OIDC Discovery §3, where an
    absent value means ``True``). This server advertises ``False`` and refuses one with
    ``request_uri_not_supported``.
    """
    grant_types_supported: list[str]
    """Supported grant types."""
    jwks_uri: str
    """URL of the JWKS document (OIDC Discovery / RFC 8414)."""
    id_token_signing_alg_values_supported: list[str]
    """JWS algorithms supported for id_token signing (OIDC Discovery)."""
    dpop_signing_alg_values_supported: list[str]
    """DPoP proof algorithms the server accepts (RFC 9449 §5.1)."""
    subject_types_supported: list[str]
    """Subject identifier types supported (OIDC Discovery)."""
    prompt_values_supported: list[str]
    """``prompt`` values the authorization endpoint honors (OIDC Prompt Create)."""
    acr_values_supported: list[str]
    """Authentication context class references the server can achieve (OIDC Discovery)."""


class DeviceAuthorizationResponse(TypedDict):
    """The device authorization endpoint's JSON response (RFC 8628 section 3.2)."""

    device_code: str
    """Device verification code."""
    user_code: str
    """User verification code to be displayed to the user."""
    verification_uri: str
    """Verification URI the user should visit."""
    expires_in: int
    """Lifetime in seconds of the device and user codes."""
    verification_uri_complete: NotRequired[str]
    """Verification URI with user_code embedded (optional convenience)."""
    interval: NotRequired[int]
    """Minimum polling interval in seconds on the wire."""
