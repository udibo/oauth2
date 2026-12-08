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
from datetime import datetime
from typing import Generic, Literal, NotRequired, Required, TypedDict, cast

from typing_extensions import TypeVar

from udibo.oauth2._crypto.jose import SigningAlgorithm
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
    username: str | None = None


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
    client_secret: Secret | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthenticationContext:
    """When and how the user authenticated: the ``auth_time``, ``acr`` and ``amr`` claims.

    Immutable once issued: tokens inherit it from their code or refresh
    ancestor, and a store must persist and restore it as saved.
    """

    auth_time: int | None = None
    acr: str | None = None
    amr: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ActorClaim:
    """The RFC 8693 ``act`` claim: who acts, and the actor it acted through.

    ``sub``, ``client_id`` and ``act`` are the whole claim; a store must
    return them as saved.
    """

    sub: str
    client_id: str
    act: ActorClaim | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenConfirmation:
    """The RFC 7800 ``cnf`` claim of a DPoP-bound token: the proof key's RFC 7638 thumbprint."""

    jkt: str


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthenticationRequest:
    """What an authorization request asks of the user's authentication.

    The OIDC ``prompt``, ``max_age`` and ``acr_values``, and the resource and
    actor the request is for.
    """

    prompt: tuple[str, ...] = ()
    max_age: int | None = None
    acr_values: tuple[str, ...] = ()
    resource: str | None = None
    actor: ActorClaim | None = None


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
        refresh_token_expires_at: When the refresh token expires.
        family_id: The rotation family, inherited by every rotation, so replay
            of a rotated-out member can revoke the whole family.
        family_created_at: When the family was first issued; it anchors the
            absolute lifetime cap, so a store must persist and restore it.
        rotated_at: When the refresh grant rotated this token out.

    """

    refresh_token: Secret
    refresh_token_expires_at: datetime | None = None
    family_id: str | None = None
    family_created_at: datetime | None = None
    rotated_at: datetime | None = None


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class AuthorizationCode(Generic[_ClientT_co, _UserT_co]):
    """An issued authorization code and what it authorizes."""

    code: Secret
    expires_at: datetime
    client: _ClientT_co
    user: _UserT_co
    scope: Scope | None = None
    redirect_uri: str | None = None
    challenge: str | None = None
    challenge_method: str | None = None
    nonce: str | None = None
    authentication_context: AuthenticationContext | None = None
    resource: str | None = None
    actor: ActorClaim | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizeParameters:
    """The authorization request's parameters, as the authorize endpoint read them."""

    acr_values: str | None = None
    max_age: str | None = None
    prompt: str | None = None
    response_type: str | None = None
    client_id: str | None = None
    redirect_uri: str | None = None
    state: str | None = None
    scope: str | None = None
    challenge: str | None = None
    challenge_method: str | None = None
    nonce: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class DeviceAuthorization(Generic[_ClientT_co, _UserT_co]):
    """A device authorization (RFC 8628) and its decision so far.

    A record looked up by user code has an empty ``device_code``, and one
    looked up by device code an empty ``user_code``: stores keep digests.
    """

    device_code: Secret
    user_code: Secret
    expires_at: datetime
    client: _ClientT_co
    interval: int
    scope: Scope | None = None
    authorized: bool = False
    user: _UserT_co | None = None
    denied: bool = False
    last_polled: datetime | None = None


class TokenResponse(TypedDict):
    """The token endpoint's JSON response (RFC 6749 section 5.1)."""

    token_type: Literal["Bearer", "DPoP"]
    access_token: str
    issued_token_type: NotRequired[str]
    expires_in: NotRequired[int]
    refresh_token: NotRequired[str]
    scope: NotRequired[str]
    id_token: NotRequired[str]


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
    act: _ActorClaimJson
    cnf: _ConfirmationJson
    scope: str
    client_id: str
    username: str
    token_type: str
    exp: int
    iat: int
    nbf: int
    sub: str
    aud: str | list[str]
    iss: str
    jti: str


class AuthorizationServerMetadata(TypedDict, total=False):
    """RFC 8414 authorization server metadata (``issuer`` is always present)."""

    issuer: Required[str]
    authorization_endpoint: str
    token_endpoint: str
    token_endpoint_auth_methods_supported: list[str]
    introspection_endpoint: str
    revocation_endpoint: str
    device_authorization_endpoint: str
    userinfo_endpoint: str
    end_session_endpoint: str
    code_challenge_methods_supported: list[str]
    scopes_supported: list[str]
    claims_supported: list[str]
    response_types_supported: list[str]
    authorization_response_iss_parameter_supported: bool
    request_parameter_supported: bool
    request_uri_parameter_supported: bool
    grant_types_supported: list[str]
    jwks_uri: str
    id_token_signing_alg_values_supported: list[str]
    dpop_signing_alg_values_supported: list[str]
    subject_types_supported: list[str]
    prompt_values_supported: list[str]
    acr_values_supported: list[str]


class DeviceAuthorizationResponse(TypedDict):
    """The device authorization endpoint's JSON response (RFC 8628 section 3.2)."""

    device_code: str
    user_code: str
    verification_uri: str
    expires_in: int
    verification_uri_complete: NotRequired[str]
    interval: NotRequired[int]
