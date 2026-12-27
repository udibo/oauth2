"""The contract between :class:`~udibo.oauth2.identity.external.ExternalAuthFlow` and a connector.

A connector's job ends at a verified, normalized :class:`ExternalProfile`.
What the application does with it (create a user, link an account, refuse) is
application code: the package stores nothing.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import TracebackType
from typing import NotRequired, Protocol, Self, TypedDict, cast

from udibo.oauth2.secret import Secret

__all__ = [
    "ExternalAuthTransient",
    "ExternalAuthorizationUrlInput",
    "ExternalConnector",
    "ExternalProfile",
    "ExternalProfileInput",
    "ExternalProvider",
    "StoredExternalAuthTransient",
    "restore_external_auth_transient",
    "stored_external_auth_transient",
]


@dataclass(frozen=True, slots=True, kw_only=True)
class ExternalProfile:
    """A verified, normalized profile from an external provider.

    Attributes:
        provider: The provider id the profile came from, such as ``"google"``.
        subject: The provider's stable id for the user (OIDC ``sub``, the
            GitHub user id). Key identities by ``(provider, subject)``, never
            by email, which can change or be reassigned.
        email_verified: ``True`` only when the provider positively asserted
            the email is verified. Treat an unverified email as input an
            attacker controls, and never link accounts on it.
        email: The user's email address, when the provider shared one.
        name: The display name, when shared.
        given_name: The given (first) name, when shared.
        family_name: The family (last) name, when shared.
        picture: An avatar URL, when shared.
        raw: The provider's claims or profile payload, for fields the
            normalized shape leaves out (Google's ``hd``, GitHub's ``login``).

    """

    provider: str
    subject: str
    email_verified: bool = False
    email: str | None = None
    name: str | None = None
    given_name: str | None = None
    family_name: str | None = None
    picture: str | None = None
    raw: Mapping[str, object] = field(default_factory=dict[str, object], repr=False)


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class ExternalAuthTransient:
    """The per-attempt state :meth:`ExternalAuthFlow.start` returns.

    Keep it in a sealed cookie or the session and hand it back to
    :meth:`ExternalAuthFlow.finish` on the callback; it is the only state the
    flow needs. Write it with :func:`stored_external_auth_transient`, which
    exposes the code verifier, and read it back with
    :func:`restore_external_auth_transient`.

    Attributes:
        state: The CSRF token the provider echoes back as the callback ``state``.
        provider: The id of the provider the attempt started with.
        redirect_uri: The redirect URI the authorization request was built with.
        created_at: When the attempt started; bounds the callback window.
        code_verifier: The PKCE code verifier, when the provider uses PKCE.
        nonce: The OIDC replay-protection nonce, when the provider uses one.

    """

    state: str = field(repr=False)
    provider: str
    redirect_uri: str
    created_at: datetime
    code_verifier: Secret | None = None
    nonce: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Refuse a naive ``created_at`` and a code verifier that is not a :class:`Secret`.

        Raises:
            ValueError: When ``created_at`` has no UTC offset.
            TypeError: When ``code_verifier`` is set but not a ``Secret``.

        """
        if self.created_at.utcoffset() is None:
            raise ValueError("ExternalAuthTransient.created_at must be timezone-aware")
        verifier = cast("object", self.code_verifier)
        if verifier is not None and not isinstance(verifier, Secret):
            raise TypeError(
                "ExternalAuthTransient.code_verifier must be a Secret: read a stored transient "
                "back with restore_external_auth_transient"
            )


class StoredExternalAuthTransient(TypedDict):
    """An :class:`ExternalAuthTransient` as JSON-ready values.

    The code verifier is plain text and ``created_at`` is ISO 8601: seal or
    encrypt it before it leaves the server.
    """

    state: str
    """The OAuth ``state`` sent to the provider."""
    provider: str
    """The id of the provider the sign-in went to."""
    redirect_uri: str
    """The redirect URI the provider sends the user back to."""
    created_at: str
    """When the sign-in started, ISO 8601."""
    code_verifier: NotRequired[str]
    """The PKCE code verifier, in plain text; absent for a provider without PKCE."""
    nonce: NotRequired[str]
    """The OpenID Connect nonce; absent for a provider without ID tokens."""


def stored_external_auth_transient(transient: ExternalAuthTransient) -> StoredExternalAuthTransient:
    """Return ``transient`` as values to write as JSON, its code verifier exposed."""
    stored: StoredExternalAuthTransient = {
        "state": transient.state,
        "provider": transient.provider,
        "redirect_uri": transient.redirect_uri,
        "created_at": transient.created_at.isoformat(),
    }
    if transient.code_verifier is not None:
        stored["code_verifier"] = transient.code_verifier.expose()
    if transient.nonce is not None:
        stored["nonce"] = transient.nonce
    return stored


def _text(data: Mapping[str, object], key: str, *, required: bool) -> str | None:
    if key not in data:
        if required:
            raise ValueError(f"stored external auth transient needs {key}")
        return None
    value = data[key]
    if not isinstance(value, str):
        raise ValueError(f"stored external auth transient {key} is not a string")
    return value


def restore_external_auth_transient(stored: StoredExternalAuthTransient) -> ExternalAuthTransient:
    """Rebuild a transient :func:`stored_external_auth_transient` wrote.

    Raises:
        ValueError: When a field is missing or has the wrong type, or the
            code verifier is the placeholder a ``Secret`` prints, so a
            corrupted or half-written transient is refused.

    """
    raw = cast("object", stored)
    if not isinstance(raw, Mapping):
        raise ValueError("stored external auth transient is not an object")
    data = cast("Mapping[str, object]", raw)
    state = cast("str", _text(data, "state", required=True))
    provider = cast("str", _text(data, "provider", required=True))
    redirect_uri = cast("str", _text(data, "redirect_uri", required=True))
    created_text = cast("str", _text(data, "created_at", required=True))
    verifier = _text(data, "code_verifier", required=False)
    nonce = _text(data, "nonce", required=False)
    try:
        created_at = datetime.fromisoformat(created_text)
    except ValueError:
        raise ValueError("stored external auth transient created_at is not ISO 8601") from None
    if created_at.utcoffset() is None:
        raise ValueError("stored external auth transient created_at has no UTC offset")
    try:
        code_verifier = None if verifier is None else Secret(verifier)
    except TypeError as error:
        raise ValueError(
            "stored external auth transient code_verifier is a redaction placeholder: write "
            "the transient with stored_external_auth_transient"
        ) from error
    return ExternalAuthTransient(
        state=state,
        provider=provider,
        redirect_uri=redirect_uri,
        created_at=created_at,
        code_verifier=code_verifier,
        nonce=nonce,
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class ExternalAuthorizationUrlInput:
    """What :meth:`ExternalProvider.build_authorization_url` is given.

    Attributes:
        redirect_uri: The callback URL registered with the provider.
        state: The CSRF token to send as ``state``.
        scopes: The scopes to request, already defaulted by the flow.
        code_verifier: The PKCE verifier to derive the S256 challenge from,
            when PKCE is on.
        nonce: The OIDC nonce to bind into the id_token, when used.
        prompt: The OIDC ``prompt`` (such as ``"select_account"``), when asked for.

    """

    redirect_uri: str
    state: str = field(repr=False)
    scopes: tuple[str, ...]
    code_verifier: Secret | None = field(default=None, repr=False)
    nonce: str | None = field(default=None, repr=False)
    prompt: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ExternalProfileInput:
    """What :meth:`ExternalProvider.fetch_profile` is given.

    Attributes:
        code: The authorization code from the callback.
        redirect_uri: The redirect URI the flow started with.
        code_verifier: The transient's PKCE verifier, when PKCE was used.
        nonce: The id_token ``nonce`` to expect, when one was sent.
        iss: The callback's ``iss`` (RFC 9207), when it carried one. Refuse
            the callback before redeeming ``code`` when this is not exactly
            the provider's issuer, or is missing while the provider advertises
            ``authorization_response_iss_parameter_supported``. The flow has
            already refused a callback with more than one ``iss``.

    """

    code: Secret = field(repr=False)
    redirect_uri: str
    code_verifier: Secret | None = field(default=None, repr=False)
    nonce: str | None = field(default=None, repr=False)
    iss: str | None = None


class ExternalProvider(Protocol):
    """What a connector provides for :class:`ExternalAuthFlow` to drive it.

    The flow owns the policy every provider shares (state generation and its
    timing-safe check, transient expiry, callback errors); the connector owns
    the wire protocol (the authorization URL, the code exchange, the id_token
    nonce check, profile normalization). Implement it only for a provider the
    built-in connectors, including :func:`oidc_provider` and
    :func:`oauth2_provider`, cannot cover.
    """

    @property
    def id(self) -> str:
        """The stable id used in :attr:`ExternalProfile.provider` and error messages."""
        ...

    @property
    def display_name(self) -> str:
        """The name for buttons and logs, such as ``"Google"``."""
        ...

    @property
    def default_scopes(self) -> Sequence[str]:
        """The scopes requested when the caller passes none."""
        ...

    @property
    def uses_pkce(self) -> bool:
        """Whether the flow generates a PKCE code verifier for this provider."""
        ...

    @property
    def uses_nonce(self) -> bool:
        """Whether the flow generates an OIDC nonce for this provider."""
        ...

    async def build_authorization_url(self, request: ExternalAuthorizationUrlInput, /) -> str:
        """Return the provider's authorization URL for one attempt.

        Raises:
            ExternalAuthError: ``CONFIGURATION`` when the provider cannot
                resolve its authorization endpoint (failed OIDC discovery).

        """
        ...

    async def fetch_profile(self, callback: ExternalProfileInput, /) -> ExternalProfile:
        """Redeem the code and return the verified, normalized profile.

        Check the id_token ``nonce`` against ``callback.nonce`` when one was
        sent, and ``callback.iss`` before the exchange.

        Raises:
            ExternalAuthError: ``PROVIDER_ERROR`` when the exchange or profile
                read fails, ``NONCE_MISMATCH`` for another nonce,
                ``INVALID_CALLBACK`` when ``callback.iss`` is refused.

        """
        ...


class ExternalConnector(ExternalProvider, Protocol):
    """A built-in connector: an :class:`ExternalProvider` that owns resources to close.

    The connector functions return one. Close it with :meth:`aclose`, or use
    it as an async context manager, when the application shuts down: that
    closes the HTTP transport the connector created. A transport passed in
    as ``transport=`` stays open.
    """

    async def aclose(self) -> None:
        """Close the HTTP transport this connector created."""
        ...

    async def __aenter__(self) -> Self:
        """Return the connector."""
        ...

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the HTTP transport this connector created."""
        ...
