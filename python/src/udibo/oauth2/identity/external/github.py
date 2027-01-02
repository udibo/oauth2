"""The GitHub connector: GitHub's fixed endpoints, PKCE, and the profile from the REST API."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, cast

from ada_url import URLSearchParams

from udibo.oauth2.identity.external._shared import (
    ClosingConnector,
    OwnedTransport,
    SentCredentials,
    assert_authorization_response_issuer,
    bearer_get,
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
from udibo.oauth2.pkce import s256_challenge
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import HttpTransport

__all__ = ["github_provider"]

_ISSUER: Final = "https://github.com"
_AUTHORIZE_URL: Final = "https://github.com/login/oauth/authorize"
_TOKEN_URL: Final = "https://github.com/login/oauth/access_token"
_USER_URL: Final = "https://api.github.com/user"
_EMAILS_URL: Final = "https://api.github.com/user/emails"


@dataclass(frozen=True, slots=True)
class _Email:
    email: str
    primary: bool
    verified: bool


def _emails(raw: object) -> list[_Email] | None:
    if not isinstance(raw, list):
        return None
    entries: list[_Email] = []
    for item in cast("list[object]", raw):
        entry = json_object(item)
        if entry is None:
            continue
        email = entry.get("email")
        if not isinstance(email, str) or not email:
            continue
        entries.append(_Email(email, entry.get("primary") is True, entry.get("verified") is True))
    return entries


_MAX_SAFE_INTEGER: Final = 2**53 - 1
_MAX_USER_ID: Final = 2**64 - 1
_USER_ID: Final = re.compile(r"[1-9][0-9]{0,19}")


def _subject(value: object) -> str | None:
    """GitHub's user id as decimal text, or ``None`` when it is not a positive integer.

    A JSON number counts only when JavaScript holds it exactly (a safe
    integer); decimal text counts up to ``2**64 - 1``, without leading zeros.
    """
    text: str | None = None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        text = str(value) if abs(value) <= _MAX_SAFE_INTEGER else None
    elif isinstance(value, float):
        text = str(int(value)) if value.is_integer() and abs(value) <= _MAX_SAFE_INTEGER else None
    elif isinstance(value, str):
        text = value
    if text is None or _USER_ID.fullmatch(text) is None or int(text) > _MAX_USER_ID:
        return None
    return text


def _token_error_hint(error: str | None) -> str:
    if error == "incorrect_client_credentials":
        return "Check client_id/client_secret against the GitHub OAuth App settings."
    if error == "redirect_uri_mismatch":
        return (
            'The redirect_uri must exactly match the "Authorization callback URL" configured on '
            "the GitHub OAuth App."
        )
    if error == "bad_verification_code":
        return "The code expired or was already used — ask the user to start signing in again."
    return "See https://docs.github.com/apps/oauth-apps for the error's meaning."


class _GithubProvider(ClosingConnector):
    __slots__ = ("_client_id", "_client_secret", "_transport", "default_scopes")

    @property
    def id(self) -> str:
        """The provider id."""
        return "github"

    @property
    def display_name(self) -> str:
        """The provider's display name."""
        return "GitHub"

    @property
    def uses_pkce(self) -> bool:
        """Whether the flow sends a PKCE challenge."""
        return True

    @property
    def uses_nonce(self) -> bool:
        """Whether the flow sends a nonce."""
        return False

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str | Secret,
        scopes: Sequence[str],
        transport: HttpTransport | None,
    ) -> None:
        self.default_scopes = tuple(scopes)
        self._client_id = client_id
        self._client_secret = Secret.of(client_secret)
        self._transport = OwnedTransport(transport)

    async def build_authorization_url(self, request: ExternalAuthorizationUrlInput, /) -> str:
        """Return GitHub's authorization URL for one attempt."""
        params = [
            ("client_id", self._client_id),
            ("redirect_uri", request.redirect_uri),
            ("scope", " ".join(request.scopes)),
            ("state", request.state),
        ]
        if request.code_verifier:
            params.append(("code_challenge", s256_challenge(request.code_verifier.expose())))
            params.append(("code_challenge_method", "S256"))
        if request.prompt:
            params.append(("prompt", request.prompt))
        return with_query(_AUTHORIZE_URL, params)

    async def _exchange(self, callback: ExternalProfileInput) -> Secret:
        body = URLSearchParams("")
        body.set("client_id", self._client_id)
        body.set("client_secret", self._client_secret.expose())
        body.set("code", callback.code.expose())
        body.set("redirect_uri", callback.redirect_uri)
        if callback.code_verifier:
            body.set("code_verifier", callback.code_verifier.expose())
        result = await run_token_exchange(
            transport=self._transport.get(),
            provider=self.id,
            display_name=self.display_name,
            endpoint=_TOKEN_URL,
            body=body,
            required_field="access_token",
            http_error_hint=(
                "Check that client_id/client_secret match the GitHub OAuth App and try again."
            ),
            token_error_hint=_token_error_hint,
        )
        return result.value

    async def _get(self, url: str, access_token: Secret) -> object | None:
        response = await send_to_provider(
            self._transport.get(),
            bearer_get(
                url,
                access_token.expose(),
                accept="application/vnd.github+json",
                provider=self.id,
                source=url,
            ),
            provider=self.id,
            source=url,
            sent=SentCredentials(access_token.expose()),
        )
        if not response.ok:
            return None
        return parse_provider_json(response, provider=self.id, source=url)

    async def fetch_profile(self, callback: ExternalProfileInput, /) -> ExternalProfile:
        """Check ``iss``, redeem the code and build the profile from ``/user`` and ``/user/emails``.

        ``/user/emails`` is read only once ``/user`` gave a valid id.
        """
        assert_authorization_response_issuer(
            provider=self.id, iss=callback.iss, issuer=_ISSUER, required=False
        )
        access_token = await self._exchange(callback)
        user = json_object(await self._get(_USER_URL, access_token))
        if user is None or user.get("id") is None:
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                f"could not load the user profile from {_USER_URL}. The access token was issued "
                'but lacks profile access — ensure the "read:user" scope is requested.',
            )
        subject = _subject(user["id"])
        if subject is None:
            raise ExternalAuthError(
                self.id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                "the GitHub profile's id is not a positive integer.",
            )
        emails_raw = await self._get(_EMAILS_URL, access_token)
        emails = _emails(emails_raw)
        chosen = (
            None
            if not emails
            else next(
                (e for e in emails if e.primary),
                next((e for e in emails if e.verified), emails[0]),
            )
        )
        public_email = user.get("email")
        name, avatar = user.get("name"), user.get("avatar_url")
        raw: dict[str, object] = (
            {**user, "emails": emails_raw} if isinstance(emails_raw, list) else user
        )
        return ExternalProfile(
            provider=self.id,
            subject=subject,
            email=(
                chosen.email
                if chosen is not None
                else public_email
                if isinstance(public_email, str)
                else None
            ),
            email_verified=chosen is not None and chosen.verified,
            name=name if isinstance(name, str) else None,
            picture=avatar if isinstance(avatar, str) else None,
            raw=raw,
        )


def github_provider(
    *,
    client_id: str,
    client_secret: str | Secret,
    scopes: Sequence[str] = ("read:user", "user:email"),
    transport: HttpTransport | None = None,
) -> ExternalConnector:
    """Create a GitHub connector with id ``"github"``.

    GitHub speaks plain OAuth 2.0, so the connector uses GitHub's fixed
    endpoints, binds each code to its attempt with an S256 PKCE challenge, and
    builds the profile from ``GET /user`` and ``GET /user/emails``: the
    primary email (else the first verified, else the first listed), with
    ``email_verified`` GitHub's flag for it. Without ``/user/emails`` (the
    ``user:email`` scope was not granted), the public profile email is used,
    unverified. The ``/user`` payload, plus ``emails`` when read, stays on
    :attr:`ExternalProfile.raw`.

    Args:
        client_id: The GitHub OAuth App's (or GitHub App's) client id.
        client_secret: The matching client secret.
        scopes: The scopes requested by default.
        transport: Sends the connector's requests; a default one when ``None``.

    """
    return _GithubProvider(
        client_id=client_id, client_secret=client_secret, scopes=scopes, transport=transport
    )
