"""The two-step redirect flow for external (social) sign-in.

:meth:`ExternalAuthFlow.start` builds the redirect and returns a transient to
keep; :meth:`ExternalAuthFlow.finish` checks the callback and returns the
normalized profile.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Final

from ada_url import URLSearchParams

from udibo.oauth2._url import parse_url
from udibo.oauth2.client._checks import DUPLICATE_ISS_PROBLEM
from udibo.oauth2.client._http import sanitize_provider_text
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.crypto import timing_safe_equal_string
from udibo.oauth2.identity.external._shared import is_callback_url
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.identity.external.provider import (
    ExternalAuthorizationUrlInput,
    ExternalAuthTransient,
    ExternalProfile,
    ExternalProfileInput,
    ExternalProvider,
)
from udibo.oauth2.pkce import generate_code_verifier, generate_state
from udibo.oauth2.secret import Secret

__all__ = ["DEFAULT_MAX_TRANSIENT_AGE", "ExternalAuthFlow", "ExternalAuthStartResult"]

DEFAULT_MAX_TRANSIENT_AGE: Final = timedelta(minutes=10)
"""How long a sign-in attempt stays usable by default; it expires once this old."""

# A callback carries each of these once; a repeat is a forged or mixed-up URL.
_NEVER_REPEATED: Final = ("state", "code", "iss", "error", "error_description")


@dataclass(frozen=True, slots=True, kw_only=True)
class ExternalAuthStartResult:
    """What :meth:`ExternalAuthFlow.start` returns.

    Attributes:
        url: The provider authorization URL to redirect the browser to.
        transient: The per-attempt state to keep and hand back to
            :meth:`ExternalAuthFlow.finish`. It holds no tokens, but its PKCE
            verifier and nonce are secrets: keep it sealed or server-side.

    """

    url: str
    transient: ExternalAuthTransient


def _search_params(params: str | URLSearchParams) -> URLSearchParams:
    if isinstance(params, URLSearchParams):
        return params
    url = parse_url(params)
    if url is not None:
        return URLSearchParams(url.search)
    query = params.split("?", 1)[1] if "?" in params else params
    return URLSearchParams(query.split("#", 1)[0])


class ExternalAuthFlow:
    """Drives one external provider through the authorization-code redirect.

    The package stores nothing: :meth:`start` returns the redirect URL and an
    :class:`ExternalAuthTransient` for the application to keep (a sealed
    cookie or the session), and :meth:`finish` takes the callback and that
    transient back and returns the verified :class:`ExternalProfile`. The flow
    itself sends no requests. Create one flow per configured provider.

    Example:
        .. code-block:: python

            flow = ExternalAuthFlow(provider=google_provider(client_id=..., client_secret=...))

            # GET /auth/social/google: redirect to Google, keep the transient.
            started = await flow.start(redirect_uri="https://app.example.com/auth/google/callback")

            # GET /auth/social/google/callback: verify and normalize.
            profile = await flow.finish(params=str(request.url), transient=transient)

    """

    __slots__ = ("_clock", "_max_age", "provider")

    provider: ExternalProvider
    """The connector this flow drives."""

    def __init__(
        self,
        *,
        provider: ExternalProvider,
        max_transient_age: timedelta = DEFAULT_MAX_TRANSIENT_AGE,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create a flow for one configured provider.

        Args:
            provider: The connector to drive.
            max_transient_age: The transient's lifetime: :meth:`finish`
                refuses an attempt this old or older. Bounds the window in
                which a stolen transient or callback URL stays usable. Ten
                minutes by default.
            clock: The time source for transient ages.

        Raises:
            ValueError: When ``max_transient_age`` is not positive.

        """
        if max_transient_age <= timedelta(0):
            raise ValueError("max_transient_age must be positive")
        self.provider = provider
        self._max_age = max_transient_age
        self._clock = clock

    async def start(
        self,
        *,
        redirect_uri: str,
        scopes: Sequence[str] | None = None,
        prompt: str | None = None,
    ) -> ExternalAuthStartResult:
        """Begin a sign-in attempt.

        Generates ``state`` (and a PKCE verifier and nonce when the provider
        uses them) and builds the provider's authorization URL. Keep the
        transient and redirect the browser to the URL.

        Args:
            redirect_uri: The callback URL registered with the provider.
            scopes: Scopes to request in place of the provider's defaults.
            prompt: The OIDC ``prompt``, such as ``"select_account"``.

        Raises:
            ExternalAuthError: ``CONFIGURATION`` when ``redirect_uri`` is
                not https (plain http only on a host written exactly
                ``localhost``, ``127.0.0.1`` or ``[::1]``) or carries user
                information or a fragment, or when the provider cannot
                resolve its endpoints (failed OIDC discovery).
            TypeError: When ``scopes`` is a single string.

        """
        if isinstance(scopes, str):
            raise TypeError("scopes must be a sequence of scope strings, not one string")
        if not is_callback_url(redirect_uri):
            raise ExternalAuthError(
                self.provider.id,
                ExternalAuthErrorCode.CONFIGURATION,
                "the callback URI must be https, or plain http on localhost, a *.localhost host, "
                "127.0.0.1 or [::1], with no user information or fragment.",
            )
        state = generate_state()
        code_verifier = generate_code_verifier() if self.provider.uses_pkce else None
        nonce = generate_state() if self.provider.uses_nonce else None
        chosen = tuple(self.provider.default_scopes if scopes is None else scopes)
        url = await self.provider.build_authorization_url(
            ExternalAuthorizationUrlInput(
                redirect_uri=redirect_uri,
                state=state,
                scopes=chosen,
                code_verifier=code_verifier,
                nonce=nonce,
                prompt=prompt,
            )
        )
        return ExternalAuthStartResult(
            url=url,
            transient=ExternalAuthTransient(
                state=state,
                provider=self.provider.id,
                redirect_uri=redirect_uri,
                created_at=self._clock.now(),
                code_verifier=None if code_verifier is None else Secret(code_verifier),
                nonce=nonce,
            ),
        )

    async def finish(
        self, *, params: str | URLSearchParams, transient: ExternalAuthTransient
    ) -> ExternalProfile:
        """Complete a sign-in attempt from the provider's callback.

        Checks that the transient belongs to this flow's provider and has not
        expired, compares ``state`` in constant time, and only then reports a
        provider ``error``. A callback that repeats ``state``, ``code``,
        ``iss``, ``error`` or ``error_description`` is refused; one ``iss``
        goes to the provider, which checks it against its issuer (RFC 9207)
        before redeeming the code.

        Args:
            params: The callback URL, its query string, or a ``form_post``
                body (Apple), or the parsed ``URLSearchParams``.
            transient: The transient the matching :meth:`start` returned.

        Raises:
            ExternalAuthError: With a code for each failure; see
                :class:`ExternalAuthErrorCode` for how to respond.

        """
        provider_id = self.provider.id
        if transient.provider != provider_id:
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.CONFIGURATION,
                f'callback was given a transient started for provider "{transient.provider}" '
                "— the app routed the callback to the wrong flow. Route each provider's "
                "callback to the flow built with that provider.",
            )
        if transient.created_at > self._clock.now():
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.TRANSIENT_EXPIRED,
                "sign-in attempt was started in the future, so its transient was not written "
                "by this flow. Ask the user to start signing in again.",
            )
        if self._clock.now() - transient.created_at >= self._max_age:
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.TRANSIENT_EXPIRED,
                f"sign-in attempt expired ({self._max_age} or older). Ask the user to start "
                "signing in again.",
            )
        query = _search_params(params)
        repeated = next((name for name in _NEVER_REPEATED if len(query.get_all(name)) > 1), None)
        if repeated == "iss":
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.INVALID_CALLBACK,
                f"{DUPLICATE_ISS_PROBLEM}. Ask the user to start again.",
            )
        if repeated is not None:
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.INVALID_CALLBACK,
                f'callback repeats the "{repeated}" parameter, so it is not one provider\'s '
                "answer. Ask the user to start again.",
            )
        state = query.get("state")
        if not state:
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.INVALID_CALLBACK,
                'callback is missing the "state" parameter — the URL is not a provider '
                "callback, or the provider dropped the state.",
            )
        if not timing_safe_equal_string(state, transient.state):
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.STATE_MISMATCH,
                'callback "state" does not match this sign-in attempt — possible CSRF, or a '
                "stale/mixed-up attempt. Ask the user to start again.",
            )
        raw_error = query.get("error")
        if raw_error:
            provider_error = sanitize_provider_text(raw_error)
            description = sanitize_provider_text(query.get("error_description"))
            detail = f" ({description})" if description else ""
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.PROVIDER_ERROR,
                f'provider returned an error on the callback: "{provider_error}"{detail}. '
                '"access_denied" means the user cancelled; "redirect_uri_mismatch" means the '
                "redirect_uri is not registered with the provider exactly as sent.",
            )
        code = query.get("code")
        if not code:
            raise ExternalAuthError(
                provider_id,
                ExternalAuthErrorCode.INVALID_CALLBACK,
                'callback is missing the "code" parameter.',
            )
        issuers = query.get_all("iss")
        return await self.provider.fetch_profile(
            ExternalProfileInput(
                code=code,
                redirect_uri=transient.redirect_uri,
                code_verifier=(
                    None if transient.code_verifier is None else transient.code_verifier.expose()
                ),
                nonce=transient.nonce,
                iss=issuers[0] if issuers else None,
            )
        )
