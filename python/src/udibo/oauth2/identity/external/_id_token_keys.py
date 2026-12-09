"""Verifying an external provider's ID token against its published JWKS. Not public API."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, cast

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import (
    decode_canonical_base64url,
    encode_base64url,
    is_canonical_base64url,
)
from udibo.oauth2._crypto.jose import JwkError, public_key_from_jwk, verify_signature
from udibo.oauth2.clock import Clock
from udibo.oauth2.http import Request
from udibo.oauth2.identity.external._shared import (
    json_object,
    parse_provider_json,
    quote_provider_value,
    send_to_provider,
)
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.text import utf8_encode
from udibo.oauth2.transport import HttpTransport

ID_TOKEN_JWKS_TTL: Final = timedelta(hours=1)
"""How long a fetched JWKS is reused."""

UNKNOWN_KID_REFETCH_INTERVAL: Final = timedelta(seconds=30)
"""The shortest time between two fetches caused by a ``kid`` the cached set lacks."""

DEFAULT_ID_TOKEN_ALGORITHMS: Final = ("ES256", "RS256")
"""The ID token algorithms the connectors verify unless told otherwise."""

_KEY_TYPES: Final = {"ES256": ("EC", "P-256"), "RS256": ("RSA", None)}


@dataclass(frozen=True, slots=True)
class VerifiedIdToken:
    """A verified ID token's claims and algorithm."""

    claims: dict[str, object]
    alg: str


def access_token_hash(access_token: str) -> str:
    """The ``at_hash`` of an access token: the left half of its SHA-256, base64url."""
    digest = hashlib.sha256(utf8_encode(access_token)).digest()
    return encode_base64url(digest[: len(digest) // 2])


class ProviderKeySet:
    """One provider's JWKS, cached for an hour, that verifies compact ID tokens.

    A token whose ``kid`` the cached set lacks causes one more fetch, at most
    once every 30 seconds; a failed fetch, or a set that still lacks the key,
    refuses the token.
    """

    __slots__ = (
        "_algorithms",
        "_cache",
        "_clock",
        "_jwks_uri",
        "_label",
        "_provider",
        "_require_kid",
        "_transport",
    )

    def __init__(
        self,
        *,
        provider: str,
        label: str,
        jwks_uri: Callable[[], Awaitable[str]],
        transport: Callable[[], HttpTransport],
        clock: Clock,
        algorithms: Sequence[str] = DEFAULT_ID_TOKEN_ALGORITHMS,
        require_kid: bool = False,
    ) -> None:
        for alg in algorithms:
            if alg not in _KEY_TYPES:
                raise ExternalAuthError(
                    provider,
                    ExternalAuthErrorCode.CONFIGURATION,
                    f'ID token algorithm "{alg}" is not supported; use ES256 or RS256.',
                )
        self._provider = provider
        self._label = label
        self._jwks_uri = jwks_uri
        self._transport = transport
        self._clock = clock
        self._algorithms = tuple(algorithms)
        self._require_kid = require_kid
        self._cache: tuple[list[Mapping[str, object]], datetime] | None = None

    def _fail(self, message: str) -> ExternalAuthError:
        return ExternalAuthError(self._provider, ExternalAuthErrorCode.PROVIDER_ERROR, message)

    async def _fetch(self) -> list[Mapping[str, object]]:
        url = await self._jwks_uri()
        source = f"{self._label}'s JWKS endpoint"
        response = await send_to_provider(
            self._transport(),
            Request(method="GET", url=url, headers=(("accept", "application/json"),)),
            provider=self._provider,
            source=source,
        )
        if not response.ok:
            raise self._fail(f"{source} responded with HTTP {response.status}.")
        try:
            document = parse_provider_json(response, provider=self._provider, source=source)
        except ExternalAuthError as error:
            raise self._fail(f"{source} returned invalid JSON.") from error
        body = json_object(document)
        keys = None if body is None else body.get("keys")
        if not isinstance(keys, list):
            raise self._fail(f'{source} returned no "keys" array.')
        published = [
            cast("Mapping[str, object]", key)
            for key in cast("list[object]", keys)
            if isinstance(key, dict)
        ]
        self._cache = (published, self._clock.now())
        return published

    async def _keys(self) -> list[Mapping[str, object]]:
        if self._cache is not None and self._clock.now() - self._cache[1] < ID_TOKEN_JWKS_TTL:
            return self._cache[0]
        return await self._fetch()

    @staticmethod
    def _candidates(
        keys: list[Mapping[str, object]], alg: str, kid: str | None
    ) -> list[Mapping[str, object]]:
        kty, crv = _KEY_TYPES[alg]

        def fits(jwk: Mapping[str, object]) -> bool:
            key_ops = jwk.get("key_ops", ABSENT)
            return (
                (kid is None or jwk.get("kid", ABSENT) == kid)
                and jwk.get("kty") == kty
                and (crv is None or jwk.get("crv") == crv)
                and jwk.get("alg", ABSENT) in (ABSENT, alg)
                and jwk.get("use", ABSENT) in (ABSENT, "sig")
                and (
                    key_ops is ABSENT
                    or (isinstance(key_ops, list) and "verify" in cast("list[object]", key_ops))
                )
            )

        return [jwk for jwk in keys if fits(jwk)]

    @staticmethod
    def _verifies(
        jwk: Mapping[str, object], alg: str, signing_input: bytes, signature: bytes
    ) -> bool:
        # Import only the public members, as Web Crypto is handed them.
        members = ("crv", "x", "y") if alg == "ES256" else ("n", "e")
        public = {"kty": jwk.get("kty"), **{name: jwk.get(name, ABSENT) for name in members}}
        public = {name: value for name, value in public.items() if value is not ABSENT}
        try:
            key = public_key_from_jwk(public, alg)
        except JwkError:
            return False
        return verify_signature(alg, key, signing_input, signature)

    def _segment(self, segment: str, name: str) -> dict[str, object]:
        malformed = f"{self._label} returned a malformed id_token {name}."
        if not segment or not is_canonical_base64url(segment):
            raise self._fail(malformed)
        try:
            text = decode_canonical_base64url(segment).removeprefix(b"\xef\xbb\xbf").decode("utf-8")
            value = json_object(_json.loads(text))
        except (ValueError, RecursionError) as error:
            raise self._fail(malformed) from error
        if value is None:
            raise self._fail(malformed)
        return value

    async def verify(self, id_token: str) -> VerifiedIdToken:
        """Check the token's signature and return its claims and ``alg``.

        Raises:
            ExternalAuthError: ``PROVIDER_ERROR`` when the token is malformed,
                uses an algorithm that is not allowed, names no published
                key, does not verify, or the JWKS cannot be fetched.

        """
        parts = id_token.split(".")
        if len(parts) != 3:
            raise self._fail(f"{self._label} returned a malformed id_token.")
        header_part, payload_part, signature_part = parts
        header = self._segment(header_part, "header")
        claims = self._segment(payload_part, "payload")
        if not signature_part or not is_canonical_base64url(signature_part):
            raise self._fail(f"{self._label} returned an id_token with a malformed signature.")
        alg = header.get("alg", ABSENT)
        if not isinstance(alg, str) or alg not in self._algorithms:
            raise self._fail(
                f'{self._label}\'s id_token is signed with "{quote_provider_value(alg)}", which '
                f"is not one of {', '.join(self._algorithms)}."
            )
        if "crit" in header:
            raise self._fail(f'{self._label}\'s id_token has a "crit" header, which is refused.')
        kid_value = header.get("kid", ABSENT)
        if kid_value is not ABSENT and not isinstance(kid_value, str):
            raise self._fail(f'{self._label}\'s id_token has a "kid" that is not a string.')
        kid = kid_value if isinstance(kid_value, str) else None
        if self._require_kid and not kid:
            raise self._fail(
                f'{self._label}\'s id_token header has no "kid" — refusing to bind it to an '
                "arbitrary JWKS key."
            )
        signing_input = utf8_encode(f"{header_part}.{payload_part}")
        signature = decode_canonical_base64url(signature_part)
        candidates = self._candidates(await self._keys(), alg, kid)
        if (
            not candidates
            and kid is not None
            and self._cache is not None
            and self._clock.now() - self._cache[1] >= UNKNOWN_KID_REFETCH_INTERVAL
        ):
            candidates = self._candidates(await self._fetch(), alg, kid)
        if not candidates:
            named = "" if kid is None else f' with kid "{quote_provider_value(kid)}"'
            raise self._fail(
                f"{self._label}'s JWKS has no {alg} key{named} — the id_token was signed by a key "
                f"{self._label} does not publish."
            )
        for jwk in candidates:
            if self._verifies(jwk, alg, signing_input, signature):
                return VerifiedIdToken(claims, alg)
        raise self._fail(f"{self._label}'s id_token signature did not verify against its JWKS.")
