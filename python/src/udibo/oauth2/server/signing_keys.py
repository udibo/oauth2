"""The signing key provider protocol.

Ported from ``typescript/src/server/signing-keys.ts``. The providers that
generate, load and rotate keys arrive with OpenID Connect (``udibo/oauth2#702``);
the token exchange grant already reads published keys through this protocol.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final, Protocol

from udibo.oauth2._crypto.jose import Jwk, SigningAlgorithm, SigningKey

__all__ = ["DEFAULT_SIGNING_ALGORITHMS", "SigningKeyProvider", "signing_algorithms_of"]

DEFAULT_SIGNING_ALGORITHMS: Final[tuple[SigningAlgorithm, ...]] = ("ES256",)
"""What a provider without ``signing_algorithms`` signs with."""


class SigningKeyProvider(Protocol):
    """Supplies the key to sign with and the public keys to publish.

    A provider may also have a ``signing_algorithms`` attribute: the
    algorithms it holds a current key for. Without one it signs with ES256.
    """

    async def get_signing_key(self, alg: SigningAlgorithm | None = None, /) -> SigningKey:
        """The current key for ``alg``, or for the provider's first algorithm."""
        ...

    async def get_public_jwks(self) -> Mapping[str, Sequence[Jwk]]:
        """The JWK Set to publish: ``{"keys": [...]}``, previous keys included."""
        ...


def signing_algorithms_of(provider: SigningKeyProvider) -> tuple[SigningAlgorithm, ...]:
    """The algorithms ``provider`` signs with."""
    algorithms: Sequence[SigningAlgorithm] | None = getattr(provider, "signing_algorithms", None)
    if algorithms is None:
        return DEFAULT_SIGNING_ALGORITHMS
    return tuple(algorithms)
