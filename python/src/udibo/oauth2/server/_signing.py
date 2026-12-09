"""Which algorithms a signing key provider holds, and which key signs for a client."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Final

from udibo.oauth2._crypto.jose import SIGNING_ALGORITHMS, SigningAlgorithm, SigningKey
from udibo.oauth2.errors import ServerError
from udibo.oauth2.models import Client

if TYPE_CHECKING:
    from udibo.oauth2.server.signing_keys import SigningKeyProvider

DEFAULT_SIGNING_ALGORITHMS: Final[tuple[SigningAlgorithm, ...]] = ("ES256",)
"""What a provider without ``signing_algorithms`` signs with."""


def signing_algorithms_of(provider: SigningKeyProvider) -> tuple[SigningAlgorithm, ...]:
    """The algorithms ``provider`` signs with, its default first.

    Raises:
        TypeError: When ``signing_algorithms`` is a string or not a sequence.
        ValueError: When it is empty, repeats an algorithm or names one
            outside ``SIGNING_ALGORITHMS``.

    """
    algorithms: object = getattr(provider, "signing_algorithms", None)
    if algorithms is None:
        return DEFAULT_SIGNING_ALGORITHMS
    if isinstance(algorithms, str | bytes) or not isinstance(algorithms, Sequence):
        raise TypeError(f"signing_algorithms must be a sequence of algorithms, got {algorithms!r}")
    listed = tuple(algorithms)  # pyright: ignore[reportUnknownArgumentType, reportUnknownVariableType]
    if not listed:
        raise ValueError("signing_algorithms must name at least one algorithm")
    for alg in listed:  # pyright: ignore[reportUnknownVariableType]
        if alg not in SIGNING_ALGORITHMS:
            raise ValueError(f"unsupported signing algorithm in signing_algorithms: {alg!r}")
    if len(set(listed)) != len(listed):  # pyright: ignore[reportUnknownArgumentType]
        raise ValueError(f"signing_algorithms repeats an algorithm: {listed!r}")
    return listed  # pyright: ignore[reportUnknownVariableType]


async def client_signing_key(
    signing_keys: SigningKeyProvider,
    client: Client,
    alg: SigningAlgorithm | None,
    *,
    kind: str,
) -> SigningKey:
    """The key to sign ``kind`` (such as ``"ID tokens"``) for ``client`` with.

    Without ``alg`` it is the provider's default key, which must be of the
    provider's first algorithm.

    Raises:
        ServerError: When the provider holds no current ``alg`` key, or
            returns a key of another algorithm than the one asked for.

    """
    algorithms = signing_algorithms_of(signing_keys)
    if alg is None:
        key = await signing_keys.get_signing_key()
        if key.alg != algorithms[0]:
            raise ServerError(
                f"the signing key provider's default key is {key.alg}, but its first "
                f"signing algorithm is {algorithms[0]}"
            )
        return key
    if alg not in algorithms:
        raise ServerError(
            f"client {client.id} requests {alg} {kind}, but no current {alg} signing key "
            "is configured"
        )
    key = await signing_keys.get_signing_key(alg)
    if key.alg != alg:
        raise ServerError(f"the signing key provider returned a {key.alg} key for {alg}")
    return key
