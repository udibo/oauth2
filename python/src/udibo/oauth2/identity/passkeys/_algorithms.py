"""The signature algorithms a passkey may use."""

from __future__ import annotations

import enum
from typing import Final

__all__ = ["DEFAULT_PASSKEY_ALGORITHMS", "PasskeyAlgorithm"]


class PasskeyAlgorithm(enum.StrEnum):
    """A passkey signature algorithm, by its JOSE name.

    ML-DSA (FIPS 204) is post-quantum and opt-in: few authenticators offer
    it yet.
    """

    ML_DSA_44 = "ML-DSA-44"
    ML_DSA_65 = "ML-DSA-65"
    ML_DSA_87 = "ML-DSA-87"
    EDDSA = "EdDSA"
    ES256 = "ES256"
    RS256 = "RS256"

    @property
    def cose_id(self) -> int:
        """The COSE algorithm identifier the browser is offered."""
        return _COSE_IDS[self]

    @classmethod
    def from_cose(cls, cose_id: int | None) -> PasskeyAlgorithm | None:
        """The algorithm a COSE identifier names, or ``None``."""
        return next((algorithm for algorithm, id_ in _COSE_IDS.items() if id_ == cose_id), None)


_COSE_IDS: Final[dict[PasskeyAlgorithm, int]] = {
    PasskeyAlgorithm.ML_DSA_44: -48,
    PasskeyAlgorithm.ML_DSA_65: -49,
    PasskeyAlgorithm.ML_DSA_87: -50,
    PasskeyAlgorithm.EDDSA: -8,
    PasskeyAlgorithm.ES256: -7,
    PasskeyAlgorithm.RS256: -257,
}

DEFAULT_PASSKEY_ALGORITHMS: Final[tuple[PasskeyAlgorithm, ...]] = (
    PasskeyAlgorithm.EDDSA,
    PasskeyAlgorithm.ES256,
    PasskeyAlgorithm.RS256,
)
"""EdDSA, ES256 and RS256, which every current authenticator offers one of."""
