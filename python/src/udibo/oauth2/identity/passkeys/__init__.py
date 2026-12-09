"""Passkeys (WebAuthn) for applications that own their sign-in.

Registration and sign-in ceremonies over application-owned stores, usable as
a first factor and as a second factor. Verification is this library's own,
on pyca/cryptography, with a consumer-friendly policy:

- **No attestation.** Any passkey manager, platform or FIDO2 security key
  works; nothing is allow-listed by authenticator model.
- **Discoverable credentials**, so a person can sign in without typing an
  identifier, and a sign-in without a known user lists no credentials and so
  reveals nothing about which accounts exist.
- **User verification preferred and reported**, so the application decides
  whether a passkey alone satisfies its MFA policy, or required.
- **Single-use challenges**, a per-user cap (25 by default), sign-count clone
  detection, rate limiting, and ``passkey.*`` events.
- **Configurable algorithms**, including post-quantum ML-DSA, without
  changing the passkeys people already hold.

The browser side is ``navigator.credentials.create()`` and ``.get()`` with
the returned options (``PublicKeyCredential.parseCreationOptionsFromJSON``
converts them). :class:`udibo.oauth2.testing.TestPasskeyAuthenticator`
produces real responses for tests.

Example:
    >>> from udibo.oauth2.identity.passkeys import (
    ...     MemoryPasskeyChallengeStore, MemoryPasskeyStore, PasskeyRelyingParty, PasskeyService,
    ... )
    >>> passkeys = PasskeyService(
    ...     store=MemoryPasskeyStore(), challenges=MemoryPasskeyChallengeStore()
    ... )
    >>> relying_party = PasskeyRelyingParty(
    ...     id="login.example.com", name="Example", origins=("https://login.example.com",)
    ... )

"""

from udibo.oauth2.identity.events import (
    PasskeyRegistrationFailureReason,
    PasskeyVerifyFailureReason,
)
from udibo.oauth2.identity.passkeys._algorithms import (
    DEFAULT_PASSKEY_ALGORITHMS,
    PasskeyAlgorithm,
)
from udibo.oauth2.identity.passkeys.service import (
    DEFAULT_PASSKEY_CHALLENGE_TTL,
    DEFAULT_PASSKEY_LIMIT,
    PASSKEY_AMR,
    PasskeyAuthenticationOptions,
    PasskeyAuthenticationResponse,
    PasskeyAuthenticatorSelection,
    PasskeyCeremony,
    PasskeyCredentialDescriptor,
    PasskeyCredentialParameter,
    PasskeyRegistered,
    PasskeyRegistration,
    PasskeyRegistrationOptions,
    PasskeyRegistrationRefused,
    PasskeyRegistrationResponse,
    PasskeyRejected,
    PasskeyRelyingParty,
    PasskeyRelyingPartyEntity,
    PasskeyService,
    PasskeyUser,
    PasskeyUserEntity,
    PasskeyUserVerification,
    PasskeyVerification,
    PasskeyVerified,
)
from udibo.oauth2.identity.passkeys.store import (
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    Passkey,
    PasskeyAddResult,
    PasskeyCeremonyKind,
    PasskeyChallenge,
    PasskeyChallengeStore,
    PasskeyStore,
    PasskeyUse,
)

__all__ = [
    "DEFAULT_PASSKEY_ALGORITHMS",
    "DEFAULT_PASSKEY_CHALLENGE_TTL",
    "DEFAULT_PASSKEY_LIMIT",
    "PASSKEY_AMR",
    "MemoryPasskeyChallengeStore",
    "MemoryPasskeyStore",
    "Passkey",
    "PasskeyAddResult",
    "PasskeyAlgorithm",
    "PasskeyAuthenticationOptions",
    "PasskeyAuthenticationResponse",
    "PasskeyAuthenticatorSelection",
    "PasskeyCeremony",
    "PasskeyCeremonyKind",
    "PasskeyChallenge",
    "PasskeyChallengeStore",
    "PasskeyCredentialDescriptor",
    "PasskeyCredentialParameter",
    "PasskeyRegistered",
    "PasskeyRegistration",
    "PasskeyRegistrationFailureReason",
    "PasskeyRegistrationOptions",
    "PasskeyRegistrationRefused",
    "PasskeyRegistrationResponse",
    "PasskeyRejected",
    "PasskeyRelyingParty",
    "PasskeyRelyingPartyEntity",
    "PasskeyService",
    "PasskeyStore",
    "PasskeyUse",
    "PasskeyUser",
    "PasskeyUserEntity",
    "PasskeyUserVerification",
    "PasskeyVerification",
    "PasskeyVerified",
    "PasskeyVerifyFailureReason",
]
