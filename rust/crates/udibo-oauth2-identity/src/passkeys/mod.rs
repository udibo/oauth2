//! Passkeys (WebAuthn): registration and sign-in ceremonies over
//! application-owned stores.

mod json;
mod service;
mod store;
pub(crate) mod webauthn;

pub use json::{
    AuthenticatorAssertionResponseJson, AuthenticatorAttestationResponseJson,
    AuthenticatorSelectionCriteria, PasskeyAuthenticationOptions, PasskeyAuthenticationResponse,
    PasskeyRegistrationOptions, PasskeyRegistrationResponse, PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity,
    UserHandle,
};
pub use service::{
    DEFAULT_PASSKEY_ALGORITHMS, FinishPasskeyAuthentication, PASSKEY_AMR, PasskeyAlgorithm,
    PasskeyCeremony, PasskeyConfigError, PasskeyRegistration, PasskeyRelyingParty, PasskeyService,
    PasskeyUser, PasskeyVerification, UserVerification,
};
pub use store::{
    MemoryPasskeyChallengeStore, MemoryPasskeyStore, Passkey, PasskeyAddResult,
    PasskeyCeremonyKind, PasskeyChallenge, PasskeyChallengeStore, PasskeyStore, PasskeyUse,
};
