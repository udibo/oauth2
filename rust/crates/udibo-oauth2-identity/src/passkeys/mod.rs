//! Passkeys (WebAuthn): registration and sign-in ceremonies over
//! application-owned stores.

mod store;

pub use store::{
    MemoryPasskeyChallengeStore, MemoryPasskeyStore, Passkey, PasskeyAddResult,
    PasskeyCeremonyKind, PasskeyChallenge, PasskeyChallengeStore, PasskeyStore, PasskeyUse,
};
