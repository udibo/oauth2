//! Multi-factor authentication: TOTP (RFC 6238) and recovery codes, plus
//! [`MfaService`], which runs enrollment and verification over an
//! application-owned [`MfaStore`].

mod recovery_codes;
mod service;
mod totp;

pub use recovery_codes::{
    DEFAULT_RECOVERY_CODE_COUNT, GeneratedRecoveryCodes, RECOVERY_CODE_LENGTH,
    generate_recovery_codes, hash_recovery_code, normalize_recovery_code, verify_recovery_code,
};
pub use service::{
    MemoryMfaStore, MfaEnrollmentConfirmation, MfaEnrollmentStart, MfaEnrollmentStatus, MfaService,
    MfaStore, MfaTotpRecord, MfaVerification,
};
pub use totp::{
    GeneratedTotpSecret, TotpAlgorithm, TotpKey, TotpSettings, TotpVerification, build_otpauth_uri,
    decode_totp_secret, generate_totp_code, generate_totp_secret, verify_totp_code,
};

#[cfg(test)]
mod tests;
