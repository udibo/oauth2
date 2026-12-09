"""Multi-factor authentication: TOTP, recovery codes, and the service and store that use them.

:class:`MfaService` runs enrollment and second-factor checks over an
application-owned :class:`MfaStore`. The TOTP and recovery-code functions
are here for applications that build their own flow.
"""

from udibo.oauth2.identity.mfa.recovery_codes import (
    DEFAULT_RECOVERY_CODE_COUNT,
    RECOVERY_CODE_LENGTH,
    GeneratedRecoveryCodes,
    RecoveryCodeMatch,
    generate_recovery_codes,
    hash_recovery_code,
    normalize_recovery_code,
    verify_recovery_code,
)
from udibo.oauth2.identity.mfa.service import (
    MfaEnrollmentConfirmed,
    MfaEnrollmentStart,
    MfaEnrollmentStatus,
    MfaMethod,
    MfaRejected,
    MfaService,
    MfaTotpOptions,
    MfaVerification,
    MfaVerified,
    MfaVerifyFailureReason,
)
from udibo.oauth2.identity.mfa.store import MemoryMfaStore, MfaStore, MfaTotpRecord
from udibo.oauth2.identity.mfa.totp import (
    DEFAULT_TOTP_ALGORITHM,
    DEFAULT_TOTP_DIGITS,
    DEFAULT_TOTP_PERIOD,
    DEFAULT_TOTP_WINDOWS,
    GeneratedTotpSecret,
    TotpAlgorithm,
    TotpMatch,
    build_otpauth_uri,
    decode_totp_secret,
    generate_totp_code,
    generate_totp_secret,
    verify_totp_code,
)

__all__ = [
    "DEFAULT_RECOVERY_CODE_COUNT",
    "DEFAULT_TOTP_ALGORITHM",
    "DEFAULT_TOTP_DIGITS",
    "DEFAULT_TOTP_PERIOD",
    "DEFAULT_TOTP_WINDOWS",
    "RECOVERY_CODE_LENGTH",
    "GeneratedRecoveryCodes",
    "GeneratedTotpSecret",
    "MemoryMfaStore",
    "MfaEnrollmentConfirmed",
    "MfaEnrollmentStart",
    "MfaEnrollmentStatus",
    "MfaMethod",
    "MfaRejected",
    "MfaService",
    "MfaStore",
    "MfaTotpOptions",
    "MfaTotpRecord",
    "MfaVerification",
    "MfaVerified",
    "MfaVerifyFailureReason",
    "RecoveryCodeMatch",
    "TotpAlgorithm",
    "TotpMatch",
    "build_otpauth_uri",
    "decode_totp_secret",
    "generate_recovery_codes",
    "generate_totp_code",
    "generate_totp_secret",
    "hash_recovery_code",
    "normalize_recovery_code",
    "verify_recovery_code",
    "verify_totp_code",
]
