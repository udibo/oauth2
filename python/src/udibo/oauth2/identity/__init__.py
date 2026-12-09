"""The identity provider: sign-in, sessions, MFA and passkeys.

Here are the stores identity is built from and the pieces the identity service
uses: password hashing and policy, the breached-password and CAPTCHA hooks,
delivery hooks, sign-in link binding, session helpers, errors and events. The
identity service follows in later releases. Imported password hashes are
verified by :mod:`udibo.oauth2.identity.migration`.
"""

from udibo.oauth2.identity.captcha import (
    CaptchaOutcome,
    CaptchaProvider,
    CaptchaVerifyContext,
    CaptchaVerifyResult,
    verify_captcha,
)
from udibo.oauth2.identity.delivery import (
    CodeDeliveryHook,
    CodeDeliveryMessage,
    DeliveryHook,
    DeliveryHooks,
    DeliveryMessage,
    build_reset_url,
    build_sign_in_url,
    build_token_url,
    build_unlock_url,
    build_verification_url,
)
from udibo.oauth2.identity.errors import IdentityError, IdentityErrorCode, identity_error_status
from udibo.oauth2.identity.events import IdentityEvent, IdentityEventHook
from udibo.oauth2.identity.hibp import DEFAULT_PWNED_PASSWORDS_URL, breached_password_validator
from udibo.oauth2.identity.identifier import create_identifier_resolver
from udibo.oauth2.identity.lockout import (
    DEFAULT_LOCKOUT_TTL,
    DEFAULT_MAX_LOCKOUT_RECORDS,
    LockoutRecord,
    LockoutStore,
    MemoryLockoutStore,
)
from udibo.oauth2.identity.mfa import MemoryMfaStore, MfaStore, MfaTotpRecord
from udibo.oauth2.identity.otp import MemoryOtpStore, OtpRecord, OtpStore
from udibo.oauth2.identity.passkeys import (
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    Passkey,
    PasskeyAddResult,
    PasskeyCeremony,
    PasskeyChallenge,
    PasskeyChallengeStore,
    PasskeyStore,
    PasskeyUse,
)
from udibo.oauth2.identity.password import (
    DEFAULT_PBKDF2_ITERATIONS,
    LEGACY_PBKDF2_ITERATIONS,
    PBKDF2_SHA256,
    PasswordCredential,
    PasswordHasher,
    PasswordHashParams,
    Pbkdf2PasswordHasher,
    generate_salt,
    hash_password,
    verify_password,
)
from udibo.oauth2.identity.password_policy import (
    PasswordPolicy,
    PasswordPolicyResult,
    PasswordValidator,
    assert_password_policy,
    check_password_policy,
)
from udibo.oauth2.identity.rate_limit import MemoryRateLimitStore, RateLimitStore, RateLimitWindow
from udibo.oauth2.identity.session import (
    ListableSessionService,
    RevocableSessionService,
    SessionSummary,
    is_recently_authenticated,
    supports_session_listing,
)
from udibo.oauth2.identity.sign_in_link_binding import (
    SIGN_IN_LINK_BINDING_PARAM,
    SignInLinkBinding,
    create_sign_in_link_binding,
    verify_sign_in_link_binding,
)
from udibo.oauth2.identity.token_flow import (
    MemoryTokenFlowStore,
    TokenFlowRecord,
    TokenFlowStore,
    TokenPurpose,
)

__all__ = [
    "DEFAULT_LOCKOUT_TTL",
    "DEFAULT_MAX_LOCKOUT_RECORDS",
    "DEFAULT_PBKDF2_ITERATIONS",
    "DEFAULT_PWNED_PASSWORDS_URL",
    "LEGACY_PBKDF2_ITERATIONS",
    "PBKDF2_SHA256",
    "SIGN_IN_LINK_BINDING_PARAM",
    "CaptchaOutcome",
    "CaptchaProvider",
    "CaptchaVerifyContext",
    "CaptchaVerifyResult",
    "CodeDeliveryHook",
    "CodeDeliveryMessage",
    "DeliveryHook",
    "DeliveryHooks",
    "DeliveryMessage",
    "IdentityError",
    "IdentityErrorCode",
    "IdentityEvent",
    "IdentityEventHook",
    "ListableSessionService",
    "LockoutRecord",
    "LockoutStore",
    "MemoryLockoutStore",
    "MemoryMfaStore",
    "MemoryOtpStore",
    "MemoryPasskeyChallengeStore",
    "MemoryPasskeyStore",
    "MemoryRateLimitStore",
    "MemoryTokenFlowStore",
    "MfaStore",
    "MfaTotpRecord",
    "OtpRecord",
    "OtpStore",
    "Passkey",
    "PasskeyAddResult",
    "PasskeyCeremony",
    "PasskeyChallenge",
    "PasskeyChallengeStore",
    "PasskeyStore",
    "PasskeyUse",
    "PasswordCredential",
    "PasswordHashParams",
    "PasswordHasher",
    "PasswordPolicy",
    "PasswordPolicyResult",
    "PasswordValidator",
    "Pbkdf2PasswordHasher",
    "RateLimitStore",
    "RateLimitWindow",
    "RevocableSessionService",
    "SessionSummary",
    "SignInLinkBinding",
    "TokenFlowRecord",
    "TokenFlowStore",
    "TokenPurpose",
    "assert_password_policy",
    "breached_password_validator",
    "build_reset_url",
    "build_sign_in_url",
    "build_token_url",
    "build_unlock_url",
    "build_verification_url",
    "check_password_policy",
    "create_identifier_resolver",
    "create_sign_in_link_binding",
    "generate_salt",
    "hash_password",
    "identity_error_status",
    "is_recently_authenticated",
    "supports_session_listing",
    "verify_captcha",
    "verify_password",
    "verify_sign_in_link_binding",
]
