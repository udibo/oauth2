# Upgrade existing passwords

Identify the format and cost parameters of the imported records before
choosing a verifier. Check a representative set in staging without
logging passwords, hashes or salts. Keep the legacy format separate
from new password creation.

Pass the required verifiers in the legacyVerifiers argument to
IdentityService. The first matching verifier decides the result. A successful
sign-in can replace the old credential with a hash from the current
PasswordHasherInterface. Use a store that checks the previous credential
atomically so a concurrent reset wins.

| Imported format | Verifier |
| --- | --- |
| PBKDF2 from Django, Passlib or PHC | Pbkdf2Verifier |
| bcrypt | BcryptVerifier |
| Argon2 | Argon2Verifier |
| scrypt | ScryptVerifier |

The bounded native Argon2 and scrypt integrations require ext-ffi and,
respectively, libargon2.so.1 and libcrypto.so.3 on Linux. Check library
availability at startup. Leave resource caps enabled and require a reset
for unsupported records. Remove a verifier after its last record is gone.
