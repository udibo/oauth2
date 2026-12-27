# Distinguish identity defaults and isolate BFF test helpers

Build `./cmd/migrate-identity` from go/ separately. Run it once from the
application module against the old dependency, previewing the changes before
using `-w`. The preview prints file names and edit counts. After `-w`, run
`git diff` to review the edits before updating the dependency.

The interfaces AttemptLimiter, AccountLockoutPolicy and
CredentialHasher become RateLimiter, AccountLockout and PasswordHasher. Their
concrete defaults become DefaultRateLimiter, DefaultAccountLockout and
PBKDF2PasswordHasher. Change BFF fixture imports to
`github.com/udibo/oauth2/go/bff/bfftest`. Review embedded fields, build tags
and generated code.
