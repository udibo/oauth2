# Distinguish identity defaults and isolate BFF test helpers

From the new source checkout's `go/` directory, run
`go build -o /path/to/migrate-identity ./cmd/migrate-identity`. Choose an
output path outside your app. In the directory containing the application's
`go.mod`, with a clean working tree and the **old** dependency installed,
run that binary without flags to preview file names and edit counts.
Run it once with `-w` to edit. Use `git diff` to check the changes before
updating the dependency.

| Old name | New name |
| --- | --- |
| `AttemptLimiter` | `RateLimiter` |
| `RateLimiter` | `DefaultRateLimiter` |
| `AccountLockoutPolicy` | `AccountLockout` |
| `AccountLockout` | `DefaultAccountLockout` |
| `CredentialHasher` | `PasswordHasher` |
| `PasswordHasher` | `PBKDF2PasswordHasher` |

Review embedded fields, build tags and generated code. Before updating the
module, replace positional `identity.PasswordParams` literals by hand.
Version 0.29.0 adds a third field, `Settings`. Change
`identity.PasswordParams{algorithm, iterations}` to
`identity.PasswordParams{Algorithm: algorithm, Iterations: iterations}`.
The named fields compile on both versions. When copying a stored record
on 0.29.0, preserve `Settings` too.

Update the module.
For tests, import `github.com/udibo/oauth2/go/bff/bfftest`. Change
`bff.TestSessions` and `bff.AuthenticatedSessionOptions` to
`bfftest.TestSessions` and `bfftest.AuthenticatedSessionOptions` by hand.
Keep `bff` for the handler itself. Run `go test ./...`.
