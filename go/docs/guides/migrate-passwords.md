# Migrate existing passwords

The SQLite examples use cgo and the shared [account store](../accounts_test.go).
With a C compiler installed and cgo enabled, follow the [quick start](../quickstart.md)
and run `go test -mod=mod -run Example -v github.com/udibo/oauth2/go/docs`
to include the store and its helpers.

Moving to this module from another system doesn't mean asking every user to reset their password. Import the old hashes as they are, and the service upgrades each one the first time its owner signs in.

This builds on [Add login over your database](add-login.md).

## The model: upgrade on sign-in

1. Import each user with their old hash in a separate column (the "legacy credential") and no native credential.
2. At sign-in, a user with no native credential has their password checked against the legacy hash by the verifier for its format.
3. On a match, the service hashes the password the native way, stores it, and clears the legacy hash, all in one compare-and-set (`UserStore.ReplaceCredential` with the imported hash it checked). From then on the user is like any other.

A user who never signs in again keeps the legacy hash. After a cutoff you can send the remaining ones a password-reset link and drop the column.

## Which formats are built in

| Format | Verifier |
| --- | --- |
| PBKDF2 (Django `pbkdf2_sha256$`, PHC `$pbkdf2-sha256$i=`, passlib `$pbkdf2-sha256$`, and SHA-1/SHA-512 variants) | `identity.PBKDF2Verifier{}` |
| bcrypt (`$2a$`, `$2b$`, `$2y$`) | `identity.BcryptVerifier` |
| argon2 (`$argon2id$`, `$argon2i$`, `$argon2d$`) | `identity.Argon2Verifier` |
| scrypt (`$scrypt$`) | `identity.ScryptVerifier` |
| Anything else | your `identity.LegacyPasswordVerifier` |

The built-in verifiers refuse hashes whose cost is beyond a ceiling, so a planted hash cannot make one sign-in burn seconds of CPU or gigabytes of memory. At most four bcrypt, argon2 or scrypt checks per verifier run at once. One past the limit is reported as `identity.ErrPasswordNotChecked` and does not count as a failed attempt. bcrypt only reads the first 72 bytes of a password, as the old system did.

## Wire it up

Give the service the store's `identity.ImportedCredentials` side and the verifiers, in the order to try them:

Use `ExampleService_importedPasswords` with the imports and helpers in [`docs/migrate_example_test.go`](../../docs/migrate_example_test.go).

<!-- example: docs/migrate_example_test.go/ExampleService_importedPasswords -->
```go
// ExampleService_importedPasswords signs in a user whose only password is a
// bcrypt hash imported from the old system, and upgrades it on the way.
func ExampleService_importedPasswords() {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "accounts")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	users, err := openAccounts(filepath.Join(dir, "users.db"))
	if err != nil {
		panic(err)
	}
	defer users.db.Close()

	// The bulk import writes the old hash to the legacy column and no native credential.
	oldHash, err := bcrypt.GenerateFromPassword([]byte("hunter2 is not secure"), 10)
	if err != nil {
		panic(err)
	}
	if _, err := users.db.ExecContext(ctx, "INSERT INTO users(email, legacy) VALUES(?, ?)", "grace@example.com", string(oldHash)); err != nil {
		panic(err)
	}

	accountsService, err := identity.NewService(identity.ServiceOptions[signUpForm, account]{
		Users:           users,
		Clock:           time.Now,
		Imported:        users,
		LegacyVerifiers: []identity.LegacyPasswordVerifier{identity.BcryptVerifier, identity.PBKDF2Verifier{}},
		OnEvent: func(_ context.Context, event identity.IdentityEvent) {
			if event.Kind == "password.upgraded" {
				fmt.Println("upgraded from", event.VerifierID)
			}
		},
	})
	if err != nil {
		panic(err)
	}
	id, err := accountsService.SignIn(ctx, "grace@example.com", "hunter2 is not secure")
	if err != nil {
		panic(err)
	}
	legacy, err := users.GetLegacyCredential(ctx, id)
	if err != nil {
		panic(err)
	}
	native, err := users.GetCredential(ctx, id)
	if err != nil {
		panic(err)
	}
	fmt.Println("legacy cleared:", legacy == nil, "native:", native.Params.Algorithm)
	// Output:
	// upgraded from bcrypt
	// legacy cleared: true native: pbkdf2-sha256
}
```

The store in [Add login](add-login.md) implements `GetLegacyCredential` and `ClearLegacyCredential` over the `legacy` column, and its `ResetCredential` clears that column too, so a reset always wins over an old hash.

## Bring your own verifier

For a format the module doesn't have, implement `identity.LegacyPasswordVerifier`:

- `ID` names the format. It appears in the `password.upgraded` event.
- `CanVerify` cheaply recognizes the format's strings. It must never panic on malformed input.
- `Verify` checks the password in constant time, for example with `crypto/subtle.ConstantTimeCompare`.

Only return `identity.ErrPasswordNotChecked` when the password never left your process, such as a remote checker whose circuit breaker is open. The sign-in then fails without counting toward lockout. Once another system has seen the password, report its answer, and treat a timeout as a wrong password. A verifier you write is not bounded by the module, so limit its concurrency yourself if it is expensive.

## Bulk-import your users

Treat the export as password material: every hash is an offline-crackable copy of a real password. Move it over an encrypted channel, keep it out of logs and object storage, and delete it once the import lands. Lock down any endpoint that writes the legacy column, since whoever can write it can set a hash they know for any account.

The import is your own insert: each user with their email, whether it was verified, no native credential, and the old hash in the legacy column. Before the cutover, check that your verifiers accept the exported hashes with `identity.VerifyLegacyPassword` against a test account whose password you know.

## Users with no hash to import

When the old system cannot export hashes but can still check a password, set `ResolveUnknownIdentifier` on `ServiceOptions`. When a sign-in names an identifier your store doesn't know, the service calls it to check the password against the old system and create the account. The service then looks the identifier up again and verifies the account's stored credential against the password. So a resolver can never sign anyone into an account the password doesn't open. It runs only after the sign-in throttle admits the attempt.

## Watch the migration

The `password.upgraded` event counts upgrades per format (`IdentityEvent.VerifierID`). When the count of rows with a legacy hash stops falling, the users left are the ones who will need a reset link.

## Moving between native password formats

**Check stored costs before enabling mixed reads.** The standalone PBKDF2
reader defaults to a 10,000,000 iteration limit. Higher stored costs fail
verification at that limit. In Go a custom `MaxIterations` changes this standalone limit.
The mixed reader has a fixed PBKDF2 budget. Set its iteration count to at
least the largest native count already stored, including 100,000 for rows
without parameters. It defaults to 600,000 and cannot exceed 10,000,000.
Rows above that budget fail closed. Keep the same budget through rollback.

Every mixed native check, including a missing account, spends the configured
PBKDF2 count plus one padding iteration in two calls and runs Argon2id at
19, 32 and 64 MiB in sequence, each with two passes and one lane. Only the
matching profile can authenticate. Creating a credential spends the same
budget because the service also uses that operation for missing accounts.
Limit concurrent sign-ins before lookup and measure the full schedule under
load. Allow extra time for foreign verifiers when choosing a refusal floor.

Prefer Argon2id for new passwords. PBKDF2-SHA-256 at 600,000 iterations
remains the default. Where FIPS rules apply, use PBKDF2 with a validated
provider in its approved configuration. Algorithm choice alone does not
establish compliance.

The Go project maintains golang.org/x/crypto/argon2, already available in this module.

The examples below assume 600,000 iterations. For a different budget,
set `MixedPasswordOptions.PBKDF2.Iterations` on every mixed reader, including the rollback build.
Deploy these readers everywhere with PBKDF2 writes first. Then select `identity.NewMixedPasswordHasher(identity.MixedPasswordOptions{WriteArgon2id: true})`
to write Argon2id and upgrade verified PBKDF2 credentials at sign-in.
Switching the writer back to PBKDF2 stops new Argon2id writes and
preserves existing rows. Use `MigrateFromArgon2id: true`
only for a deliberate return to PBKDF2. Dormant accounts need both readers.

Store and compare every credential field. Argon2id uses a 16-byte salt and
32-byte digest in lowercase hex, with algorithm `argon2id`, iterations `2`
and settings `v=19,m=32768,p=1` (32 MiB and one lane). The readers also
accept 19 and 64 MiB with these other parameters unchanged. PBKDF2 uses
the salt text literally. Absent parameters still mean 100,000 iterations.
Share the hasher, limit admission before account lookup, and measure the
refusal floor with the slowest accepted credential under load.
