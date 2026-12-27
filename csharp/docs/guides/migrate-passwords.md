# Upgrade imported passwords at sign-in

Inventory the formats and cost parameters actually present in the old
database. Register only those verifiers. Bound concurrency and memory for
the whole deployment. Reuse the same verifier instances across requests.

Use the [NuGet project](../quickstart.md#start-with-nuget) and replace `Program.cs` with this block.

```csharp
var bcrypt = LegacyPasswordVerifier.Bcrypt(maxCost: 12, maxConcurrent: 2);
var argon = LegacyPasswordVerifier.Argon2(maxMemoryKiB: 65536, maxConcurrent: 2);
ILegacyPasswordVerifier[] formats = [bcrypt, argon];
if (LegacyPasswordVerifier.Find(formats, new Secret("unknown")) != null)
    throw new InvalidOperationException();
```

Set `LegacyVerifiers` on the identity options. Implement
`ILegacyCredentialStore` on the account store. The upgrade must require
both an absent native credential and the exact imported hash originally
read. Install the replacement and consume the import in one transaction.
A concurrent password reset must win over an older sign-in attempt.

[Test with two handles to the same database](testing.md#check-a-store-implementation).
Pause the upgrade after it reads the imported hash. Reset the password
through the second handle, then resume the upgrade. Verify that only the
new password works and the account ID stays the same.

Check only the native credential once one exists. Count remaining imports
without logging passwords or hashes. Offer password reset for unsupported
formats and remove the verifier once migration is complete.

## Moving between native password formats

**Check stored costs before enabling mixed reads.** The standalone PBKDF2
reader defaults to a 10,000,000 iteration limit. Higher stored costs fail
verification at that limit. An explicitly higher standalone writer cost raises its read limit too.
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

The existing BouncyCastle.Cryptography package supplies the Argon2 primitive missing from the BCL.

The examples below assume 600,000 iterations. For a different budget,
set the `iterations` argument on every mixed reader, including the rollback build.
Deploy these readers everywhere with PBKDF2 writes first. Then select `PasswordIdentityService.Mixed(writeArgon2id: true)`
to write Argon2id and upgrade verified PBKDF2 credentials at sign-in.
Switching the writer back to PBKDF2 stops new Argon2id writes and
preserves existing rows. Use `migrateFromArgon2id: true`
only for a deliberate return to PBKDF2. Dormant accounts need both readers.

Store and compare every credential field. Argon2id uses a 16-byte salt and
32-byte digest in lowercase hex, with algorithm `argon2id`, iterations `2`
and settings `v=19,m=32768,p=1` (32 MiB and one lane). The readers also
accept 19 and 64 MiB with these other parameters unchanged. PBKDF2 uses
the salt text literally. Absent parameters still mean 100,000 iterations.
Share the hasher, limit admission before account lookup, and measure the
refusal floor with the slowest accepted credential under load.
