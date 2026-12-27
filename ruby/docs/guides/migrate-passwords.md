# Migrate password hashes on successful sign-in

The identity service writes PBKDF2 credentials by default. Preserve the old
encoded hash until the user proves knowledge of their password. Select the
verifier from trusted import metadata. For bcrypt or Argon2 install the
optional `bcrypt` or `argon2` gem in the application bundle.

In an empty folder run `bundle init` and `bundle add udibo-oauth2-identity bcrypt`.
Save this as `migration.rb` and run `bundle exec ruby migration.rb`.

```ruby
require "bcrypt"
require "udibo/oauth2/identity"

password = Udibo::OAuth2::Secret.new(SecureRandom.hex(20))
imported = Udibo::OAuth2::Secret.new(BCrypt::Password.create(password.expose).to_s)
verifier = Udibo::OAuth2::Identity::LegacyVerifier.new(:bcrypt, max_concurrent: 2)
raise unless verifier.matches?(password, imported)
```

Register the verifier in the service's `legacy_verifiers` hash. Implement
`get_legacy_credential` and `replace_credential` in your repository.
Compare the expected native and legacy values in the same transaction
that writes the replacement and removes the import. A concurrent reset
must win over a stale upgrade.

Adapt the [Active Record user service test](testing.md#verify-a-user-service-backed-by-active-record)
to check that the same account can sign in with the import removed.
Try a wrong password too. It must leave the new credential unchanged.

Limit concurrent expensive checks and monitor the count of remaining
imports. A capacity failure means the password was not checked. Do not
count it as a wrong password. Require a reset for unsupported formats,
then remove the legacy dependency when migration is complete.

Use the hash key as the verifier id in upgrade events. The service checks
`recognizes?(stored)` in insertion order and calls `matches?(password, stored)`
only on the first matching adapter. A rejection ends the attempt. A busy
adapter can raise `Udibo::OAuth2::Identity::PasswordNotChecked` to release
the reserved lockout attempt.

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

Install the optional argon2 gem for its binding to the reference implementation. Convert the raw Secret digest to lowercase hex for interchange and back to bytes on read.

The examples below assume 600,000 iterations. For a different budget,
set the `iterations` keyword on every mixed reader, including the rollback build.
Deploy these readers everywhere with PBKDF2 writes first. Then select `MixedPasswordHasher.new(write_argon2id: true)`
to write Argon2id and upgrade verified PBKDF2 credentials at sign-in.
Switching the writer back to PBKDF2 stops new Argon2id writes and
preserves existing rows. Use `migrate_from_argon2id: true`
only for a deliberate return to PBKDF2. Dormant accounts need both readers.

Store and compare every credential field. Argon2id uses a 16-byte salt and
32-byte digest in lowercase hex, with algorithm `argon2id`, iterations `2`
and settings `v=19,m=32768,p=1` (32 MiB and one lane). The readers also
accept 19 and 64 MiB with these other parameters unchanged. PBKDF2 uses
the salt text literally. Absent parameters still mean 100,000 iterations.
Share the hasher, limit admission before account lookup, and measure the
refusal floor with the slowest accepted credential under load.
